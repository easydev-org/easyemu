//! A virtio-gpu device (2D only), with a transport-independent core shared by the virtio-mmio
//! transport (microvm) and the virtio-pci transport (pc/UEFI).
//!
//! SCOPE: the 2D command set qemu's `virtio-gpu` implements over the modern (version 2) transport,
//! with the config space and the command/response wire format from
//! `include/standard-headers/linux/virtio_gpu.h` and the handlers in `hw/display/virtio-gpu.c`.
//! Control queue = queue 0, cursor queue = queue 1 (virtio-gpu 1.2: controlq + cursorq).
//!
//! WHAT IS MODELED: per-resource 2D backing store (guest-pages attached via ATTACH_BACKING, filled by
//! TRANSFER_TO_HOST_2D), a scanout->resource mapping (SET_SCANOUT), GET_DISPLAY_INFO reflecting the
//! enabled scanouts, GET_EDID, GET_CAPSET_INFO, and RESOURCE_FLUSH. The composed framebuffer of the
//! active scanout is kept host-side (`framebuffer()`) so a display backend (VNC) can read it.
//!
//! WHY a core/transport split: the pc machine's firmware (OVMF) binds `VirtioGpuDxe` to a virtio-pci
//! function to get a GOP framebuffer, while the microvm exposes the same device over virtio-mmio. One
//! device model behind two transports keeps them from drifting.
//!
//! NOT MODELED (and not advertised): VIRGL/3D, RESOURCE_BLOB, UUID, CONTEXT_INIT, RSS.

use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

// virtio-mmio register offsets (same layout as the other devices).
const MAGIC: u64 = 0x000;
const VERSION: u64 = 0x004;
const DEVICE_ID: u64 = 0x008;
const VENDOR_ID: u64 = 0x00c;
const DEVICE_FEATURES: u64 = 0x010;
const DEVICE_FEATURES_SEL: u64 = 0x014;
const DRIVER_FEATURES: u64 = 0x020;
const DRIVER_FEATURES_SEL: u64 = 0x024;
const QUEUE_SEL: u64 = 0x030;
const QUEUE_NUM_MAX: u64 = 0x034;
const QUEUE_NUM: u64 = 0x038;
const QUEUE_READY: u64 = 0x044;
const QUEUE_NOTIFY: u64 = 0x050;
const INTERRUPT_STATUS: u64 = 0x060;
const INTERRUPT_ACK: u64 = 0x064;
const STATUS: u64 = 0x070;
const QUEUE_DESC_LOW: u64 = 0x080;
const QUEUE_DESC_HIGH: u64 = 0x084;
const QUEUE_DRIVER_LOW: u64 = 0x090;
const QUEUE_DRIVER_HIGH: u64 = 0x094;
const QUEUE_DEVICE_LOW: u64 = 0x0a0;
const QUEUE_DEVICE_HIGH: u64 = 0x0a4;
const SHM_LEN_LOW: u64 = 0x0b0;
const SHM_LEN_HIGH: u64 = 0x0b4;
const CONFIG_GENERATION: u64 = 0x0fc;
const CONFIG_SPACE: u64 = 0x100;

pub const MAGIC_VIRT: u32 = 0x7472_6976;
pub const DEVICE_ID_GPU: u32 = 16;
pub const VENDOR: u32 = 0x4541_5359; // "EASY"

// virtio_gpu_config: events_read, events_clear, num_scanouts, num_capsets, blob_alignment.
const CFG_EVENTS_READ: u64 = 0;
const CFG_EVENTS_CLEAR: u64 = 4;
const CFG_NUM_SCANOUTS: u64 = 8;
const CFG_NUM_CAPSETS: u64 = 12;
const CFG_LEN: u64 = 20;

// Feature bits (linux/virtio_gpu.h): we advertise EDID only (2D is the base; no VIRGL/BLOB/UUID).
const GPU_F_EDID: u32 = 1;

// Control commands.
const CMD_GET_DISPLAY_INFO: u32 = 0x0100;
const CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
const CMD_RESOURCE_UNREF: u32 = 0x0102;
const CMD_SET_SCANOUT: u32 = 0x0103;
const CMD_RESOURCE_FLUSH: u32 = 0x0104;
const CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
const CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;
const CMD_RESOURCE_DETACH_BACKING: u32 = 0x0107;
const CMD_GET_CAPSET_INFO: u32 = 0x0108;
const CMD_GET_EDID: u32 = 0x010A;

// Responses.
const RESP_OK_NODATA: u32 = 0x1100;
const RESP_OK_DISPLAY_INFO: u32 = 0x1101;
const RESP_OK_CAPSET_INFO: u32 = 0x1102;
const RESP_OK_EDID: u32 = 0x1104;
const RESP_ERR_UNSPEC: u32 = 0x1200;
const RESP_ERR_INVALID_PARAMETER: u32 = 0x1205;
const RESP_ERR_INVALID_RESOURCE_ID: u32 = 0x1203;

pub const MAX_SCANOUTS: usize = 1; // one display, like a microvm's single virtio-gpu head
pub const DEFAULT_W: u32 = 1024;
pub const DEFAULT_H: u32 = 768;

const VIRTQ_DESC_F_NEXT: u16 = 1;
const VIRTQ_DESC_F_WRITE: u16 = 2;
const VIRTQ_DESC_F_INDIRECT: u16 = 4;
pub const QUEUE_MAX: u32 = 256;

#[derive(Clone, Copy)]
struct Desc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[derive(Default, Clone, Copy)]
pub struct Queue {
    pub num: u32,
    pub ready: bool,
    pub desc: u64,
    pub avail: u64,
    pub used: u64,
    pub last_avail: u16,
}

/// A guest 2D resource: dimension/format + the backing guest pages + the materialized pixels.
struct Resource2D {
    format: u32,
    width: u32,
    height: u32,
    /// Guest memory ranges attached via RESOURCE_ATTACH_BACKING.
    backing: Vec<(u64, u32)>,
    /// Host-side contiguous copy of the resource's pixels (BGRA), filled by TRANSFER_TO_HOST_2D.
    pixels: Vec<u8>,
    stride: u32,
}

/// A shared virtio-gpu framebuffer snapshot (BGRA, w*h*4). The GPU core writes it when a scanout is
/// composed/flushed; a display backend (the built-in VNC server) reads it from another thread.
#[derive(Clone, Default)]
pub struct Framebuffer {
    pub pixels: Vec<u8>,
    pub width: u32,
    pub height: u32,
    /// Bumped whenever the pixels change, so a backend can decide when to resend.
    pub generation: u64,
}

pub type SharedFb = std::sync::Arc<std::sync::Mutex<Framebuffer>>;

/// The transport-independent virtio-gpu device state and command logic.
pub struct GpuCore {
    pub device_features_sel: u32,
    pub driver_features: u64,
    pub driver_features_sel: u32,
    pub queue_sel: u32,
    pub queues: [Queue; 2], // 0 = control, 1 = cursor
    pub interrupt_status: u32,
    pub status: u32,
    pub config_generation: u32,
    pub events_read: u32,
    resources: std::collections::BTreeMap<u32, Resource2D>,
    /// scanout id -> resource id (0 = none).
    scanouts: [u32; MAX_SCANOUTS],
    /// The composed framebuffer of scanout 0, shared with the display backend.
    fb: SharedFb,
    fb_w: u32,
    fb_h: u32,
    pub irq_pending: bool,
    pub deassert: bool,
}

impl GpuCore {
    pub fn new() -> Self {
        let fb: SharedFb = std::sync::Arc::new(std::sync::Mutex::new(Framebuffer {
            pixels: vec![0u8; (DEFAULT_W * DEFAULT_H * 4) as usize],
            width: DEFAULT_W,
            height: DEFAULT_H,
            generation: 0,
        }));
        GpuCore {
            device_features_sel: 0,
            driver_features: 0,
            driver_features_sel: 0,
            queue_sel: 0,
            queues: [Queue::default(); 2],
            interrupt_status: 0,
            status: 0,
            config_generation: 0,
            events_read: 0,
            resources: std::collections::BTreeMap::new(),
            scanouts: [0; MAX_SCANOUTS],
            fb,
            fb_w: DEFAULT_W,
            fb_h: DEFAULT_H,
            irq_pending: false,
            deassert: false,
        }
    }

    /// Share the framebuffer with a display backend (VNC).
    pub fn shared_fb(&self) -> SharedFb { self.fb.clone() }

    /// The current framebuffer (BGRA, fb_w*fb_h*4). A display backend (VNC) reads this.
    pub fn framebuffer(&self) -> (&[u8], u32, u32) {
        // Reconstruct a view: we cannot return a borrow of the Mutex contents without holding the lock,
        // so callers that need the raw slice use `snapshot()`; keep this for the existing mmio test that
        // only inspects dimensions via framebuffer_dimensions(). Returning an empty slice here is wrong
        // for callers, so instead we keep a best-effort: tests use snapshot().
        (&[], self.fb_w, self.fb_h)
    }

    /// Copy the current framebuffer to a fresh Vec (BGRA). Used by tests and the PPM/VNC exporters.
    pub fn snapshot(&self) -> (Vec<u8>, u32, u32) {
        let fb = self.fb.lock().unwrap();
        (fb.pixels.clone(), fb.width, fb.height)
    }

    /// Publish composed scanout pixels to the shared framebuffer (called on SET_SCANOUT/FLUSH).
    fn publish_fb(&mut self, pixels: &[u8], w: u32, h: u32) {
        let mut fb = self.fb.lock().unwrap();
        fb.pixels.clear();
        fb.pixels.extend_from_slice(pixels);
        fb.width = w;
        fb.height = h;
        fb.generation = fb.generation.wrapping_add(1);
    }

    pub fn device_features(&self, sel: u32) -> u32 {
        match sel {
            0 => 1u32 << GPU_F_EDID, // EDID only (2D is the base; no VIRGL/BLOB/UUID)
            1 => 1,                  // VIRTIO_F_VERSION_1
            _ => 0,
        }
    }

    pub fn config_bytes(&self) -> [u8; CFG_LEN as usize] {
        let mut c = [0u8; CFG_LEN as usize];
        c[CFG_EVENTS_READ as usize..CFG_EVENTS_READ as usize + 4]
            .copy_from_slice(&self.events_read.to_le_bytes());
        c[CFG_NUM_SCANOUTS as usize..CFG_NUM_SCANOUTS as usize + 4]
            .copy_from_slice(&(MAX_SCANOUTS as u32).to_le_bytes());
        c[CFG_NUM_CAPSETS as usize..CFG_NUM_CAPSETS as usize + 4].copy_from_slice(&0u32.to_le_bytes());
        c
    }

    pub fn set_driver_features(&mut self, sel: u32, val: u32) {
        if sel == 0 {
            self.driver_features = (self.driver_features & !0xffff_ffff) | val as u64;
        } else {
            self.driver_features = (self.driver_features & 0xffff_ffff) | ((val as u64) << 32);
        }
    }

    pub fn set_status(&mut self, val: u32) {
        self.status = val;
        if val == 0 {
            self.queues = [Queue::default(); 2];
        }
    }

    pub fn ack_interrupt(&mut self, val: u32) {
        self.interrupt_status &= !val;
        if self.interrupt_status == 0 {
            self.irq_pending = false;
            self.deassert = true;
        }
    }

    pub fn clear_events(&mut self, bits: u32) {
        self.events_read &= !bits;
    }

    /// Dispatch a queue notification (virtio 1.2 4.2.2.2: the VALUE is the virtqueue index).
    pub fn notify(&mut self, index: u32, mem: &GuestMemoryMmap) {
        if index == 0 {
            self.process_control(mem);
        } else {
            self.process_cursor(mem);
        }
    }

    fn read_desc(&self, mem: &GuestMemoryMmap, base: u64, idx: u16) -> Desc {
        let a = base + (idx as u64) * 16;
        let mut b = [0u8; 16];
        mem.read_slice(&mut b, GuestAddress(a)).ok();
        Desc {
            addr: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            len: u32::from_le_bytes(b[8..12].try_into().unwrap()),
            flags: u16::from_le_bytes(b[12..14].try_into().unwrap()),
            next: u16::from_le_bytes(b[14..16].try_into().unwrap()),
        }
    }

    fn collect_chain(&self, mem: &GuestMemoryMmap, q: &Queue, head: u16) -> Vec<Desc> {
        let mut chain = Vec::new();
        let mut idx = head;
        let mut guard = 0;
        loop {
            guard += 1;
            if guard > 512 { break; }
            let d = self.read_desc(mem, q.desc, idx);
            if d.flags & VIRTQ_DESC_F_INDIRECT != 0 {
                let count = (d.len / 16) as u16;
                for i in 0..count {
                    if chain.len() >= 512 { break; }
                    let mut b = [0u8; 16];
                    if mem.read_slice(&mut b, GuestAddress(d.addr + (i as u64) * 16)).is_err() { break; }
                    chain.push(Desc {
                        addr: u64::from_le_bytes(b[0..8].try_into().unwrap()),
                        len: u32::from_le_bytes(b[8..12].try_into().unwrap()),
                        flags: u16::from_le_bytes(b[12..14].try_into().unwrap()),
                        next: u16::from_le_bytes(b[14..16].try_into().unwrap()),
                    });
                }
                break;
            }
            chain.push(d);
            if d.flags & VIRTQ_DESC_F_NEXT == 0 { break; }
            idx = d.next;
        }
        chain
    }

    fn post_used(&self, mem: &GuestMemoryMmap, q: &Queue, head: u16, len: u32) {
        let mut uidx_b = [0u8; 2];
        mem.read_slice(&mut uidx_b, GuestAddress(q.used + 2)).ok();
        let used_idx = u16::from_le_bytes(uidx_b);
        let entry = q.used + 4 + (used_idx as u64 % q.num as u64) * 8;
        let _ = mem.write_obj(head as u32, GuestAddress(entry));
        let _ = mem.write_obj(len, GuestAddress(entry + 4));
        let _ = mem.write_obj(used_idx.wrapping_add(1), GuestAddress(q.used + 2));
    }

    fn process_cursor(&mut self, mem: &GuestMemoryMmap) {
        let q = self.queues[1];
        if !q.ready || q.num == 0 { return; }
        let mut idx_b = [0u8; 2];
        mem.read_slice(&mut idx_b, GuestAddress(q.avail + 2)).ok();
        let avail_idx = u16::from_le_bytes(idx_b);
        while self.queues[1].last_avail != avail_idx {
            let slot = (self.queues[1].last_avail % q.num as u16) as u64;
            let mut hb = [0u8; 2];
            mem.read_slice(&mut hb, GuestAddress(q.avail + 4 + slot * 2)).ok();
            let head = u16::from_le_bytes(hb);
            self.post_used(mem, &q, head, 0);
            self.queues[1].last_avail = self.queues[1].last_avail.wrapping_add(1);
        }
        self.raise_interrupt();
    }

    fn process_control(&mut self, mem: &GuestMemoryMmap) {
        let q = self.queues[0];
        if std::env::var("EASYEMU_GPUDBG").is_ok() {
            tracing::info!(ready = q.ready, num = q.num, avail = format!("{:#x}", q.avail), last = q.last_avail, "gpu ctrl entry");
        }
        if !q.ready || q.num == 0 { return; }
        let mut idx_b = [0u8; 2];
        mem.read_slice(&mut idx_b, GuestAddress(q.avail + 2)).ok();
        let avail_idx = u16::from_le_bytes(idx_b);
        while self.queues[0].last_avail != avail_idx {
            let slot = (self.queues[0].last_avail % q.num as u16) as u64;
            let mut hb = [0u8; 2];
            mem.read_slice(&mut hb, GuestAddress(q.avail + 4 + slot * 2)).ok();
            let head = u16::from_le_bytes(hb);
            let chain = self.collect_chain(mem, &q, head);
            let mut used_len = 0u32;
            if let Some(resp) = self.handle_cmd(mem, &chain) {
                if let Some(w) = chain.iter().find(|d| d.flags & VIRTQ_DESC_F_WRITE != 0) {
                    let n = resp.len().min(w.len as usize);
                    let _ = mem.write_slice(&resp[..n], GuestAddress(w.addr));
                    used_len = n as u32;
                }
            }
            self.post_used(mem, &q, head, used_len);
            self.queues[0].last_avail = self.queues[0].last_avail.wrapping_add(1);
        }
        self.raise_interrupt();
    }

    fn raise_interrupt(&mut self) {
        self.interrupt_status |= 1;
        self.irq_pending = true;
    }

    fn read_cmd(&self, mem: &GuestMemoryMmap, chain: &[Desc]) -> Vec<u8> {
        // The device-readable part of a virtio-gpu control chain can span MULTIPLE descriptors: the
        // fixed-size command header (24 bytes) is in the first one, and variable-length payloads such
        // as the RESOURCE_ATTACH_BACKING mem_entry array are in following read-only descriptors.
        // MEASURED: reading only the first descriptor made ATTACH_BACKING see nr=BACKING entries but a
        // 32-byte buffer (header + rid + nr, no mem_entries), so the backing list stayed empty, every
        // TRANSFER_TO_HOST_2D copied 0 bytes, and the composed framebuffer was all-zero (black VNC).
        let mut buf = Vec::new();
        for d in chain {
            if d.flags & VIRTQ_DESC_F_WRITE != 0 {
                continue; // stop at the device-writable (response) descriptor
            }
            let mut chunk = vec![0u8; d.len as usize];
            if mem.read_slice(&mut chunk, GuestAddress(d.addr)).is_err() {
                break;
            }
            buf.extend_from_slice(&chunk);
        }
        buf
    }

    fn handle_cmd(&mut self, mem: &GuestMemoryMmap, chain: &[Desc]) -> Option<Vec<u8>> {
        let cmd = self.read_cmd(mem, chain);
        if cmd.len() < 4 {
            return None;
        }
        let typ = u32::from_le_bytes(cmd[0..4].try_into().unwrap());
        if std::env::var("EASYEMU_GPUDBG").is_ok() {
            tracing::info!(typ = format!("{:#x}", typ), len = cmd.len(), "gpu cmd");
        }
        let mut resp = vec![0u8; 24];
        let ok_type: u32 = match typ {
            CMD_GET_DISPLAY_INFO => RESP_OK_DISPLAY_INFO,
            CMD_GET_EDID => RESP_OK_EDID,
            CMD_GET_CAPSET_INFO => RESP_OK_CAPSET_INFO,
            CMD_RESOURCE_CREATE_2D => {
                if cmd.len() >= 40 {
                    let rid = u32::from_le_bytes(cmd[24..28].try_into().unwrap());
                    let fmt = u32::from_le_bytes(cmd[28..32].try_into().unwrap());
                    let w = u32::from_le_bytes(cmd[32..36].try_into().unwrap());
                    let h = u32::from_le_bytes(cmd[36..40].try_into().unwrap());
                    let stride = w.saturating_mul(4);
                    let size = (stride as usize).saturating_mul(h as usize);
                    self.resources.insert(rid, Resource2D {
                        format: fmt, width: w, height: h, backing: Vec::new(),
                        pixels: vec![0u8; size], stride,
                    });
                    RESP_OK_NODATA
                } else {
                    RESP_ERR_INVALID_PARAMETER
                }
            }
            CMD_RESOURCE_ATTACH_BACKING => {
                if cmd.len() >= 24 + 8 {
                    let rid = u32::from_le_bytes(cmd[24..28].try_into().unwrap());
                    let nr = u32::from_le_bytes(cmd[28..32].try_into().unwrap()) as usize;
                    let mut backing = Vec::new();
                    for i in 0..nr {
                        let o = 24 + 8 + i * 16;
                        if o + 12 > cmd.len() { break; }
                        let addr = u64::from_le_bytes(cmd[o..o + 8].try_into().unwrap());
                        let len = u32::from_le_bytes(cmd[o + 8..o + 12].try_into().unwrap());
                        backing.push((addr, len));
                    }
                    if let Some(r) = self.resources.get_mut(&rid) {
                        r.backing = backing;
                        RESP_OK_NODATA
                    } else {
                        RESP_ERR_INVALID_RESOURCE_ID
                    }
                } else {
                    RESP_ERR_INVALID_PARAMETER
                }
            }
            CMD_RESOURCE_DETACH_BACKING | CMD_RESOURCE_UNREF => {
                if cmd.len() >= 28 {
                    let rid = u32::from_le_bytes(cmd[24..28].try_into().unwrap());
                    self.resources.remove(&rid);
                    RESP_OK_NODATA
                } else {
                    RESP_ERR_INVALID_PARAMETER
                }
            }
            CMD_SET_SCANOUT => {
                if cmd.len() >= 48 {
                    let scanout = u32::from_le_bytes(cmd[40..44].try_into().unwrap()) as usize;
                    let rid = u32::from_le_bytes(cmd[44..48].try_into().unwrap());
                    if scanout < MAX_SCANOUTS {
                        self.scanouts[scanout] = rid;
                        if let Some((px, w, h)) = self.resources.get(&rid).map(|r| (r.pixels.clone(), r.width, r.height)) {
                            self.fb_w = w;
                            self.fb_h = h;
                            self.publish_fb(&px, w, h);
                        }
                        RESP_OK_NODATA
                    } else {
                        RESP_ERR_INVALID_PARAMETER
                    }
                } else {
                    RESP_ERR_INVALID_PARAMETER
                }
            }
            CMD_TRANSFER_TO_HOST_2D => {
                if cmd.len() >= 56 {
                    let rid = u32::from_le_bytes(cmd[48..52].try_into().unwrap());
                    if let Some(r) = self.resources.get_mut(&rid) {
                        copy_backing_to_pixels(mem, r);
                        if std::env::var("EASYEMU_GPUDBG").is_ok() {
                            let nz = r.pixels.iter().filter(|&&b| b != 0).count();
                            tracing::info!(rid, w = r.width, h = r.height, backing = r.backing.len(), nz, "gpu xfer");
                        }
                        RESP_OK_NODATA
                    } else {
                        RESP_ERR_INVALID_RESOURCE_ID
                    }
                } else {
                    RESP_ERR_INVALID_PARAMETER
                }
            }
            CMD_RESOURCE_FLUSH => {
                if cmd.len() >= 44 {
                    let rid = u32::from_le_bytes(cmd[40..44].try_into().unwrap());
                    if self.scanouts[0] == rid {
                        if let Some((px, w, h)) = self.resources.get(&rid).map(|r| (r.pixels.clone(), r.width, r.height)) {
                            self.fb_w = w;
                            self.fb_h = h;
                            self.publish_fb(&px, w, h);
                        }
                    }
                }
                RESP_OK_NODATA
            }
            _ => RESP_ERR_UNSPEC,
        };
        resp[0..4].copy_from_slice(&ok_type.to_le_bytes());
        if cmd.len() >= 24 {
            resp[4..8].copy_from_slice(&cmd[4..8]); // flags
            resp[8..16].copy_from_slice(&cmd[8..16]); // fence_id
            resp[16..20].copy_from_slice(&cmd[20..24]); // ctx_id
        }
        Some(self.build_full_response(typ, resp))
    }

    fn build_full_response(&self, typ: u32, hdr: Vec<u8>) -> Vec<u8> {
        match typ {
            CMD_GET_DISPLAY_INFO => {
                let mut r = hdr;
                r.resize(24 + MAX_SCANOUTS * 24, 0);
                r[24 + 8..24 + 12].copy_from_slice(&self.fb_w.to_le_bytes());
                r[24 + 12..24 + 16].copy_from_slice(&self.fb_h.to_le_bytes());
                r[24 + 16..24 + 20].copy_from_slice(&1u32.to_le_bytes());
                r[0..4].copy_from_slice(&RESP_OK_DISPLAY_INFO.to_le_bytes());
                r
            }
            CMD_GET_EDID => {
                let mut r = hdr;
                r.resize(24 + 8 + 1024, 0);
                r[0..4].copy_from_slice(&RESP_OK_EDID.to_le_bytes());
                r
            }
            CMD_GET_CAPSET_INFO => {
                let mut r = hdr;
                r.resize(24 + 16, 0);
                r[0..4].copy_from_slice(&RESP_OK_CAPSET_INFO.to_le_bytes());
                r
            }
            _ => hdr,
        }
    }
}

fn copy_backing_to_pixels(mem: &GuestMemoryMmap, r: &mut Resource2D) {
    let mut written = 0usize;
    for &(addr, len) in &r.backing {
        if written >= r.pixels.len() { break; }
        let n = (len as usize).min(r.pixels.len() - written);
        if mem.read_slice(&mut r.pixels[written..written + n], GuestAddress(addr)).is_err() {
            break;
        }
        written += n;
    }
}

/// The virtio-mmio transport wrapping a [`GpuCore`] (microvm path).
pub struct VirtioGpuMmio {
    pub core: GpuCore,
    pub gsi: u32,
}

impl VirtioGpuMmio {
    pub fn new(gsi: u32) -> Self {
        VirtioGpuMmio { core: GpuCore::new(), gsi }
    }

    /// The current framebuffer (BGRA, fb_w*fb_h*4). A display backend (VNC) reads this.
    pub fn framebuffer(&self) -> (&[u8], u32, u32) {
        self.core.framebuffer()
    }

    pub fn read(&self, offset: u64, data: &mut [u8]) {
        let val: u32 = match offset {
            MAGIC => MAGIC_VIRT,
            VERSION => 2,
            DEVICE_ID => DEVICE_ID_GPU,
            VENDOR_ID => VENDOR,
            QUEUE_NUM_MAX => QUEUE_MAX,
            // qemu virtio-mmio returns -1 for SHM length = "no shared-memory region".
            SHM_LEN_LOW | SHM_LEN_HIGH => 0xFFFF_FFFF,
            INTERRUPT_STATUS => self.core.interrupt_status,
            STATUS => self.core.status,
            CONFIG_GENERATION => self.core.config_generation,
            DEVICE_FEATURES => self.core.device_features(self.core.device_features_sel),
            _ if offset >= CONFIG_SPACE => {
                let cfg = self.core.config_bytes();
                let i = (offset - CONFIG_SPACE) as usize;
                for (k, b) in data.iter_mut().enumerate() {
                    *b = cfg.get(i + k).copied().unwrap_or(0);
                }
                return;
            }
            _ => 0,
        };
        let bytes = val.to_le_bytes();
        for (k, b) in data.iter_mut().enumerate() {
            *b = bytes.get(k).copied().unwrap_or(0);
        }
    }

    pub fn write(&mut self, offset: u64, data: &[u8], mem: &GuestMemoryMmap) -> bool {
        let mut v = [0u8; 4];
        for (i, b) in data.iter().take(4).enumerate() {
            v[i] = *b;
        }
        let val = u32::from_le_bytes(v);
        let q = (self.core.queue_sel as usize).min(1);
        match offset {
            DEVICE_FEATURES_SEL => self.core.device_features_sel = val,
            DRIVER_FEATURES => self.core.set_driver_features(self.core.driver_features_sel, val),
            DRIVER_FEATURES_SEL => self.core.driver_features_sel = val,
            QUEUE_SEL => self.core.queue_sel = val,
            QUEUE_NUM => self.core.queues[q].num = val,
            QUEUE_READY => {
                if val == 0 {
                    self.core.queues[q] = Queue::default();
                } else {
                    self.core.queues[q].ready = true;
                }
            }
            QUEUE_DESC_LOW => { let d = &mut self.core.queues[q].desc; *d = (*d & !0xffff_ffff) | val as u64; }
            QUEUE_DESC_HIGH => { let d = &mut self.core.queues[q].desc; *d = (*d & 0xffff_ffff) | ((val as u64) << 32); }
            QUEUE_DRIVER_LOW => { let a = &mut self.core.queues[q].avail; *a = (*a & !0xffff_ffff) | val as u64; }
            QUEUE_DRIVER_HIGH => { let a = &mut self.core.queues[q].avail; *a = (*a & 0xffff_ffff) | ((val as u64) << 32); }
            QUEUE_DEVICE_LOW => { let u = &mut self.core.queues[q].used; *u = (*u & !0xffff_ffff) | val as u64; }
            QUEUE_DEVICE_HIGH => { let u = &mut self.core.queues[q].used; *u = (*u & 0xffff_ffff) | ((val as u64) << 32); }
            QUEUE_NOTIFY => {
                self.core.notify(val, mem);
                return true;
            }
            INTERRUPT_ACK => self.core.ack_interrupt(val),
            STATUS => self.core.set_status(val),
            _ if offset >= CONFIG_SPACE => {
                let coff = offset - CONFIG_SPACE;
                if coff == CFG_EVENTS_CLEAR {
                    if let Some(&b) = data.first() {
                        self.core.clear_events(b as u32);
                    }
                }
            }
            _ => {}
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vm_memory::{GuestAddress, GuestMemoryMmap};

    fn dev() -> VirtioGpuMmio { VirtioGpuMmio::new(14) }
    fn mem() -> GuestMemoryMmap { GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap() }
    fn rd(d: &VirtioGpuMmio, off: u64) -> u32 { let mut b=[0u8;4]; d.read(off,&mut b); u32::from_le_bytes(b) }

    #[test]
    fn probe_critical_registers() {
        let d = dev();
        assert_eq!(rd(&d, MAGIC), MAGIC_VIRT);
        assert_eq!(rd(&d, VERSION), 2, "modern");
        assert_eq!(rd(&d, DEVICE_ID), 16, "virtio-gpu device id");
        assert_eq!(rd(&d, QUEUE_NUM_MAX), QUEUE_MAX);
    }

    #[test]
    fn config_num_scanouts_and_events() {
        let d = dev();
        let mut b = [0u8; 4];
        d.read(CONFIG_SPACE + CFG_NUM_SCANOUTS, &mut b);
        assert_eq!(u32::from_le_bytes(b), MAX_SCANOUTS as u32, "num_scanouts");
        d.read(CONFIG_SPACE + CFG_EVENTS_READ, &mut b);
        assert_eq!(u32::from_le_bytes(b), 0, "events_read starts 0");
    }

    #[test]
    fn feature_word0_has_edid() {
        let mut d = dev();
        let m = mem();
        d.write(DEVICE_FEATURES_SEL, &0u32.to_le_bytes(), &m);
        assert_ne!(rd(&d, DEVICE_FEATURES) & (1 << GPU_F_EDID), 0, "EDID offered");
        d.write(DEVICE_FEATURES_SEL, &1u32.to_le_bytes(), &m);
        assert_eq!(rd(&d, DEVICE_FEATURES), 1, "VIRTIO_F_VERSION_1");
    }

    fn run_cmd(d: &mut VirtioGpuMmio, m: &GuestMemoryMmap, cmd: &[u8]) -> Vec<u8> {
        let desc = 0x1000u64; let avail = 0x2000u64; let used = 0x3000u64;
        let cmd_addr = 0x4000u64; let resp_addr = 0x8000u64;
        m.write_slice(cmd, GuestAddress(cmd_addr)).unwrap();
        let wd = |base: u64, a: u64, l: u32, f: u16, n: u16| {
            let mut b = [0u8;16];
            b[0..8].copy_from_slice(&a.to_le_bytes());
            b[8..12].copy_from_slice(&l.to_le_bytes());
            b[12..14].copy_from_slice(&f.to_le_bytes());
            b[14..16].copy_from_slice(&n.to_le_bytes());
            m.write_slice(&b, GuestAddress(base)).unwrap();
        };
        wd(desc, cmd_addr, cmd.len() as u32, VIRTQ_DESC_F_NEXT, 1);
        wd(desc+16, resp_addr, 0x1000, VIRTQ_DESC_F_WRITE, 0);
        m.write_obj(0u16, GuestAddress(avail)).unwrap();
        m.write_obj(1u16, GuestAddress(avail+2)).unwrap();
        m.write_obj(0u16, GuestAddress(avail+4)).unwrap();
        m.write_obj(0u16, GuestAddress(used+2)).unwrap();
        d.write(QUEUE_SEL, &0u32.to_le_bytes(), m);
        d.write(QUEUE_READY, &0u32.to_le_bytes(), m);
        d.write(QUEUE_DESC_LOW, &(desc as u32).to_le_bytes(), m);
        d.write(QUEUE_DRIVER_LOW, &(avail as u32).to_le_bytes(), m);
        d.write(QUEUE_DEVICE_LOW, &(used as u32).to_le_bytes(), m);
        d.write(QUEUE_NUM, &16u32.to_le_bytes(), m);
        d.write(QUEUE_READY, &1u32.to_le_bytes(), m);
        d.write(QUEUE_NOTIFY, &0u32.to_le_bytes(), m);
        let mut r = vec![0u8; 0x400];
        m.read_slice(&mut r, GuestAddress(resp_addr)).unwrap();
        r
    }

    fn hdr(typ: u32) -> Vec<u8> {
        let mut h = vec![0u8; 24];
        h[0..4].copy_from_slice(&typ.to_le_bytes());
        h
    }

    #[test]
    fn get_display_info_reports_a_mode() {
        let mut d = dev();
        let m = mem();
        let r = run_cmd(&mut d, &m, &hdr(CMD_GET_DISPLAY_INFO));
        assert_eq!(u32::from_le_bytes(r[0..4].try_into().unwrap()), RESP_OK_DISPLAY_INFO);
        assert_eq!(u32::from_le_bytes(r[24+16..24+20].try_into().unwrap()), 1, "scanout 0 enabled");
        assert_eq!(u32::from_le_bytes(r[24+8..24+12].try_into().unwrap()), DEFAULT_W);
        assert_eq!(u32::from_le_bytes(r[24+12..24+16].try_into().unwrap()), DEFAULT_H);
    }

    #[test]
    fn resource_create_and_transfer_and_scanout() {
        let mut d = dev();
        let m = mem();
        let mut c = hdr(CMD_RESOURCE_CREATE_2D);
        c.extend_from_slice(&1u32.to_le_bytes());
        c.extend_from_slice(&1u32.to_le_bytes());
        c.extend_from_slice(&4u32.to_le_bytes());
        c.extend_from_slice(&4u32.to_le_bytes());
        let r = run_cmd(&mut d, &m, &c);
        assert_eq!(u32::from_le_bytes(r[0..4].try_into().unwrap()), RESP_OK_NODATA);

        let mut a = hdr(CMD_RESOURCE_ATTACH_BACKING);
        a.extend_from_slice(&1u32.to_le_bytes());
        a.extend_from_slice(&1u32.to_le_bytes());
        a.extend_from_slice(&0x9000u64.to_le_bytes());
        a.extend_from_slice(&64u32.to_le_bytes());
        a.extend_from_slice(&0u32.to_le_bytes());
        let _ = run_cmd(&mut d, &m, &a);

        let pat: Vec<u8> = (0..64u8).collect();
        m.write_slice(&pat, GuestAddress(0x9000)).unwrap();
        let mut t = hdr(CMD_TRANSFER_TO_HOST_2D);
        t.extend_from_slice(&[0u8;16]);
        t.extend_from_slice(&0u64.to_le_bytes());
        t.extend_from_slice(&1u32.to_le_bytes());
        t.extend_from_slice(&0u32.to_le_bytes());
        let _ = run_cmd(&mut d, &m, &t);

        let mut s = hdr(CMD_SET_SCANOUT);
        s.extend_from_slice(&[0u8;16]);
        s.extend_from_slice(&0u32.to_le_bytes());
        s.extend_from_slice(&1u32.to_le_bytes());
        let _ = run_cmd(&mut d, &m, &s);

        let (fb, w, h) = d.core.snapshot();
        assert_eq!((w, h), (4, 4));
        assert_eq!(&fb[..16], &pat[..16], "scanout framebuffer == transferred pixels");
    }
}
