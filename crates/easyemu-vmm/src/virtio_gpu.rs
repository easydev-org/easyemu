//! A virtio-gpu device (2D only) behind a virtio-mmio transport.
//!
//! SCOPE: the 2D command set qemu's `virtio-gpu` implements over the modern (version 2) virtio-mmio
//! transport, with the config space and the command/response wire format from
//! `include/standard-headers/linux/virtio_gpu.h` and the handlers in `hw/display/virtio-gpu.c`.
//! Control queue = queue 0, cursor queue = queue 1 (virtio-gpu 1.2: controlq + cursorq).
//!
//! WHAT IS MODELED: per-resource 2D backing store (guest-pages attached via ATTACH_BACKING, filled by
//! TRANSFER_TO_HOST_2D), a scanout->resource mapping (SET_SCANOUT), GET_DISPLAY_INFO reflecting the
//! enabled scanouts, GET_EDID, GET_CAPSET_INFO, and RESOURCE_FLUSH. The composed framebuffer of the
//! active scanout is kept host-side (`framebuffer()`) so a display backend (VNC) can read it - the GPU
//! model is the reference part; presenting pixels is a separate concern.
//!
//! NOT MODELED (and not advertised): VIRGL/3D (`VIRTIO_GPU_F_VIRGL`), RESOURCE_BLOB, UUID,
//! CONTEXT_INIT, RSS. A guest that only needs a 2D framebuffer (fbcon / X / DRM modeset) works; 3D
//! acceleration is out of scope just as it is for qemu without `-vga virtio-gl`.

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

const MAGIC_VIRT: u32 = 0x7472_6976;
const DEVICE_ID_GPU: u32 = 16;
const VENDOR: u32 = 0x4541_5359; // "EASY"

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

const MAX_SCANOUTS: usize = 1; // one display, like a microvm's single virtio-gpu head
const DEFAULT_W: u32 = 1024;
const DEFAULT_H: u32 = 768;

const VIRTQ_DESC_F_NEXT: u16 = 1;
const VIRTQ_DESC_F_WRITE: u16 = 2;
const VIRTQ_DESC_F_INDIRECT: u16 = 4;
const QUEUE_MAX: u32 = 256;

#[derive(Clone, Copy)]
struct Desc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[derive(Default, Clone, Copy)]
struct Queue {
    num: u32,
    ready: bool,
    desc: u64,
    avail: u64,
    used: u64,
    last_avail: u16,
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

pub struct VirtioGpuMmio {
    device_features_sel: u32,
    driver_features: u64,
    driver_features_sel: u32,
    queue_sel: u32,
    queues: [Queue; 2], // 0 = control, 1 = cursor
    interrupt_status: u32,
    status: u32,
    config_generation: u32,
    events_read: u32,
    resources: std::collections::BTreeMap<u32, Resource2D>,
    /// scanout id -> resource id (0 = none).
    scanouts: [u32; MAX_SCANOUTS],
    /// The composed framebuffer of scanout 0 (what a display backend would show).
    fb: Vec<u8>,
    fb_w: u32,
    fb_h: u32,
    pub gsi: u32,
    pub irq_pending: bool,
    pub deassert: bool,
}

impl VirtioGpuMmio {
    pub fn new(gsi: u32) -> Self {
        VirtioGpuMmio {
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
            fb: vec![0u8; (DEFAULT_W * DEFAULT_H * 4) as usize],
            fb_w: DEFAULT_W,
            fb_h: DEFAULT_H,
            gsi,
            irq_pending: false,
            deassert: false,
        }
    }

    /// The current framebuffer (BGRA, fb_w*fb_h*4). A display backend (VNC) reads this.
    pub fn framebuffer(&self) -> (&[u8], u32, u32) {
        (&self.fb, self.fb_w, self.fb_h)
    }

    pub fn read(&self, offset: u64, data: &mut [u8]) {
        let val: u32 = match offset {
            MAGIC => MAGIC_VIRT,
            VERSION => 2,
            DEVICE_ID => DEVICE_ID_GPU,
            VENDOR_ID => VENDOR,
            QUEUE_NUM_MAX => QUEUE_MAX,
            // qemu virtio-mmio returns -1 for SHM length = "no shared-memory region". The Linux
            // virtio_gpu driver treats any other value as an existing host-visible blob region and
            // fails probe with -EBUSY trying to reserve it. So report -1 (we advertise no blob).
            SHM_LEN_LOW | SHM_LEN_HIGH => 0xFFFF_FFFF,
            INTERRUPT_STATUS => self.interrupt_status,
            STATUS => self.status,
            CONFIG_GENERATION => self.config_generation,
            DEVICE_FEATURES => self.device_features(),
            _ if offset >= CONFIG_SPACE => {
                let cfg = self.config_bytes();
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
        let q = (self.queue_sel as usize).min(1);
        match offset {
            DEVICE_FEATURES_SEL => self.device_features_sel = val,
            DRIVER_FEATURES => {
                if self.driver_features_sel == 0 {
                    self.driver_features = (self.driver_features & !0xffff_ffff) | val as u64;
                } else {
                    self.driver_features = (self.driver_features & 0xffff_ffff) | ((val as u64) << 32);
                }
            }
            DRIVER_FEATURES_SEL => self.driver_features_sel = val,
            QUEUE_SEL => self.queue_sel = val,
            QUEUE_NUM => self.queues[q].num = val,
            QUEUE_READY => {
                if val == 0 {
                    self.queues[q] = Queue::default();
                } else {
                    self.queues[q].ready = true;
                }
            }
            QUEUE_DESC_LOW => { let d = &mut self.queues[q].desc; *d = (*d & !0xffff_ffff) | val as u64; }
            QUEUE_DESC_HIGH => { let d = &mut self.queues[q].desc; *d = (*d & 0xffff_ffff) | ((val as u64) << 32); }
            QUEUE_DRIVER_LOW => { let a = &mut self.queues[q].avail; *a = (*a & !0xffff_ffff) | val as u64; }
            QUEUE_DRIVER_HIGH => { let a = &mut self.queues[q].avail; *a = (*a & 0xffff_ffff) | ((val as u64) << 32); }
            QUEUE_DEVICE_LOW => { let u = &mut self.queues[q].used; *u = (*u & !0xffff_ffff) | val as u64; }
            QUEUE_DEVICE_HIGH => { let u = &mut self.queues[q].used; *u = (*u & 0xffff_ffff) | ((val as u64) << 32); }
            QUEUE_NOTIFY => {
                // virtio 1.2 4.2.2.2: the VALUE written to QueueNotify is the virtqueue index. Dispatch
                // on it, not on queue_sel (which is merely "the register bank currently selected").
                // queue 0 = controlq, queue 1 = cursorq.
                if val == 0 {
                    self.process_control(mem);
                } else {
                    self.process_cursor(mem);
                }
                return true;
            }
            INTERRUPT_ACK => {
                self.interrupt_status &= !val;
                if self.interrupt_status == 0 {
                    self.irq_pending = false;
                    self.deassert = true;
                }
            }
            STATUS => {
                self.status = val;
                if val == 0 {
                    self.queues = [Queue::default(); 2];
                }
            }
            _ if offset >= CONFIG_SPACE => {
                // events_clear is writable (virtio-gpu 1.2 5.7.4): the driver clears the event queue.
                let coff = offset - CONFIG_SPACE;
                if coff == CFG_EVENTS_CLEAR {
                    if let Some(&b) = data.first() {
                        self.events_read &= !(b as u32);
                    }
                }
            }
            _ => {}
        }
        false
    }

    fn device_features(&self) -> u32 {
        match self.device_features_sel {
            0 => 1u32 << GPU_F_EDID, // EDID only (2D is the base; no VIRGL/BLOB/UUID)
            1 => 1,                  // VIRTIO_F_VERSION_1
            _ => 0,
        }
    }

    fn config_bytes(&self) -> [u8; CFG_LEN as usize] {
        let mut c = [0u8; CFG_LEN as usize];
        c[CFG_EVENTS_READ as usize..CFG_EVENTS_READ as usize + 4]
            .copy_from_slice(&self.events_read.to_le_bytes());
        c[CFG_NUM_SCANOUTS as usize..CFG_NUM_SCANOUTS as usize + 4]
            .copy_from_slice(&(MAX_SCANOUTS as u32).to_le_bytes());
        c[CFG_NUM_CAPSETS as usize..CFG_NUM_CAPSETS as usize + 4].copy_from_slice(&0u32.to_le_bytes());
        c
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
        if std::env::var("EASYEMU_GPUDBG").is_ok() {
            tracing::info!(avail_idx, last = self.queues[0].last_avail, "gpu ctrl avail");
        }
        while self.queues[0].last_avail != avail_idx {
            let slot = (self.queues[0].last_avail % q.num as u16) as u64;
            let mut hb = [0u8; 2];
            mem.read_slice(&mut hb, GuestAddress(q.avail + 4 + slot * 2)).ok();
            let head = u16::from_le_bytes(hb);
            let chain = self.collect_chain(mem, &q, head);
            let mut used_len = 0u32;
            if let Some(resp) = self.handle_cmd(mem, &chain) {
                // Write the response into the first writable descriptor.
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

    /// Read the request header (type) from the first readable descriptor. Returns (type, cmd bytes).
    fn read_cmd(&self, mem: &GuestMemoryMmap, chain: &[Desc]) -> Vec<u8> {
        let first = match chain.iter().find(|d| d.flags & VIRTQ_DESC_F_WRITE == 0) {
            Some(d) => d,
            None => return Vec::new(),
        };
        let mut buf = vec![0u8; first.len as usize];
        let _ = mem.read_slice(&mut buf, GuestAddress(first.addr));
        buf
    }

    fn handle_cmd(&mut self, mem: &GuestMemoryMmap, chain: &[Desc]) -> Option<Vec<u8>> {
        let cmd = self.read_cmd(mem, chain);
        if cmd.len() < 4 {
            return None;
        }
        let typ = u32::from_le_bytes(cmd[0..4].try_into().unwrap());
        // Response header: type(4) flags(4) fence_id(8) ctx_id(4) ring_idx(1) pad(3) = 24 bytes.
        let mut resp = vec![0u8; 24];
        let ok_type:
            u32 = match typ {
            CMD_GET_DISPLAY_INFO => {
                // struct virtio_gpu_resp_display_info: hdr(24) + pmodes[MAX_SCANOUTS]{rect(16)+enabled(4)+flags(4)}
                let mut r = vec![0u8; 24 + MAX_SCANOUTS * 24];
                r[24 + 8..24 + 12].copy_from_slice(&self.fb_w.to_le_bytes()); // pmodes[0].r.width
                r[24 + 12..24 + 16].copy_from_slice(&self.fb_h.to_le_bytes()); // pmodes[0].r.height
                r[24 + 16..24 + 20].copy_from_slice(&1u32.to_le_bytes()); // enabled
                RESP_OK_DISPLAY_INFO
            }
            CMD_GET_EDID => {
                // struct virtio_gpu_resp_edid: hdr(24) + size(4) + pad(4) + edid[1024]
                let mut r = vec![0u8; 24 + 8 + 1024];
                r[24..28].copy_from_slice(&0u32.to_le_bytes()); // size = 0 (no EDID blob)
                RESP_OK_EDID
            }
            CMD_GET_CAPSET_INFO => {
                // struct virtio_gpu_resp_capset_info: hdr(24) + capset_id(4)+maxver(4)+maxsize(4)+pad(4)
                vec![0u8; 24 + 16]; // num_capsets = 0, so this should not be called; return zeros
                RESP_OK_CAPSET_INFO
            }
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
                    // entries follow the header: struct virtio_gpu_mem_entry{addr u64,len u32,pad u32}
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
                // hdr(24) + rect(16) + scanout_id(4) + resource_id(4)
                if cmd.len() >= 48 {
                    let scanout = u32::from_le_bytes(cmd[40..44].try_into().unwrap()) as usize;
                    let rid = u32::from_le_bytes(cmd[44..48].try_into().unwrap());
                    if scanout < MAX_SCANOUTS {
                        self.scanouts[scanout] = rid;
                        // Compose the framebuffer from the resource if present.
                        if let Some(r) = self.resources.get(&rid) {
                            self.fb_w = r.width;
                            self.fb_h = r.height;
                            self.fb = r.pixels.clone();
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
                // hdr(24) + rect(16) + offset u64(8) + resource_id u32(4) + pad(4)
                if cmd.len() >= 56 {
                    let rid = u32::from_le_bytes(cmd[48..52].try_into().unwrap());
                    if let Some(r) = self.resources.get_mut(&rid) {
                        // Copy from the attached guest backing into the resource's pixels.
                        copy_backing_to_pixels(mem, r);
                        RESP_OK_NODATA
                    } else {
                        RESP_ERR_INVALID_RESOURCE_ID
                    }
                } else {
                    RESP_ERR_INVALID_PARAMETER
                }
            }
            CMD_RESOURCE_FLUSH => {
                // Re-compose scanout framebuffer if the flushed resource is the active scanout.
                if cmd.len() >= 44 {
                    let rid = u32::from_le_bytes(cmd[40..44].try_into().unwrap());
                    if self.scanouts[0] == rid {
                        if let Some(r) = self.resources.get(&rid) {
                            self.fb_w = r.width;
                            self.fb_h = r.height;
                            self.fb = r.pixels.clone();
                        }
                    }
                }
                RESP_OK_NODATA
            }
            _ => RESP_ERR_UNSPEC,
        };
        resp[0..4].copy_from_slice(&ok_type.to_le_bytes());
        // Echo the fence_id/ctx from the request so a fencing driver is satisfied.
        if cmd.len() >= 24 {
            resp[4..8].copy_from_slice(&cmd[4..8]); // flags
            resp[8..16].copy_from_slice(&cmd[8..16]); // fence_id
            resp[16..20].copy_from_slice(&cmd[20..24]); // ctx_id (cmd offset 20)
        }
        // For display-info/edid the response body was already built above with the right size; but we
        // overwrote with a plain `resp` above. Rebuild is needed, so return the earlier-sized body.
        Some(self.build_full_response(typ, resp))
    }

    /// Rebuild the full response with correct body size (handle_cmd computed the type; the body was
    /// constructed in-place into local buffers, so re-emit here matching qemu's struct sizes).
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
            _ => hdr, // NODATA (24 bytes) or an error type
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

    /// Drive a full control-queue round trip: build a command chain in guest memory (cmd desc ->
    /// resp desc), notify, and read the response the device posts.
    fn run_cmd(d: &mut VirtioGpuMmio, m: &GuestMemoryMmap, cmd: &[u8]) -> Vec<u8> {
        // Layout: desc ring @0x1000, avail @0x2000, used @0x3000, cmd @0x4000, resp @0x8000.
        let desc = 0x1000u64; let avail = 0x2000u64; let used = 0x3000u64;
        let cmd_addr = 0x4000u64; let resp_addr = 0x8000u64;
        m.write_slice(cmd, GuestAddress(cmd_addr)).unwrap();
        // desc[0]: cmd (read), NEXT -> 1 ; desc[1]: resp (write)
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
        // avail: flags=0 idx=1 ring[0]=0
        m.write_obj(0u16, GuestAddress(avail)).unwrap();
        m.write_obj(1u16, GuestAddress(avail+2)).unwrap();
        m.write_obj(0u16, GuestAddress(avail+4)).unwrap();
        // used idx=0
        m.write_obj(0u16, GuestAddress(used+2)).unwrap();
        // program queue 0 (reset first so last_avail starts at 0 for this command batch)
        d.write(QUEUE_SEL, &0u32.to_le_bytes(), m);
        d.write(QUEUE_READY, &0u32.to_le_bytes(), m);
        d.write(QUEUE_DESC_LOW, &(desc as u32).to_le_bytes(), m);
        d.write(QUEUE_DRIVER_LOW, &(avail as u32).to_le_bytes(), m);
        d.write(QUEUE_DEVICE_LOW, &(used as u32).to_le_bytes(), m);
        d.write(QUEUE_NUM, &16u32.to_le_bytes(), m);
        d.write(QUEUE_READY, &1u32.to_le_bytes(), m);
        d.write(QUEUE_NOTIFY, &0u32.to_le_bytes(), m);
        // read response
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
        // pmodes[0].enabled at 24+16.
        assert_eq!(u32::from_le_bytes(r[24+16..24+20].try_into().unwrap()), 1, "scanout 0 enabled");
        // width at 24+8, height at 24+12.
        assert_eq!(u32::from_le_bytes(r[24+8..24+12].try_into().unwrap()), DEFAULT_W);
        assert_eq!(u32::from_le_bytes(r[24+12..24+16].try_into().unwrap()), DEFAULT_H);
    }

    #[test]
    fn resource_create_and_transfer_and_scanout() {
        let mut d = dev();
        let m = mem();
        // RESOURCE_CREATE_2D: hdr + rid + format + w + h
        let mut c = hdr(CMD_RESOURCE_CREATE_2D);
        c.extend_from_slice(&1u32.to_le_bytes()); // resource_id
        c.extend_from_slice(&1u32.to_le_bytes()); // format BGRA
        c.extend_from_slice(&4u32.to_le_bytes()); // w
        c.extend_from_slice(&4u32.to_le_bytes()); // h
        let r = run_cmd(&mut d, &m, &c);
        assert_eq!(u32::from_le_bytes(r[0..4].try_into().unwrap()), RESP_OK_NODATA);

        // ATTACH_BACKING: hdr + rid + nr + one entry{addr,len,pad}
        let mut a = hdr(CMD_RESOURCE_ATTACH_BACKING);
        a.extend_from_slice(&1u32.to_le_bytes()); // rid
        a.extend_from_slice(&1u32.to_le_bytes()); // nr entries
        a.extend_from_slice(&0x9000u64.to_le_bytes()); // addr
        a.extend_from_slice(&64u32.to_le_bytes()); // len
        a.extend_from_slice(&0u32.to_le_bytes()); // pad
        let _ = run_cmd(&mut d, &m, &a);

        // Fill the backing with a known pattern, then TRANSFER_TO_HOST_2D.
        let pat: Vec<u8> = (0..64u8).collect();
        m.write_slice(&pat, GuestAddress(0x9000)).unwrap();
        let mut t = hdr(CMD_TRANSFER_TO_HOST_2D);
        t.extend_from_slice(&[0u8;16]); // rect
        t.extend_from_slice(&0u64.to_le_bytes()); // offset
        t.extend_from_slice(&1u32.to_le_bytes()); // rid
        t.extend_from_slice(&0u32.to_le_bytes()); // pad
        let _ = run_cmd(&mut d, &m, &t);

        // SET_SCANOUT: hdr + rect(16) + scanout_id + rid
        let mut s = hdr(CMD_SET_SCANOUT);
        s.extend_from_slice(&[0u8;16]); // rect
        s.extend_from_slice(&0u32.to_le_bytes()); // scanout 0
        s.extend_from_slice(&1u32.to_le_bytes()); // rid
        let _ = run_cmd(&mut d, &m, &s);

        // The composed framebuffer now holds the transferred pattern.
        let (fb, w, h) = d.framebuffer();
        assert_eq!((w, h), (4, 4));
        assert_eq!(&fb[..16], &pat[..16], "scanout framebuffer == transferred pixels");
    }
}
