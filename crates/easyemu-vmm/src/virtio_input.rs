//! A modern virtio-input device over virtio-mmio (keyboard + tablet), with events fed from the VNC
//! input path. This is transport-agnostic — virtio-input works over MMIO exactly like virtio-gpu, so a
//! microvm can have keyboard/mouse (it is NOT PC-only).
//!
//! THE MODEL (virtio 1.2 §5.8): the guest driver posts EMPTY buffers on the event virtqueue (queue 0).
//! The device fills each buffer with one or more `struct virtio_input_event { u16 type; u16 code;
//! u32 value; }` (8 bytes, little-endian) and puts it on the used ring — but ONLY when it has events.
//! Empty buffers stay pending in the avail ring, so the device keeps its own `last_avail` cursor and
//! advances it only for buffers it actually fills. (This is why we drive the split ring by hand here
//! instead of `virtio_ring::drain`, which would consume every posted buffer.)
//!
//! The guest binds it via the DSDT (LNRO0005 UID) + its normal virtio-mmio discovery; the kernel's
//! `virtio_input` driver then creates /dev/input/eventN. NOTE: that requires CONFIG_VIRTIO_INPUT in the
//! guest kernel — a kernel-side prerequisite tracked separately.

use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

use crate::virtio_ring::{QUEUE_MAX, Ring};

pub const MAGIC_VIRT: u32 = 0x7472_6976;
pub const DEVICE_ID_INPUT: u32 = 18;
const VENDOR: u32 = 0x1af4;

// MMIO transport register offsets (virtio 1.2 §4.2.2).
const MAGIC: u64 = 0x000;
const VERSION: u64 = 0x004;
const DEVICE_ID_REG: u64 = 0x008;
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
const CONFIG_GENERATION: u64 = 0x0fc;
const CONFIG_SPACE: u64 = 0x100;

// virtio_input_config selectors (linux/virtio_input.h).
const CFG_ID_NAME: u8 = 0x01;
const CFG_ID_SERIAL: u8 = 0x02;
const CFG_ID_IDS: u8 = 0x03;
const CFG_PROP_BITS: u8 = 0x10;
const CFG_EV_BITS: u8 = 0x11;
const CFG_ABS_BITS: u8 = 0x12;
const CFG_KEY_BITS: u8 = 0x13;
const CFG_REL_BITS: u8 = 0x14;

// Linux input event types/codes (uapi/linux/input-event-codes.h).
const EV_SYN: u16 = 0x00;
const EV_KEY: u16 = 0x01;
const EV_REL: u16 = 0x02;
const EV_ABS: u16 = 0x03;
const SYN_REPORT: u16 = 0;
const ABS_X: u16 = 0x00;
const ABS_Y: u16 = 0x01;
const REL_X: u16 = 0x00;
const REL_Y: u16 = 0x01;

/// One virtio_input_event (8 bytes on the wire).
#[derive(Clone, Copy, Debug)]
pub struct InputEvent {
    pub type_: u16,
    pub code: u16,
    pub value: u32,
}

impl InputEvent {
    pub fn key(code: u16, down: bool) -> Self {
        InputEvent { type_: EV_KEY, code, value: if down { 1 } else { 0 } }
    }
    pub fn syn() -> Self { InputEvent { type_: EV_SYN, code: SYN_REPORT, value: 0 } }
    pub fn abs(code: u16, v: u32) -> Self { InputEvent { type_: EV_ABS, code, value: v } }
    pub fn rel(code: u16, v: u32) -> Self { InputEvent { type_: EV_REL, code, value: v } }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum InputKind {
    Keyboard,
    Tablet,
    Mouse,
}

pub struct VirtioInput {
    kind: InputKind,
    device_features_sel: u32,
    driver_features: u64,
    driver_features_sel: u32,
    queue_sel: u32,
    pub ring: Ring,
    interrupt_status: u32,
    status: u32,
    config_generation: u32,
    /// The driver-written config selector/subsel (virtio_input_config.select/subsel).
    cfg_select: u8,
    cfg_subsel: u8,
    /// Pending events to deliver to the guest (filled from VNC).
    pub pending: std::collections::VecDeque<InputEvent>,
    /// Our own avail cursor — advanced only when we actually fill a buffer (buffers stay pending).
    last_avail: u16,
    pub gsi: u32,
    pub irq_pending: bool,
    pub deassert: bool,
}

impl VirtioInput {
    pub fn new(kind: InputKind, gsi: u32) -> Self {
        VirtioInput {
            kind,
            device_features_sel: 0,
            driver_features: 0,
            driver_features_sel: 0,
            queue_sel: 0,
            ring: Ring::new(),
            interrupt_status: 0,
            status: 0,
            config_generation: 0,
            cfg_select: 0,
            cfg_subsel: 0,
            pending: std::collections::VecDeque::new(),
            last_avail: 0,
            gsi,
            irq_pending: false,
            deassert: false,
        }
    }

    fn device_features(&self, sel: u32) -> u32 {
        match sel {
            0 => 0,
            // word 1: VIRTIO_F_VERSION_1 (bit 32 overall = bit 0 here). virtio-input requires virtio 1.0.
            1 => 1 << 0,
            _ => 0,
        }
    }

    /// Build the 136-byte virtio_input_config for the current (select, subsel).
    fn config_bytes(&self) -> Vec<u8> {
        let mut c = vec![0u8; 136];
        // select/subsel/size are returned from the *device's* copy of what the driver selected; the
        // driver writes select/subsel to config space (handled in `write`), then reads this.
        c[0] = self.cfg_select;
        c[1] = self.cfg_subsel;
        // Fill the union (starting at byte 8).
        let u = &mut c[8..];
        match self.cfg_select {
            CFG_ID_NAME => {
                let name = match self.kind {
                    InputKind::Keyboard => b"easyemu-keyboard".as_slice(),
                    InputKind::Tablet => b"easyemu-tablet".as_slice(),
                    InputKind::Mouse => b"easyemu-mouse".as_slice(),
                };
                let n = name.len().min(127);
                u[..n].copy_from_slice(&name[..n]);
                c[2] = (n + 1) as u8; // size includes NUL
            }
            CFG_ID_SERIAL => {
                let s = b"easyemu";
                u[..s.len()].copy_from_slice(s);
                c[2] = (s.len() + 1) as u8;
            }
            CFG_ID_IDS => {
                // bus=0x03 (VIRTIO_ID_INPUT_BUS_VIRTIO), vendor/product/version = 0.
                u[0] = 0x03;
                c[2] = 8;
            }
            CFG_PROP_BITS => { c[2] = 1; }
            CFG_EV_BITS => {
                // EV_SYN + EV_KEY (+ EV_ABS for tablet, EV_REL for mouse).
                let mut bm = [0u8; 128];
                let mut set = |t: u16| { bm[(t / 8) as usize] |= 1u8 << (t % 8); };
                set(EV_SYN); set(EV_KEY);
                match self.kind { InputKind::Tablet => set(EV_ABS), InputKind::Mouse => set(EV_REL), _ => {} }
                u[..128].copy_from_slice(&bm);
                c[2] = 128; // whole bitmap
            }
            CFG_ABS_BITS if self.kind == InputKind::Tablet => {
                // Only report ABS_X if subsel==ABS_X (the driver queries per-axis to build the bitmap).
                let mut bm = [0u8; 128];
                if self.cfg_subsel == ABS_X as u8 { bm[0] |= 1; }
                if self.cfg_subsel == ABS_Y as u8 { bm[0] |= 2; }
                u[..128].copy_from_slice(&bm);
                c[2] = 128;
            }
            CFG_REL_BITS if self.kind == InputKind::Mouse => {
                let mut bm = [0u8; 128];
                bm[0] |= 0x1 | 0x2; // REL_X, REL_Y
                u[..128].copy_from_slice(&bm);
                c[2] = 128;
            }
            CFG_KEY_BITS => {
                // Provide an "all keys supported" bitmap for the key range the driver asks about
                // (subsel selects the 128-key page). The kernel's evdev handles unmapped keys fine.
                if self.kind == InputKind::Keyboard {
                    for b in u[..128].iter_mut() { *b = 0xff; }
                    c[2] = 128;
                } else {
                    c[2] = 0;
                }
            }
            _ => { c[2] = 0; }
        }
        c
    }

    pub fn read(&self, offset: u64, data: &mut [u8]) {
        let val: u32 = match offset {
            MAGIC => MAGIC_VIRT,
            VERSION => 2,
            DEVICE_ID_REG => DEVICE_ID_INPUT,
            VENDOR_ID => VENDOR,
            QUEUE_NUM_MAX => QUEUE_MAX as u32,
            INTERRUPT_STATUS => self.interrupt_status,
            STATUS => self.status,
            CONFIG_GENERATION => self.config_generation,
            DEVICE_FEATURES => self.device_features(self.device_features_sel),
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
        for (i, b) in data.iter().take(4).enumerate() { v[i] = *b; }
        let val = u32::from_le_bytes(v);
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
            QUEUE_NUM => self.ring.set_num(val),
            QUEUE_READY => self.ring.set_ready(val != 0),
            QUEUE_DESC_LOW => { let d = &mut self.ring.desc; *d = (*d & !0xffff_ffff) | val as u64; }
            QUEUE_DESC_HIGH => { let d = &mut self.ring.desc; *d = (*d & 0xffff_ffff) | ((val as u64) << 32); }
            QUEUE_DRIVER_LOW => { let a = &mut self.ring.avail; *a = (*a & !0xffff_ffff) | val as u64; }
            QUEUE_DRIVER_HIGH => { let a = &mut self.ring.avail; *a = (*a & 0xffff_ffff) | ((val as u64) << 32); }
            QUEUE_DEVICE_LOW => { let u = &mut self.ring.used; *u = (*u & !0xffff_ffff) | val as u64; }
            QUEUE_DEVICE_HIGH => { let u = &mut self.ring.used; *u = (*u & 0xffff_ffff) | ((val as u64) << 32); }
            QUEUE_NOTIFY => { self.flush_events(mem); return true; }
            INTERRUPT_ACK => {
                self.interrupt_status &= !val;
                if self.interrupt_status == 0 { self.irq_pending = false; self.deassert = true; }
            }
            STATUS => {
                self.status = val;
                if val == 0 { self.ring = Ring::new(); self.last_avail = 0; }
            }
            _ if offset >= CONFIG_SPACE => {
                // Driver writes select (byte 0) and subsel (byte 1) of virtio_input_config.
                let coff = (offset - CONFIG_SPACE) as usize;
                if coff < 2 {
                    if let Some(&b) = data.first() {
                        if coff == 0 { self.cfg_select = b; } else { self.cfg_subsel = b; }
                    }
                }
            }
            _ => {}
        }
        false
    }

    /// Deliver pending events into guest-posted event buffers. Advances `last_avail` only for buffers
    /// we fill. Leftover empty buffers stay pending. Returns true if any used entry was posted.
    pub fn flush_events(&mut self, mem: &GuestMemoryMmap) -> bool {
        if !self.ring.ready || self.ring.num == 0 || self.pending.is_empty() { return false; }
        let num = self.ring.num as u16;
        // Read avail idx.
        let mut b = [0u8; 2];
        mem.read_slice(&mut b, GuestAddress(self.ring.avail + 2)).ok();
        let avail_idx = u16::from_le_bytes(b);
        let mut posted = false;
        while self.last_avail != avail_idx && !self.pending.is_empty() {
            let slot = (self.last_avail % num) as u64;
            let mut hb = [0u8; 2];
            mem.read_slice(&mut hb, GuestAddress(self.ring.avail + 4 + slot * 2)).ok();
            let head = u16::from_le_bytes(hb);
            // Collect the writable descriptors of this chain.
            let chain = self.collect_chain(mem, head);
            if chain.is_empty() { self.last_avail = self.last_avail.wrapping_add(1); continue; }
            // Fill buffers with as many events (8 bytes each) as fit, then SYN_REPORT.
            let mut written: u32 = 0;
            let mut wrote_events = false;
            'fill: for d in &chain {
                let cap = (d.len / 8) as usize;
                for _ in 0..cap {
                    if self.pending.is_empty() { break 'fill; }
                    let ev = self.pending.pop_front().unwrap();
                    let rec = event_bytes(&ev);
                    if mem.write_slice(&rec, GuestAddress(d.addr + written as u64)).is_err() { break 'fill; }
                    written += 8; wrote_events = true;
                }
            }
            if wrote_events {
                // Append a SYN_REPORT so the guest input core dispatches the batch.
                let syn = event_bytes(&InputEvent::syn());
                let _ = mem.write_slice(&syn, GuestAddress(chain[0].addr + written as u64));
                written += 8;
                self.post_used(mem, head, written);
                posted = true;
            }
            self.last_avail = self.last_avail.wrapping_add(1);
        }
        if posted {
            self.interrupt_status |= 1;
            self.irq_pending = true;
        }
        posted
    }

    fn collect_chain(&self, mem: &GuestMemoryMmap, head: u16) -> Vec<Desc> {
        let mut out = Vec::new();
        let mut idx = head;
        for _ in 0..QUEUE_MAX {
            let mut b = [0u8; 16];
            if mem.read_slice(&mut b, GuestAddress(self.ring.desc + (idx as u64) * 16)).is_err() { break; }
            let addr = u64::from_le_bytes(b[0..8].try_into().unwrap());
            let len = u32::from_le_bytes(b[8..12].try_into().unwrap());
            let flags = u16::from_le_bytes(b[12..14].try_into().unwrap());
            let next = u16::from_le_bytes(b[14..16].try_into().unwrap());
            out.push(Desc { addr, len });
            if flags & 0x1 == 0 { break; } // no VIRTQ_DESC_F_NEXT
            idx = next;
        }
        out
    }

    fn post_used(&mut self, mem: &GuestMemoryMmap, head: u16, len: u32) {
        let mut b = [0u8; 2];
        mem.read_slice(&mut b, GuestAddress(self.ring.used + 2)).ok();
        let used_idx = u16::from_le_bytes(b);
        let entry = self.ring.used + 4 + (used_idx as u64 % self.ring.num as u64) * 8;
        let _ = mem.write_obj(head as u32, GuestAddress(entry));
        let _ = mem.write_obj(len, GuestAddress(entry + 4));
        let _ = mem.write_obj(used_idx.wrapping_add(1), GuestAddress(self.ring.used + 2));
    }
}

#[derive(Clone, Copy)]
struct Desc { addr: u64, len: u32 }

fn event_bytes(e: &InputEvent) -> [u8; 8] {
    let mut b = [0u8; 8];
    b[0..2].copy_from_slice(&e.type_.to_le_bytes());
    b[2..4].copy_from_slice(&e.code.to_le_bytes());
    b[4..8].copy_from_slice(&e.value.to_le_bytes());
    b
}
