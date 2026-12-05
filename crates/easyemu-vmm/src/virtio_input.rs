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

use crate::virtio_ring::{self, Ring, QUEUE_MAX};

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

// virtio_input_config selectors (include/uapi/linux/virtio_input.h). NOTE: the ONLY selectors are
// UN/ID_NAME/ID_SERIAL/ID_DEVIDS/PROP_BITS/EV_BITS/ABS_INFO. There is no KEY_BITS/REL_BITS/ABS_BITS:
// per-type bitmaps are requested through EV_BITS with `subsel` = the EV_* type, and per-axis range
// through ABS_INFO with `subsel` = the ABS_* code. Getting this wrong (e.g. answering EV_BITS with a
// fixed type bitmap) makes the driver register no keys and the tablet report `min==max` on ABS_X.
const CFG_ID_NAME: u8 = 0x01;
const CFG_ID_SERIAL: u8 = 0x02;
const CFG_ID_DEVIDS: u8 = 0x03;
const CFG_PROP_BITS: u8 = 0x10;
const CFG_EV_BITS: u8 = 0x11;
const CFG_ABS_INFO: u8 = 0x12;

// Linux input event types/codes (uapi/linux/input-event-codes.h).
const EV_SYN: u16 = 0x00;
const EV_KEY: u16 = 0x01;
const EV_REL: u16 = 0x02;
const EV_ABS: u16 = 0x03;
const EV_MSC: u16 = 0x04;
const EV_SW: u16 = 0x05;
const EV_LED: u16 = 0x11;
const EV_SND: u16 = 0x12;
const EV_REP: u16 = 0x14;
const SYN_REPORT: u16 = 0;
const ABS_X: u16 = 0x00;
const ABS_Y: u16 = 0x01;
const REL_X: u16 = 0x00;
const REL_Y: u16 = 0x01;
/// Axis range the tablet reports for ABS_X/ABS_Y (and the range VNC maps pixel coords into). 0..0x7fff
/// is the conventional absolute-pointer range; fuzz/flat/res are 0 (a tablet does not need them).
const ABS_MAX: i32 = 0x7fff;

/// One virtio_input_event (8 bytes on the wire).
#[derive(Clone, Copy, Debug)]
pub struct InputEvent {
    pub type_: u16,
    pub code: u16,
    pub value: u32,
}

impl InputEvent {
    pub fn key(code: u16, down: bool) -> Self {
        InputEvent {
            type_: EV_KEY,
            code,
            value: if down { 1 } else { 0 },
        }
    }
    pub fn syn() -> Self {
        InputEvent {
            type_: EV_SYN,
            code: SYN_REPORT,
            value: 0,
        }
    }
    pub fn abs(code: u16, v: u32) -> Self {
        InputEvent {
            type_: EV_ABS,
            code,
            value: v,
        }
    }
    pub fn rel(code: u16, v: u32) -> Self {
        InputEvent {
            type_: EV_REL,
            code,
            value: v,
        }
    }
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
            CFG_ID_DEVIDS => {
                // struct virtio_input_devids { le16 bustype, vendor, product, version } = 8 bytes.
                // bustype 0x06 = BUS_VIRTIO (the driver also falls back to BUS_VIRTUAL if size < 8).
                let ids: [u8; 8] = [0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
                u[..8].copy_from_slice(&ids);
                c[2] = 8;
            }
            CFG_PROP_BITS => {
                // NO INPUT_PROP bits. MEASURED against qemu's virtio-tablet (hw/input/virtio-input-hid.c):
                // it does not advertise PROP_BITS at all. Setting INPUT_PROP_DIRECT makes libinput treat
                // the device as an internal DIRECT tablet that MUST supply a resolution, and it then
                // rejects ours ("missing tablet capabilities: resolution"). An ordinary absolute
                // pointer (no prop bits) is what qemu presents and what libinput/Xorg accept.
                c[2] = 0;
            }
            CFG_EV_BITS => {
                // `subsel` is the EV_* type whose code bitmap the driver wants. The bitmap is a byte
                // stream: byte b, bit k => code b*8+k. Return 0 (size 0) for a type we do not emit.
                let mut bm = [0u8; 128];
                let nbytes: u8 = match self.cfg_subsel as u16 {
                    // Keyboard: report EV_KEY (all keys) and EV_REP. Tablet: EV_KEY for the buttons
                    // plus EV_ABS. Mouse: EV_KEY + EV_REL. Some SYNs are always implied by EV_SYN
                    // support, which the driver sets itself; it never asks for EV_SYN here.
                    EV_KEY => match self.kind {
                        InputKind::Keyboard => {
                            // All key codes present. The kernel's evdev only cares that the codes we
                            // send are declared; declaring the full range is simplest and harmless
                            // for a KEYBOARD (it has no BTN_TOOL_* ambiguity).
                            for b in bm.iter_mut() {
                                *b = 0xff;
                            }
                            128
                        }
                        _ => {
                            // A POINTER (tablet/mouse) must declare ONLY its button codes. Declaring
                            // the full key range includes BTN_TOOL_PEN/BTN_STYLUS, so libinput
                            // classifies it as a DRAWING TABLET and then rejects it for "missing
                            // tablet capabilities: resolution". MEASURED against qemu's virtio-tablet,
                            // which declares exactly these buttons (hw/input/virtio-input-hid.c
                            // keymap_button): LEFT/RIGHT/MIDDLE, GEAR_UP/DOWN (wheel), SIDE, EXTRA,
                            // TOUCH. We send LEFT/MIDDLE/RIGHT; declaring the wheel/extra here too is
                            // what makes libinput a pointer, not a stylus.
                            let mut set = |code: u16| {
                                bm[(code / 8) as usize] |= 1u8 << (code % 8);
                            };
                            for &c in &[
                                0x110u16, /*BTN_LEFT*/
                                0x111,    /*BTN_RIGHT*/
                                0x112,    /*BTN_MIDDLE*/
                                0x115,    /*BTN_GEAR_UP*/
                                0x116,    /*BTN_GEAR_DOWN*/
                                0x113,    /*BTN_SIDE*/
                                0x114,    /*BTN_EXTRA*/
                                0x14a,    /*BTN_TOUCH*/
                            ] {
                                set(c);
                            }
                            // Highest code is BTN_TOUCH (0x14a = 330) -> byte 41, so 42 bytes.
                            42
                        }
                    },
                    EV_REP => 1, // size 1 with no bits set: just "EV_REP supported"
                    EV_ABS if self.kind == InputKind::Tablet => {
                        bm[(ABS_X / 8) as usize] |= 1 << (ABS_X % 8);
                        bm[(ABS_Y / 8) as usize] |= 1 << (ABS_Y % 8);
                        8 // ABS codes fit in one byte (0..7); no need to ship 128
                    }
                    EV_REL if self.kind == InputKind::Mouse => {
                        bm[(REL_X / 8) as usize] |= 1 << (REL_X % 8);
                        bm[(REL_Y / 8) as usize] |= 1 << (REL_Y % 8);
                        8
                    }
                    _ => 0,
                };
                if nbytes > 0 {
                    u[..128].copy_from_slice(&bm);
                }
                c[2] = nbytes;
            }
            CFG_ABS_INFO if self.kind == InputKind::Tablet => {
                // struct virtio_input_absinfo { le32 min, max, fuzz, flat, res } for axis `subsel`.
                if self.cfg_subsel == ABS_X as u8 || self.cfg_subsel == ABS_Y as u8 {
                    let min = 0i32;
                    let max = ABS_MAX;
                    let (fuzz, flat, res) = (0i32, 0i32, 0i32);
                    u[0..4].copy_from_slice(&min.to_le_bytes());
                    u[4..8].copy_from_slice(&max.to_le_bytes());
                    u[8..12].copy_from_slice(&fuzz.to_le_bytes());
                    u[12..16].copy_from_slice(&flat.to_le_bytes());
                    u[16..20].copy_from_slice(&res.to_le_bytes());
                    c[2] = 20;
                } else {
                    c[2] = 0;
                }
            }
            _ => {
                c[2] = 0;
            }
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
        for (i, b) in data.iter().take(4).enumerate() {
            v[i] = *b;
        }
        let val = u32::from_le_bytes(v);
        match offset {
            DEVICE_FEATURES_SEL => self.device_features_sel = val,
            DRIVER_FEATURES => {
                if self.driver_features_sel == 0 {
                    self.driver_features = (self.driver_features & !0xffff_ffff) | val as u64;
                } else {
                    self.driver_features =
                        (self.driver_features & 0xffff_ffff) | ((val as u64) << 32);
                }
            }
            DRIVER_FEATURES_SEL => self.driver_features_sel = val,
            QUEUE_SEL => self.queue_sel = val,
            // virtio-input has TWO virtqueues: 0 = events (device->guest), 1 = status (guest->device).
            // We model ONLY the event queue; the status queue (LED/force-feedback reports) is accepted
            // but its transport register writes must NOT touch the event ring, or programming queue 1
            // wipes the event queue's descriptors and QueueReady. So every queue register below is
            // applied only when queue_sel == 0.
            QUEUE_NUM => {
                if self.queue_sel == 0 {
                    self.ring.set_num(val)
                }
            }
            QUEUE_READY => {
                if self.queue_sel == 0 {
                    self.ring.set_ready(val != 0)
                }
            }
            QUEUE_DESC_LOW => {
                if self.queue_sel == 0 {
                    let d = &mut self.ring.desc;
                    *d = (*d & !0xffff_ffff) | val as u64;
                }
            }
            QUEUE_DESC_HIGH => {
                if self.queue_sel == 0 {
                    let d = &mut self.ring.desc;
                    *d = (*d & 0xffff_ffff) | ((val as u64) << 32);
                }
            }
            QUEUE_DRIVER_LOW => {
                if self.queue_sel == 0 {
                    let a = &mut self.ring.avail;
                    *a = (*a & !0xffff_ffff) | val as u64;
                }
            }
            QUEUE_DRIVER_HIGH => {
                if self.queue_sel == 0 {
                    let a = &mut self.ring.avail;
                    *a = (*a & 0xffff_ffff) | ((val as u64) << 32);
                }
            }
            QUEUE_DEVICE_LOW => {
                if self.queue_sel == 0 {
                    let u = &mut self.ring.used;
                    *u = (*u & !0xffff_ffff) | val as u64;
                }
            }
            QUEUE_DEVICE_HIGH => {
                if self.queue_sel == 0 {
                    let u = &mut self.ring.used;
                    *u = (*u & 0xffff_ffff) | ((val as u64) << 32);
                }
            }
            // QueueNotify's written VALUE is the index of the queue being notified (virtio 1.2
            // §4.2.3.2), NOT queue_sel. Only queue 0 (events) carries buffers we fill.
            QUEUE_NOTIFY => {
                if val == 0 {
                    self.flush_events(mem);
                    return true;
                }
                return false;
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
                    self.ring = Ring::new();
                    self.last_avail = 0;
                }
            }
            _ if offset >= CONFIG_SPACE => {
                // Driver writes select (byte 0) and subsel (byte 1) of virtio_input_config.
                let coff = (offset - CONFIG_SPACE) as usize;
                if coff < 2 {
                    if let Some(&b) = data.first() {
                        if coff == 0 {
                            self.cfg_select = b;
                        } else {
                            self.cfg_subsel = b;
                        }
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
        if !self.ring.ready || self.ring.num == 0 || self.pending.is_empty() {
            return false;
        }
        let num = self.ring.num as u16;
        // Read avail idx.
        let mut b = [0u8; 2];
        mem.read_slice(&mut b, GuestAddress(self.ring.avail + 2))
            .ok();
        let avail_idx = u16::from_le_bytes(b);
        let mut posted = false;
        while self.last_avail != avail_idx && !self.pending.is_empty() {
            let slot = (self.last_avail % num) as u64;
            let mut hb = [0u8; 2];
            mem.read_slice(&mut hb, GuestAddress(self.ring.avail + 4 + slot * 2))
                .ok();
            let head = u16::from_le_bytes(hb);
            // Collect the writable descriptors of this chain.
            let chain = self.collect_chain(mem, head);
            if chain.is_empty() {
                self.last_avail = self.last_avail.wrapping_add(1);
                continue;
            }
            // Fill buffers with as many events (8 bytes each) as fit. `written` is the TOTAL over the
            // chain (reported in the used entry); each descriptor's own write offset starts at 0, so a
            // multi-descriptor chain is filled correctly (the old code added the cumulative total to
            // every descriptor's base, corrupting all but the first).
            let mut written: u32 = 0;
            let mut wrote_events = false;
            let mut last_was_syn = true;
            // The descriptor we most recently wrote into, and how many bytes we put in it. Needed to
            // place an appended SYN_REPORT correctly in a multi-descriptor chain.
            let mut last_desc: Option<(u64, u32, u32)> = None; // (addr, bytes_written_in_desc, cap_bytes)
            'fill: for d in &chain {
                // `cap` is the descriptor's capacity in BYTES (rounded down to whole 8-byte events),
                // and `off` is the byte offset we have written within THIS descriptor. Both are bytes
                // so the multi-descriptor arithmetic stays consistent.
                let cap = (d.len / 8) * 8;
                let mut off = 0u32;
                while off + 8 <= cap {
                    if self.pending.is_empty() {
                        break 'fill;
                    }
                    let ev = self.pending.pop_front().unwrap();
                    let rec = event_bytes(&ev);
                    if mem
                        .write_slice(&rec, GuestAddress(d.addr + off as u64))
                        .is_err()
                    {
                        break 'fill;
                    }
                    off += 8;
                    written += 8;
                    wrote_events = true;
                    last_was_syn = ev.type_ == 0x00 && ev.code == 0; // EV_SYN / SYN_REPORT
                    last_desc = Some((d.addr, off, cap));
                }
            }
            if wrote_events {
                // If the batch does not already end on a SYN_REPORT, append one so the guest input
                // core dispatches it — but only if the last descriptor we wrote into has room, so we
                // never overrun a guest buffer.
                if !last_was_syn {
                    if let Some((addr, off, cap)) = last_desc {
                        if off < cap {
                            let syn = event_bytes(&InputEvent::syn());
                            let _ = mem.write_slice(&syn, GuestAddress(addr + off as u64));
                            written += 8;
                        }
                    }
                }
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
            if mem
                .read_slice(&mut b, GuestAddress(self.ring.desc + (idx as u64) * 16))
                .is_err()
            {
                break;
            }
            let Some(addr) = virtio_ring::le_u64(&b, 0) else {
                break;
            };
            let Some(len) = virtio_ring::le_u32(&b, 8) else {
                break;
            };
            let Some(flags) = virtio_ring::le_u16(&b, 12) else {
                break;
            };
            let Some(next) = virtio_ring::le_u16(&b, 14) else {
                break;
            };
            out.push(Desc { addr, len });
            if flags & 0x1 == 0 {
                break;
            } // no VIRTQ_DESC_F_NEXT
            idx = next;
        }
        out
    }

    fn post_used(&mut self, mem: &GuestMemoryMmap, head: u16, len: u32) {
        let mut b = [0u8; 2];
        mem.read_slice(&mut b, GuestAddress(self.ring.used + 2))
            .ok();
        let used_idx = u16::from_le_bytes(b);
        let entry = self.ring.used + 4 + (used_idx as u64 % self.ring.num as u64) * 8;
        let _ = mem.write_obj(head as u32, GuestAddress(entry));
        let _ = mem.write_obj(len, GuestAddress(entry + 4));
        let _ = mem.write_obj(used_idx.wrapping_add(1), GuestAddress(self.ring.used + 2));
    }
}

#[derive(Clone, Copy)]
struct Desc {
    addr: u64,
    len: u32,
}

fn event_bytes(e: &InputEvent) -> [u8; 8] {
    let mut b = [0u8; 8];
    b[0..2].copy_from_slice(&e.type_.to_le_bytes());
    b[2..4].copy_from_slice(&e.code.to_le_bytes());
    b[4..8].copy_from_slice(&e.value.to_le_bytes());
    b
}

#[cfg(test)]
mod tests {
    use super::*;
    use vm_memory::Bytes;

    const DESC: u64 = 0x1000; // descriptor table (16 bytes each)
    const AVAIL: u64 = 0x4000; // avail ring
    const USED: u64 = 0x5000; // used ring
    const BUF: u64 = 0x8000; // guest event buffer

    /// A GuestMemory with a driver-programmed split ring and `heads` buffers of `buflen` bytes each,
    /// chained via 2 descriptors when `two_desc` is set (to exercise multi-desc fill offsets).
    fn setup(dev: &mut VirtioInput, heads: &[u16], buflen: u32, two_desc: bool) -> GuestMemoryMmap {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x20000)]).unwrap();
        dev.ring.num = 8;
        dev.ring.ready = true;
        dev.ring.desc = DESC;
        dev.ring.avail = AVAIL;
        dev.ring.used = USED;

        // descriptor 0 -> BUF[0..], optionally split: desc0 -> first half, desc1 -> second half.
        let half = buflen / 2;
        let write_desc = |idx: u64, addr: u64, len: u32, next: Option<u16>| {
            let mut b = [0u8; 16];
            b[0..8].copy_from_slice(&addr.to_le_bytes());
            b[8..12].copy_from_slice(&len.to_le_bytes());
            let flags: u16 = if next.is_some() {
                0x1 /* NEXT */
            } else {
                0x2 /* WRITE */
            };
            b[12..14].copy_from_slice(&flags.to_le_bytes());
            b[14..16].copy_from_slice(&next.unwrap_or(0).to_le_bytes());
            mem.write_slice(&b, GuestAddress(DESC + idx * 16)).unwrap();
        };
        if two_desc {
            write_desc(0, BUF, half, Some(1));
            write_desc(1, BUF + half as u64, buflen - half, None);
        } else {
            // flags: WRITE only
            let mut b = [0u8; 16];
            b[0..8].copy_from_slice(&BUF.to_le_bytes());
            b[8..12].copy_from_slice(&buflen.to_le_bytes());
            b[12..14].copy_from_slice(&0x2u16.to_le_bytes());
            mem.write_slice(&b, GuestAddress(DESC)).unwrap();
        }

        // avail ring: flags(2) idx(2) ring[](2 each). Post `heads.len()` buffers (all head index 0).
        let mut idx = [0u8; 2];
        idx.copy_from_slice(&(heads.len() as u16).to_le_bytes());
        mem.write_slice(&idx, GuestAddress(AVAIL + 2)).unwrap();
        for (i, h) in heads.iter().enumerate() {
            mem.write_slice(&h.to_le_bytes(), GuestAddress(AVAIL + 4 + (i as u64) * 2))
                .unwrap();
        }
        // used ring idx = 0
        mem.write_slice(&0u16.to_le_bytes(), GuestAddress(USED + 2))
            .unwrap();
        mem
    }

    fn read_event(mem: &GuestMemoryMmap, off: u64) -> InputEvent {
        let mut b = [0u8; 8];
        mem.read_slice(&mut b, GuestAddress(BUF + off)).unwrap();
        InputEvent {
            type_: u16::from_le_bytes([b[0], b[1]]),
            code: u16::from_le_bytes([b[2], b[3]]),
            value: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        }
    }

    fn used_idx(mem: &GuestMemoryMmap) -> u16 {
        let mut b = [0u8; 2];
        mem.read_slice(&mut b, GuestAddress(USED + 2)).unwrap();
        u16::from_le_bytes(b)
    }

    #[test]
    fn empty_buffers_are_not_consumed_without_events() {
        let mut dev = VirtioInput::new(InputKind::Keyboard, 27);
        let mem = setup(&mut dev, &[0, 0, 0], 64, false);
        // No pending events: flush must do nothing and NOT advance the avail cursor.
        assert!(!dev.flush_events(&mem));
        assert_eq!(used_idx(&mem), 0);
        assert_eq!(dev.last_avail, 0);
        // Now push a key; exactly ONE buffer is filled, one used entry posted, one avail consumed.
        dev.pending.push_back(InputEvent::key(30, true));
        dev.pending.push_back(InputEvent::syn());
        assert!(dev.flush_events(&mem));
        assert_eq!(used_idx(&mem), 1);
        assert_eq!(dev.last_avail, 1);
        assert_eq!(read_event(&mem, 0).type_, EV_KEY);
        assert_eq!(read_event(&mem, 0).code, 30);
        assert_eq!(read_event(&mem, 8).type_, EV_SYN);
    }

    #[test]
    fn multi_descriptor_chain_fills_at_correct_offsets() {
        let mut dev = VirtioInput::new(InputKind::Keyboard, 27);
        let mem = setup(&mut dev, &[0], 32, true); // two descriptors of 16 bytes = 2 events each
                                                   // Push 4 events (fills both halves) — offset math must place events 2,3 in the SECOND desc.
        dev.pending.push_back(InputEvent::key(30, true));
        dev.pending.push_back(InputEvent::syn());
        dev.pending.push_back(InputEvent::key(30, false));
        dev.pending.push_back(InputEvent::syn());
        assert!(dev.flush_events(&mem));
        // Event 0/1 in desc0 (BUF+0, BUF+8), events 2/3 in desc1 (BUF+16, BUF+24).
        assert_eq!(read_event(&mem, 0).code, 30);
        assert_eq!(read_event(&mem, 0).value, 1);
        assert_eq!(read_event(&mem, 16).code, 30);
        assert_eq!(read_event(&mem, 16).value, 0);
        assert_eq!(read_event(&mem, 24).type_, EV_SYN);
    }

    /// Read a virtio_input_config field through the MMIO transport, the way the driver does: write
    /// `select`/`subsel` into config space, then read the 136-byte config and index into it.
    fn cfg(dev: &mut VirtioInput, select: u8, subsel: u8) -> Vec<u8> {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x1000)]).unwrap();
        dev.write(CONFIG_SPACE, &[select], &mem);
        dev.write(CONFIG_SPACE + 1, &[subsel], &mem);
        let mut buf = vec![0u8; 136];
        dev.read(CONFIG_SPACE, &mut buf);
        buf
    }

    #[test]
    fn ev_bits_are_per_type_via_subsel() {
        let mut dev = VirtioInput::new(InputKind::Tablet, 27);
        // EV_KEY for a POINTER: declares pointer buttons (BTN_LEFT etc.) but NOT BTN_TOOL_PEN —
        // otherwise libinput classifies the tablet as a stylus and rejects it for missing resolution.
        let k = cfg(&mut dev, CFG_EV_BITS, EV_KEY as u8);
        assert_eq!(k[2], 42, "EV_KEY bitmap covers up to BTN_TOUCH (byte 41)");
        let get = |bm: &[u8], code: u16| bm[8 + (code / 8) as usize] & (1 << (code % 8)) != 0;
        assert!(get(&k, 0x110), "BTN_LEFT declared");
        assert!(get(&k, 0x14a), "BTN_TOUCH declared");
        assert!(
            !get(&k, 0x140),
            "BTN_TOOL_PEN must NOT be declared (would be a stylus)"
        );
        // EV_ABS: only ABS_X and ABS_Y bits set, size 8.
        let a = cfg(&mut dev, CFG_EV_BITS, EV_ABS as u8);
        assert_eq!(a[2], 8, "EV_ABS bitmap size");
        assert_eq!(a[8] & 0b11, 0b11, "ABS_X|ABS_Y bits set");
        // EV_REL: not emitted by a tablet -> size 0.
        let r = cfg(&mut dev, CFG_EV_BITS, EV_REL as u8);
        assert_eq!(r[2], 0, "tablet has no EV_REL");
    }

    #[test]
    fn abs_info_reports_min_max_so_xorg_accepts_the_axis() {
        let mut dev = VirtioInput::new(InputKind::Tablet, 27);
        let x = cfg(&mut dev, CFG_ABS_INFO, ABS_X as u8);
        assert_eq!(x[2], 20, "absinfo size");
        let min = i32::from_le_bytes([x[8], x[9], x[10], x[11]]);
        let max = i32::from_le_bytes([x[12], x[13], x[14], x[15]]);
        assert_eq!(min, 0);
        assert_eq!(max, ABS_MAX);
        assert!(max > min, "min must be < max or Xorg rejects the axis");
        // An axis we do not have -> size 0.
        let z = cfg(&mut dev, CFG_ABS_INFO, 0x2); // ABS_Z
        assert_eq!(z[2], 0);
    }

    #[test]
    fn keyboard_reports_key_and_rep_but_no_abs() {
        let mut dev = VirtioInput::new(InputKind::Keyboard, 27);
        assert_eq!(cfg(&mut dev, CFG_EV_BITS, EV_KEY as u8)[2], 128);
        assert_eq!(cfg(&mut dev, CFG_EV_BITS, EV_REP as u8)[2], 1);
        assert_eq!(cfg(&mut dev, CFG_EV_BITS, EV_ABS as u8)[2], 0);
        // ID_DEVIDS is an 8-byte struct so the driver sets bUSTYPE (not the BUS_VIRTUAL fallback).
        let ids = cfg(&mut dev, CFG_ID_DEVIDS, 0);
        assert_eq!(ids[2], 8);
    }

    #[test]
    fn status_queue_writes_do_not_clobber_the_event_ring() {
        // Program the EVENT queue (queue 0), then program the STATUS queue (queue 1). The status
        // queue's register writes must not touch the event ring, or the event queue loses its
        // descriptors/QueueReady and the driver never receives an event.
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x1000)]).unwrap();
        let mut dev = VirtioInput::new(InputKind::Keyboard, 27);
        let w = |dev: &mut VirtioInput, off: u64, v: u32| dev.write(off, &v.to_le_bytes(), &mem);
        // queue 0 (events): num=8, ready, desc/avail/used addresses.
        w(&mut dev, QUEUE_SEL, 0);
        w(&mut dev, QUEUE_NUM, 8);
        w(&mut dev, QUEUE_DESC_LOW, 0x2000);
        w(&mut dev, QUEUE_DRIVER_LOW, 0x3000);
        w(&mut dev, QUEUE_DEVICE_LOW, 0x4000);
        w(&mut dev, QUEUE_READY, 1);
        assert!(
            dev.ring.ready && dev.ring.num == 8 && dev.ring.desc == 0x2000,
            "event queue programmed"
        );
        // queue 1 (status): different addrs + ready. Must be ignored by the event ring.
        w(&mut dev, QUEUE_SEL, 1);
        w(&mut dev, QUEUE_NUM, 16);
        w(&mut dev, QUEUE_DESC_LOW, 0x9000);
        w(&mut dev, QUEUE_READY, 1);
        assert_eq!(
            dev.ring.num, 8,
            "status queue num must not change event num"
        );
        assert_eq!(
            dev.ring.desc, 0x2000,
            "status queue desc must not change event desc"
        );
        assert!(dev.ring.ready, "event queue still ready");
    }

    #[test]
    fn appended_syn_only_when_batch_does_not_end_on_syn() {
        let mut dev = VirtioInput::new(InputKind::Keyboard, 27);
        let mem = setup(&mut dev, &[0], 64, false);
        dev.pending.push_back(InputEvent::key(30, true)); // no SYN queued
        assert!(dev.flush_events(&mem));
        assert_eq!(read_event(&mem, 0).type_, EV_KEY);
        assert_eq!(read_event(&mem, 8).type_, EV_SYN); // appended
    }
}
