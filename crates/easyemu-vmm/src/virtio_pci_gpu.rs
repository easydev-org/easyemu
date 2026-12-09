//! A modern virtio-pci transport for virtio-gpu, wrapping the shared [`GpuCore`].
//!
//! WHY: the pc/UEFI machine exposes virtio-gpu over PCIe so OVMF's `VirtioGpuDxe` can bind it and
//! produce a GOP framebuffer (then the OS's virtio-gpu DRM driver takes over). Layout is byte-for-byte
//! the same modern transport as `virtio_pci_blk`: BAR0 holds CAP_COMMON_CFG / CAP_NOTIFY_CFG /
//! CAP_ISR_CFG / CAP_DEVICE_CFG windows, with four PCI vendor capabilities in config space starting at
//! 0x40. virtio-gpu has TWO virtqueues (controlq 0 + cursorq 1), so num_queues = 2.

#![allow(clippy::absurd_extreme_comparisons)] // virtio-pci caps range starts at COMMON_OFF=0
use vm_memory::GuestAddress;

use crate::pci::{Bar, PciDevice};
use crate::virtio_gpu::{GpuCore, Queue, QUEUE_MAX};
use crate::GuestMem;

// BAR0 layout (same silicon as the blk transport).
const COMMON_OFF: u64 = 0x0000; // struct virtio_pci_common_cfg
const NOTIFY_OFF: u64 = 0x1000; // queue notify (u16 per queue)
const ISR_OFF: u64 = 0x2000; // interrupt status (u8)
const DEVICE_CFG_OFF: u64 = 0x3000; // virtio-gpu config space
const BAR0_SIZE: u64 = 0x4000;
const MSIX_BAR_SIZE: u64 = 0x2000;
const MSIX_ENTRIES: usize = 2;

const NUM_QUEUES: u16 = 2;

/// One MSI-X table entry (16 bytes: msg_addr_lo, msg_addr_hi, msg_data, vector_ctl).
#[derive(Clone, Copy, Default)]
struct MsixEntry {
    msg_addr_lo: u32,
    msg_addr_hi: u32,
    msg_data: u32,
    vector_ctl: u32,
}
impl MsixEntry {
    fn masked(&self) -> bool {
        self.vector_ctl & 1 == 1
    }
}

pub struct VirtioPciGpu {
    core: GpuCore,
    queue_select: u16,
    gsi: u32,
    /// MSI-X vector table (2 entries), served from BAR1 (like virtio-blk, which OVMF's modern virtio
    /// driver binds). A single-BAR, MSI-X-less GPU was enumerated but never bound by OVMF's
    /// VirtioGpuDxe; virtio-blk (with MSI-X) binds fine, so mirror that shape.
    msix_table: [MsixEntry; MSIX_ENTRIES],
    /// Message Control enable / function-mask bits the guest sets (live, unlike the static config_caps).
    msix_enable: bool,
    msix_function_mask: bool,
    /// Vector the guest selected for each virtqueue (queue_msix_vector). 0xffff = none.
    queue_msix_vector: [u16; 2],
    /// A completion MSI armed for the run loop to inject via KVM's signal_msi.
    pending_msi: Option<(u64, u32)>,
}

impl VirtioPciGpu {
    pub fn new(gsi: u32) -> Self { Self::with_size(gsi, crate::virtio_gpu::DEFAULT_W, crate::virtio_gpu::DEFAULT_H) }
    pub fn with_size(gsi: u32, w: u32, h: u32) -> Self {
        VirtioPciGpu {
            core: GpuCore::with_size(w, h),
            queue_select: 0,
            gsi,
            msix_table: [MsixEntry::default(); MSIX_ENTRIES],
            msix_enable: false,
            msix_function_mask: false,
            queue_msix_vector: [0xffff; 2],
            pending_msi: None,
        }
    }

    /// Deliver the virtqueue-completion MSI-X for `qidx`, if MSI-X is enabled and a vector is mapped.
    /// MEASURED (qemu baseline): Windows' virtio-gpu driver enables MSI-X and blocks on the
    /// completion interrupt after each control command. Without this the driver hung after the first
    /// few commands (20 commands then a black screen, 100% CPU spin).
    fn raise_queue_msix(&mut self, qidx: usize) {
        if !self.msix_enable || self.msix_function_mask {
            return;
        }
        let v = self.queue_msix_vector[qidx] as usize;
        if v >= MSIX_ENTRIES {
            return; // NO_VECTOR
        }
        let e = self.msix_table[v];
        if e.masked() {
            return;
        }
        let addr = ((e.msg_addr_hi as u64) << 32) | e.msg_addr_lo as u64;
        let data = e.msg_data;
        if addr != 0 {
            self.pending_msi = Some((addr, data));
        }
    }

    /// Share the framebuffer with a display backend (VNC).
    pub fn shared_fb(&self) -> crate::virtio_gpu::SharedFb {
        self.core.shared_fb()
    }

    fn u16_at(data: &[u8]) -> u16 {
        u16::from_le_bytes([data[0], *data.get(1).unwrap_or(&0)])
    }
    fn u32_at(data: &[u8]) -> u32 {
        u32::from_le_bytes([
            data[0],
            *data.get(1).unwrap_or(&0),
            *data.get(2).unwrap_or(&0),
            *data.get(3).unwrap_or(&0),
        ])
    }

    fn read_common(&self, off: u64, data: &mut [u8]) {
        // Build the full struct virtio_pci_common_cfg image and slice it, so EVERY field is at its real
        // offset (u16/u8/u32/u64 fields do NOT line up with the 4-byte reads the old code assumed).
        // Real layout (linux/virtio_pci.h): device_feature_select@0x00, device_feature@0x04,
        // driver_feature_select@0x08, driver_feature@0x0c, msix_config@0x10 (u16), num_queues@0x12
        // (u16), device_status@0x14 (u8), config_generation@0x15 (u8), queue_select@0x16 (u16),
        // queue_size@0x18 (u16), queue_msix_vector@0x1a, queue_enable@0x1c, queue_notify_off@0x1e,
        // queue_desc@0x20 (u64), queue_driver@0x28 (u64), queue_device@0x30 (u64), queue_notify_data@0x38,
        // queue_reset@0x3a.
        // MEASURED: reporting num_queues at 0x10 (instead of 0x12) made Linux read 0 at 0x12 -> 0 queues
        // -> "failed to find virt queues" (-22), and OVMF's VirtioGpuDxe likewise.
        let q = &self.core.queues[(self.queue_select as usize).min(1)];
        let mut img = [0u8; 0x40];
        img[0x00..0x04].copy_from_slice(&self.core.device_features_sel.to_le_bytes());
        img[0x04..0x08].copy_from_slice(
            &self
                .core
                .device_features(self.core.device_features_sel)
                .to_le_bytes(),
        );
        img[0x08..0x0c].copy_from_slice(&self.core.driver_features_sel.to_le_bytes());
        let df = if self.core.driver_features_sel == 0 {
            (self.core.driver_features & 0xffff_ffff) as u32
        } else {
            (self.core.driver_features >> 32) as u32
        };
        img[0x0c..0x10].copy_from_slice(&df.to_le_bytes());
        img[0x10..0x12].copy_from_slice(&0u16.to_le_bytes()); // msix_config
        img[0x12..0x14].copy_from_slice(&NUM_QUEUES.to_le_bytes()); // num_queues
        img[0x14] = self.core.status as u8;
        img[0x15] = self.core.config_generation as u8;
        img[0x16..0x18].copy_from_slice(&self.queue_select.to_le_bytes());
        let qsize = if q.num == 0 {
            QUEUE_MAX as u16
        } else {
            q.num as u16
        };
        img[0x18..0x1a].copy_from_slice(&qsize.to_le_bytes());
        // queue_msix_vector: echo the vector the driver mapped for the selected queue (0xffff = none).
        let qv = self.queue_msix_vector[(self.queue_select as usize).min(1)];
        img[0x1a..0x1c].copy_from_slice(&qv.to_le_bytes());
        img[0x1c..0x1e].copy_from_slice(&(q.ready as u16).to_le_bytes());
        img[0x1e..0x20].copy_from_slice(&(self.queue_select).to_le_bytes()); // queue_notify_off
        img[0x20..0x28].copy_from_slice(&q.desc.to_le_bytes());
        img[0x28..0x30].copy_from_slice(&q.avail.to_le_bytes());
        img[0x30..0x38].copy_from_slice(&q.used.to_le_bytes());
        let o = off as usize;
        for (k, b) in data.iter_mut().enumerate() {
            *b = img.get(o + k).copied().unwrap_or(0);
        }
        if tracing::enabled!(tracing::Level::DEBUG) {
            tracing::debug!(off = format!("{:#x}", off), len = data.len(), "VGRD");
        }
    }

    fn write_common(&mut self, off: u64, data: &[u8]) {
        if tracing::enabled!(tracing::Level::DEBUG) {
            let v = data.iter().rev().fold(0u32, |a, &b| (a << 8) | b as u32);
            tracing::debug!(
                off = format!("{:#x}", off),
                val = format!("{:#x}", v),
                len = data.len(),
                "VGWR"
            );
        }
        let qi = (self.queue_select as usize).min(1);
        // Fields are at their true struct offsets; writes are usually word/dword aligned to them.
        let off = off as usize;
        match off {
            0x00 => self.core.device_features_sel = Self::u32_at(data),
            0x08 => self.core.driver_features_sel = Self::u32_at(data),
            0x0c => self
                .core
                .set_driver_features(self.core.driver_features_sel, Self::u32_at(data)),
            0x14 => {
                if !data.is_empty() {
                    self.core.set_status(data[0] as u32);
                }
            }
            0x16 => self.queue_select = Self::u16_at(data).min(NUM_QUEUES - 1),
            0x18 => {
                let n = Self::u16_at(data);
                self.core.queues[qi].set_num((n as u32).min(QUEUE_MAX));
            }
            0x1c => {
                let en = Self::u16_at(data) != 0;
                // MEASURED: OVMF reads queue_size (0x18, reported as QUEUE_MAX while unset) and then
                // enables the queue WITHOUT writing queue_size back, then rings the doorbell. Our
                // queue stayed at num==0 so process_control() returned early and no GPU command was
                // ever handled -> black screen. Adopt the reported max when enabling an unsized queue.
                if en && self.core.queues[qi].num == 0 {
                    self.core.queues[qi].set_num(QUEUE_MAX);
                }
                self.core.queues[qi].set_ready(en);
            }
            // queue_notify_off (0x1e) is read-only; skip.
            0x1a => {
                // queue_msix_vector: which MSI-X vector this queue raises on completion. 0xffff = none.
                if qi < 2 {
                    self.queue_msix_vector[qi] = Self::u16_at(data);
                }
            }
            0x20 => {
                let q = &mut self.core.queues[qi];
                q.desc = (q.desc & !0xFFFFFFFF) | Self::u32_at(data) as u64;
            }
            0x24 => {
                let q = &mut self.core.queues[qi];
                q.desc = (q.desc & 0xFFFFFFFF) | ((Self::u32_at(data) as u64) << 32);
            }
            0x28 => {
                let q = &mut self.core.queues[qi];
                q.avail = (q.avail & !0xFFFFFFFF) | Self::u32_at(data) as u64;
            }
            0x2c => {
                let q = &mut self.core.queues[qi];
                q.avail = (q.avail & 0xFFFFFFFF) | ((Self::u32_at(data) as u64) << 32);
            }
            0x30 => {
                let q = &mut self.core.queues[qi];
                q.used = (q.used & !0xFFFFFFFF) | Self::u32_at(data) as u64;
            }
            0x34 => {
                let q = &mut self.core.queues[qi];
                q.used = (q.used & 0xFFFFFFFF) | ((Self::u32_at(data) as u64) << 32);
            }
            _ => {}
        }
    }
}

impl PciDevice for VirtioPciGpu {
    fn vendor_id(&self) -> u16 {
        0x1AF4
    }
    fn device_id(&self) -> u16 {
        0x1050
    } // virtio-gpu modern (0x1040 + 0x10)
    fn revision(&self) -> u8 {
        // Modern-only virtio-pci (device id >= 0x1040) MUST report revision 1; 0 marks a
        // transitional/legacy device. OVMF's Virtio10Dxe/VirtioGpuDxe binds modern virtio by
        // revision 1 and skipped our GPU entirely (zero BAR0 MMIO) while virtio-blk bound fine.
        1
    }
    fn subsystem_id(&self) -> u16 {
        // The Windows viogpudo.sys WDDM driver matches PCI\VEN_1AF4&DEV_1050&SUBSYS_11001AF4&REV_01
        // (i.e. subsystem device id 0x1100, virtio's transitional "gpu" subsystem code). Reporting
        // 0x1050 here meant Windows never bound the GPU driver and stayed on a black screen while
        // spinning. OVMF binds regardless of subsystem id, but Windows' driver requires 0x1100.
        0x1100
    }
    fn class(&self) -> (u8, u8, u8) {
        (0x03, 0x80, 0x00)
    } // display, other
    fn bars(&self) -> Vec<Bar> {
        // BAR0 = modern virtio windows; BAR1 = dedicated MSI-X table+PBA (mirrors virtio-blk).
        vec![Bar::mem(BAR0_SIZE), Bar::mem(MSIX_BAR_SIZE)]
    }

    fn mmio_read(&mut self, bar: u8, offset: u64, data: &mut [u8]) {
        if bar == 1 {
            // MSI-X table (0..0x1000) / PBA (0x1000..0x2000). Entries are 16 bytes: four u32s.
            if offset < 0x1000 {
                let idx = (offset as usize) / 16;
                let field = (offset as usize) % 16;
                let bytes: [u8; 16] = if idx < MSIX_ENTRIES {
                    let e = &self.msix_table[idx];
                    let mut b = [0u8; 16];
                    b[0..4].copy_from_slice(&e.msg_addr_lo.to_le_bytes());
                    b[4..8].copy_from_slice(&e.msg_addr_hi.to_le_bytes());
                    b[8..12].copy_from_slice(&e.msg_data.to_le_bytes());
                    b[12..16].copy_from_slice(&e.vector_ctl.to_le_bytes());
                    b
                } else {
                    [0u8; 16]
                };
                for (k, b) in data.iter_mut().enumerate() {
                    *b = bytes.get(field + k).copied().unwrap_or(0);
                }
            } else {
                for b in data.iter_mut() { *b = 0; }
            }
            return;
        }
        if tracing::enabled!(tracing::Level::DEBUG) {
            tracing::debug!(off = format!("{:#x}", offset), len = data.len(), "VRD RAW");
        }
        match offset {
            o if o >= COMMON_OFF && o < COMMON_OFF + 0x100 => {
                self.read_common(o - COMMON_OFF, data);
                return;
            }
            o if o >= NOTIFY_OFF && o < NOTIFY_OFF + 0x100 => {
                for b in data.iter_mut() {
                    *b = 0;
                }
                return;
            }
            o if o >= ISR_OFF && o < ISR_OFF + 0x100 => {
                if !data.is_empty() {
                    // Reading ISR is the interrupt-acknowledge: clear the status AND deassert the level
                    // INTx. MEASURED: only clearing interrupt_status here left irq_pending set, so
                    // irq_actions() kept re-asserting GSI16 forever (100k+ ISR reads = an interrupt
                    // storm that corrupted timing and crashed guests at random kernel addresses).
                    let v = self.core.interrupt_status;
                    self.core.ack_interrupt(v);
                    data[0] = v as u8;
                    for b in data.iter_mut().skip(1) {
                        *b = 0;
                    }
                }
                return;
            }
            o if o >= DEVICE_CFG_OFF && o < DEVICE_CFG_OFF + 0x100 => {
                let cfg = self.core.config_bytes();
                let i = (o - DEVICE_CFG_OFF) as usize;
                for (k, b) in data.iter_mut().enumerate() {
                    *b = cfg.get(i + k).copied().unwrap_or(0);
                }
                return;
            }
            _ => {}
        }
        for b in data.iter_mut() {
            *b = 0;
        }
    }

    fn mmio_write(&mut self, bar: u8, offset: u64, data: &[u8], mem: &GuestMem) {
        if bar == 1 {
            if offset < 0x1000 {
                // MSI-X table entry writes: byte-granular into the u32 fields of entry `idx`.
                let o = offset as usize;
                let idx = o / 16;
                let field = o % 16;
                if idx < MSIX_ENTRIES {
                    let mut b = [0u8; 16];
                    {
                        let e = &self.msix_table[idx];
                        b[0..4].copy_from_slice(&e.msg_addr_lo.to_le_bytes());
                        b[4..8].copy_from_slice(&e.msg_addr_hi.to_le_bytes());
                        b[8..12].copy_from_slice(&e.msg_data.to_le_bytes());
                        b[12..16].copy_from_slice(&e.vector_ctl.to_le_bytes());
                    }
                    for (k, &v) in data.iter().enumerate() {
                        if field + k < 16 {
                            b[field + k] = v;
                        }
                    }
                    let e = &mut self.msix_table[idx];
                    e.msg_addr_lo = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                    e.msg_addr_hi = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
                    e.msg_data = u32::from_le_bytes([b[8], b[9], b[10], b[11]]);
                    e.vector_ctl = u32::from_le_bytes([b[12], b[13], b[14], b[15]]);
                }
            }
            return;
        }
        if tracing::enabled!(tracing::Level::DEBUG) {
            let v = data.iter().rev().fold(0u64, |a, &b| (a << 8) | b as u64);
            tracing::debug!(
                off = format!("{:#x}", offset),
                val = format!("{:#x}", v),
                len = data.len(),
                "VWR RAW"
            );
        }
        match offset {
            o if o >= COMMON_OFF && o < COMMON_OFF + 0x100 => {
                self.write_common(o - COMMON_OFF, data)
            }
            o if o >= NOTIFY_OFF && o < NOTIFY_OFF + 0x100 => {
                // Queue notify: the written u16 value is the virtqueue index. Service the ring, then
                // deliver the completion MSI-X (Windows' virtio-gpu driver blocks on it).
                let idx = Self::u16_at(data) as u32;
                self.core.notify(idx, mem);
                if (idx as usize) < 2 {
                    self.raise_queue_msix(idx as usize);
                }
            }
            o if o >= DEVICE_CFG_OFF && o < DEVICE_CFG_OFF + 0x100 => {
                let coff = o - DEVICE_CFG_OFF;
                if coff == 4 {
                    // events_clear
                    if let Some(&b) = data.first() {
                        self.core.clear_events(b as u32);
                    }
                }
            }
            _ => {}
        }
    }

    fn config_caps(&self) -> Option<Vec<u8>> {
        // Capability chain laid out EXACTLY like the working virtio-blk device:
        //   COMMON(0x40,16) -> NOTIFY(0x50,20) -> ISR(0x64,16) -> DEVICE_CFG(0x74,16)
        // All vendor caps live in BAR0. OVMF's VirtioPciDeviceDxe walks this chain; a correct,
        // non-overlapping chain is required for it to bind the device. (The previous hand-packed
        // chain had inconsistent next-offsets and could confuse the walker.)
        let common_at: u8 = 0x40;
        let notify_at: u8 = common_at + 16; // 0x50
        let isr_at: u8 = notify_at + 20;    // 0x64
        let device_at: u8 = isr_at + 16;    // 0x74
        let cap = |cfg_type: u8, off: u32, len: u32, next: u8| {
            let mut c = vec![0u8; 16];
            c[0] = 0x09; // PCI_CAP_ID_VNDR
            c[1] = next;
            c[2] = 16;
            c[3] = cfg_type;
            c[4] = 0; // BAR 0
            c[8..12].copy_from_slice(&off.to_le_bytes());
            c[12..16].copy_from_slice(&len.to_le_bytes());
            c
        };
        let mut caps: Vec<u8> = Vec::new();
        caps.extend_from_slice(&cap(1, COMMON_OFF as u32, 0x40, notify_at));
        {
            let mut c = cap(2, NOTIFY_OFF as u32, 0x100, isr_at);
            c[2] = 20;
            c.extend_from_slice(&1u32.to_le_bytes()); // notify_off_multiplier
            caps.extend_from_slice(&c);
        }
        caps.extend_from_slice(&cap(3, ISR_OFF as u32, 0x100, device_at));
        let msix_at = device_at + 16; // 0x84
        caps.extend_from_slice(&cap(4, DEVICE_CFG_OFF as u32, 0x100, msix_at));
        // MSI-X capability (id 0x11), LAST in the chain; table in BAR1 offset 0, PBA at 0x1000.
        {
            let mut c = vec![0u8; 12];
            c[0] = 0x11;
            c[1] = 0x00;
            c[2..4].copy_from_slice(&((MSIX_ENTRIES as u16) - 1).to_le_bytes());
            c[4..8].copy_from_slice(&(1u32).to_le_bytes()); // BAR1, offset 0
            c[8..12].copy_from_slice(&(1u32 | 0x1000u32).to_le_bytes()); // BAR1, offset 0x1000
            caps.extend_from_slice(&c);
        }
        Some(caps)
    }

    fn gsi(&self) -> Option<u32> {
        Some(self.gsi)
    }
    fn interrupt_pin(&self) -> u8 {
        1
    } // INTA -> routed to the GPU GSI via ACPI _PRT

    /// Live MSI-X capability bytes (the Message Control enable/function-mask bits the OS writes).
    /// config_caps() returns a static chain; the guest's enable/mask writes must persist and be
    /// readable, or the driver's MSI-X setup never completes. Mirrors virtio-blk.
    fn config_read(&self, off: u8) -> Option<u8> {
        let msix_at: u8 = 0x84;
        if off >= msix_at && off < msix_at + 12 {
            let mut c = [0u8; 12];
            c[0] = 0x11; // PCI_CAP_ID_MSIX
            c[1] = 0x00;
            let mut mc: u16 = (MSIX_ENTRIES as u16) - 1;
            if self.msix_function_mask {
                mc |= 1 << 14;
            }
            if self.msix_enable {
                mc |= 1 << 15;
            }
            c[2..4].copy_from_slice(&mc.to_le_bytes());
            c[4..8].copy_from_slice(&(1u32).to_le_bytes()); // BAR1, table offset 0
            c[8..12].copy_from_slice(&(1u32 | 0x1000u32).to_le_bytes()); // BAR1, PBA offset 0x1000
            return Some(c[(off - msix_at) as usize]);
        }
        None
    }
    fn config_write(&mut self, off: u8, val: u8) {
        let msix_at: u8 = 0x84;
        if off == msix_at + 3 {
            self.msix_enable = val & 0x80 != 0;
            self.msix_function_mask = val & 0x40 != 0;
        }
    }
    fn take_pending_msi(&mut self) -> Option<(u64, u32)> {
        self.pending_msi.take()
    }

    fn irq_actions(&mut self) -> (bool, bool) {
        // When the guest has enabled MSI-X we deliver completions as MSIs (raise_queue_msix) and must
        // NOT also drive the legacy INTx line: an MSI-X driver never reads the ISR to clear
        // core.irq_pending, so asserting the GSI would storm forever (and can break Windows bootmgr).
        // Only fall back to INTx when MSI-X is off (e.g. OVMF before it sets up MSI-X).
        if self.msix_enable {
            self.core.irq_pending = false;
            self.core.deassert = false;
            return (false, false);
        }
        let assert = self.core.irq_pending && !self.core.deassert;
        let deassert = std::mem::take(&mut self.core.deassert);
        if deassert {
            self.core.irq_pending = false;
        }
        (assert, deassert)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pci::PciBridge;

    #[test]
    fn ids_and_caps() {
        let mut br = PciBridge::new();
        br.add(0, 5, 0, Box::new(VirtioPciGpu::new(16)));
        let id = br.read_config(0, 5, 0, 0x00, 4);
        assert_eq!(id & 0xffff, 0x1AF4);
        assert_eq!((id >> 16) & 0xffff, 0x1050, "virtio-gpu modern");
        // class = display(0x03), subclass other(0x80)
        let cls = br.read_config(0, 5, 0, 0x0a, 2);
        assert_eq!(cls & 0xff, 0x80, "subclass");
        assert_eq!((cls >> 8) & 0xff, 0x03, "class display");
        // cap pointer + first cap type COMMON
        assert_eq!(br.read_config(0, 5, 0, 0x34, 1) & 0xff, 0x40);
        let c0 = br.read_config(0, 5, 0, 0x40, 4);
        assert_eq!(c0 & 0xff, 0x09);
        assert_eq!((c0 >> 24) & 0xff, 1, "COMMON_CFG");
    }
}
