//! A minimal PCI host bridge: legacy 0xCF8/0xCFC configuration mechanism plus a device list.
//!
//! SCOPE: this is the pc-machine prerequisite - enough PCI for a guest's PCI core to enumerate a bus with
//! one (or more) functions, read their type-0 config space, size their BARs, and assign addresses.
//! qemu's `q35` uses ECAM (MCFG) on top of the same type-0 config space; the per-function config
//! layout here matches the PCI spec (and qemu hw/pci) byte-for-byte, so adding ECAM later is just an
//! alternate window to the same `read_config`/`write_config`.
//!
//! DEVICES are registered with a vendor/device id, class, and one or more BARs. The bridge answers
//! config reads/writes for (bus,dev,fn) and routes BAR MMIO to the device via `Device::mmio_read`
//! / `Device::mmio_write` (the device decides which BAR offset was hit).

use tracing;

/// PCI configuration address/data ports (legacy mechanism, PCI 3.0 3.2.2.3.2).
pub const CONFIG_ADDRESS: u16 = 0xCF8;
pub const CONFIG_DATA: u16 = 0xCFC;

const CONFIG_ENABLE: u32 = 1 << 31;

/// A BAR as the guest sees it: a base address, a size, and whether it is I/O (bit0=1) or memory.
#[derive(Clone, Copy, Default)]
pub struct Bar {
    /// Current base programmed by the guest (I/O or memory space).
    pub base: u64,
    /// Size in bytes (power of two).
    pub size: u64,
    /// True for an I/O BAR, false for a memory BAR.
    pub is_io: bool,
    /// For a 64-bit memory BAR (the function consumes two BAR slots).
    pub is_64: bool,
    /// Set while the guest is doing the "write all-ones, read size" sizing probe on this BAR.
    pub probe: bool,
}

impl Bar {
    pub fn mem(size: u64) -> Bar {
        Bar {
            base: 0,
            size,
            is_io: false,
            is_64: false,
            probe: false,
        }
    }
    pub fn io(size: u64) -> Bar {
        Bar {
            base: 0,
            size,
            is_io: true,
            is_64: false,
            probe: false,
        }
    }
    /// A 64-bit prefetchable memory BAR (consumes two BAR slots). qemu's virtio-gpu exposes its
    /// virtio windows as a 64-bit prefetchable BAR; some drivers key off that.
    pub fn mem64(size: u64) -> Bar {
        Bar {
            base: 0,
            size,
            is_io: false,
            is_64: true,
            probe: false,
        }
    }
}

/// The ICH9 LPC (ISA bridge) at bus 0, device 0x1f, function 0. MEASURED with a reference qemu q35
/// trace: OVMF's AcpiTimerLib finds its PM base through this function's config space - it polls
/// ICH9_LPC_ACPI_CTRL (0x44) for ACPI_EN and reads ICH9_LPC_PMBASE (0x40) for the PM I/O base. With
/// the slot absent (all-ones) OVMF cannot locate the PM timer and deadloops. We expose device 0x2918,
/// PMBASE=0x600 (so the PM timer at PMBASE+8 = 0x608 matches our PM timer model) and ACPI_EN set.
pub struct LpcBridge {
    /// ICH9_LPC_PMBASE (0x40): bits 15:7 are the PM I/O base; bit 0 = RTE.
    pmbase: u32,
    /// ICH9_LPC_ACPI_CTRL (0x44): bit 7 = ACPI_EN, bits 2:0 = SCI IRQ select.
    acpi_ctrl: u8,
}
impl LpcBridge {
    pub fn new() -> Self {
        LpcBridge {
            pmbase: 0x0601,
            acpi_ctrl: 0x80,
        }
    }
}
impl PciDevice for LpcBridge {
    fn vendor_id(&self) -> u16 {
        0x8086
    }
    fn device_id(&self) -> u16 {
        0x2918
    } // ICH9 LPC
    fn class(&self) -> (u8, u8, u8) {
        (0x06, 0x01, 0x00)
    } // bridge / ISA
    fn bars(&self) -> Vec<Bar> {
        Vec::new()
    }
    fn mmio_read(&mut self, _b: u8, _o: u64, d: &mut [u8]) {
        for b in d.iter_mut() {
            *b = 0;
        }
    }
    fn mmio_write(&mut self, _b: u8, _o: u64, _d: &[u8], _m: &crate::GuestMem) {}
    fn config_read(&self, off: u8) -> Option<u8> {
        match off {
            0x40..=0x43 => Some((self.pmbase >> ((off - 0x40) * 8)) as u8),
            0x44 => Some(self.acpi_ctrl),
            _ => None,
        }
    }
    fn config_write(&mut self, off: u8, val: u8) {
        match off {
            0x40..=0x43 => {
                let shift = (off - 0x40) * 8;
                self.pmbase = (self.pmbase & !(0xffu32 << shift)) | ((val as u32) << shift);
            }
            0x44 => self.acpi_ctrl = val,
            _ => {}
        }
    }
}

/// A PCI host bridge function at bus 0, device 0, function 0. MEASURED: OVMF's PCI enumeration
/// stops at 0:00.0 if it reads all-ones there (it concludes there is no PCI bus); q35 exposes a
/// host bridge at that slot, so we do too. It is a class-0x06 (bridge) / subclass-0x00 (host) device
/// with no BARs (config space only).
pub struct HostBridge {
    /// q35 MCH PAM (Programmable Attribute Map) registers, config 0x80..=0x92 (19 bytes). A legacy
    /// BIOS (SeaBIOS) writes these to shadow/map the BIOS ROM area (0xC0000..0x100000) into RAM for
    /// execute-in-place. Value 0x33 = read/write RAM (shadowed); 0x00 = ROM. We latch whatever the
    /// BIOS writes and read it back, which is enough for it to believe the remap succeeded.
    pam: [u8; 0x13],
}
impl Default for HostBridge {
    fn default() -> Self { Self::new() }
}
impl HostBridge {
    pub fn new() -> Self {
        // Reset default: PAM0 (0x80) reads 0x00, PAM1..6 (0x81..0x92) default to 0x00 (ROM) except
        // PAM0 upper nibble; q35 resets these to 0. Use 0x00; the BIOS programs them.
        HostBridge { pam: [0u8; 0x13] }
    }
    /// True when config offset `off` is in the PAM range.
    fn is_pam(off: u8) -> bool { (0x80..=0x92).contains(&off) }
}
impl PciDevice for HostBridge {
    fn config_read(&self, off: u8) -> Option<u8> {
        if Self::is_pam(off) { Some(self.pam[(off - 0x80) as usize]) } else { None }
    }
    fn config_write(&mut self, off: u8, val: u8) {
        if Self::is_pam(off) { self.pam[(off - 0x80) as usize] = val; }
    }
    fn vendor_id(&self) -> u16 {
        0x8086
    }
    fn device_id(&self) -> u16 {
        0x29C0
    } // qemu q35 (Intel 82G33/Q35) host bridge id
    fn class(&self) -> (u8, u8, u8) {
        (0x06, 0x00, 0x00)
    } // bridge / host
    fn header_type(&self) -> u8 {
        0x00
    }
    fn bars(&self) -> Vec<Bar> {
        Vec::new()
    }
    fn mmio_read(&mut self, _b: u8, _o: u64, d: &mut [u8]) {
        for b in d.iter_mut() {
            *b = 0;
        }
    }
    fn mmio_write(&mut self, _b: u8, _o: u64, _d: &[u8], _m: &crate::GuestMem) {}
    /// Expose a PCI Express Root Complex capability (cap id 0x10, type 0x4) on the host bridge at
    /// config 0x40. FreeBSD's pci_alloc_msix() blacklists MSI-X system-wide unless at least one PCI
    /// function carries a PCIY_EXPRESS capability ("assume a PCI-express chipset if we have at least
    /// one PCI-express device"); without it FreeBSD reports "unable to allocate MSI" for virtio AND
    /// nvme. A Root Complex capability is the semantically-correct place to advertise this on the host
    /// bridge (qemu q35's 00:00.0 is a PCIe root complex). Linux/OVMF accept a PCIe RC on 00:00.0.
    fn config_caps(&self) -> Option<Vec<u8>> {
        // PCIe capability on a Root Complex (0x14 bytes): version 1 (bits3:0), device/port type =
        // 0x4 Root Complex (bits7:4), slot implemented 0. Device Capabilities Link fields zero.
        let mut c = vec![0u8; 0x14];
        c[0] = 0x10; // PCI_CAP_ID_EXP
        c[1] = 0x00; // next = end
        // PCI Express Capabilities Register: bits 3:0 = capability version (must be 1), bits 7:4 =
        // device/port type (4 = Root Complex). The old value 0x0004 put 4 in the VERSION nibble
        // (version 4) and type 0 (endpoint): illumos rejected it ("PCIe capability with unsupported
        // capability version: 0x4") and treated 00:00.0 as an endpoint. Correct value = 0x0041.
        c[2..4].copy_from_slice(&0x0041u16.to_le_bytes());
        Some(c)
    }
}

/// A PCI function attached to the bridge.
pub trait PciDevice: Send {
    fn vendor_id(&self) -> u16;
    fn device_id(&self) -> u16;
    fn class(&self) -> (u8, u8, u8); // (class, subclass, prog-if)
    /// PCI subsystem device id. Defaults to the device id; virtio devices override it with the
    /// virtio subsystem code (e.g. block = 2) which OVMF's VirtioBlkDxe requires to bind.
    fn subsystem_id(&self) -> u16 {
        self.device_id()
    }
    fn header_type(&self) -> u8 {
        0x00
    } // single-function type-0
    /// PCI revision id (config 0x08). Modern-only virtio devices use revision 1; transitional/legacy
    /// use 0. Defaults to 0.
    fn revision(&self) -> u8 {
        0x00
    }
    /// Number of BARs this function exposes (1..=6).
    fn bars(&self) -> Vec<Bar>;
    /// Read `len` bytes from the function's MMIO BAR region `bar` at `offset`.
    fn mmio_read(&mut self, bar: u8, offset: u64, data: &mut [u8]);
    /// Write `data` to the function's MMIO BAR region `bar` at `offset`.
    fn mmio_write(&mut self, bar: u8, offset: u64, data: &[u8], mem: &crate::GuestMem);
    /// Optional raw byte of configuration space at `off` (0x00..0xFF) beyond the standard type-0
    /// header fields the bridge synthesizes. Used by chipset functions (e.g. the LPC bridge's PMBASE
    /// register at 0x40) whose registers live in config space but are not vendor capabilities.
    fn config_read(&self, _off: u8) -> Option<u8> {
        None
    }
    /// Write a device-specific config byte (paired with `config_read`).
    fn config_write(&mut self, _off: u8, _val: u8) {}
    /// The IRQ line (GSI) this function asserts, if any.
    fn gsi(&self) -> Option<u32> {
        None
    }
    /// PCI interrupt pin: 0 = none, 1 = INTA, 2 = INTB, 3 = INTC, 4 = INTD. Devices that raise a legacy
    /// INTx interrupt must report their pin here (config 0x3d) or the OS sees IRQ 0 / no route and
    /// request_irq() fails (e.g. virtio-pci "failed to find virt queues"). The pin is mapped to a GSI
    /// through the ACPI _PRT.
    fn interrupt_pin(&self) -> u8 {
        0
    }
    /// Called by the loop to drive IRQs; returns (assert, deassert) work for the machine.
    fn irq_actions(&mut self) -> (bool, bool) {
        (false, false)
    }
    /// Optional vendor capability chain placed in config space starting at byte 0x40. Returns the
    /// capability-list bytes (a chain of `virtio_pci_cap` structs); the status register's
    /// CAPABILITIES_LIST bit is synthesized by the bridge when this is non-empty.
    fn config_caps(&self) -> Option<Vec<u8>> {
        None
    }
    /// If the device has a pending MSI to deliver (address, data), return and clear it. The run loop
    /// calls `Kvm::signal_msi` with it. Used by the NVMe controller, which needs a real interrupt.
    fn take_pending_msi(&mut self) -> Option<(u64, u32)> {
        None
    }
}

/// A registered device at (bus, dev, fn).
pub struct Slot {
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
    pub dev_obj: Box<dyn PciDevice>,
    /// BARs live alongside the device; the bridge owns the guest-programmed addresses.
    pub bars: Vec<Bar>,
    /// PCI command register (config 0x04). Persisted so pci_enable_device()/reads see the bits the
    /// guest set (MEM/IO/bus-master). MEASURED: returning 0 always made some drivers (nvme) fail
    /// probe with -EINVAL after "enabling device".
    pub command: u16,
}

/// The host bridge: a flat list of slots (single bus, like a microvm's one PCI bus).
pub struct PciBridge {
    pub slots: Vec<Slot>,
    /// The legacy config-address latch (written to 0xCF8).
    pub addr_latch: u32,
}

impl PciBridge {
    pub fn new() -> Self {
        PciBridge {
            slots: Vec::new(),
            addr_latch: 0,
        }
    }

    pub fn add(&mut self, bus: u8, dev: u8, func: u8, dev_obj: Box<dyn PciDevice>) {
        let bars = dev_obj.bars();
        self.slots.push(Slot {
            bus,
            dev,
            func,
            dev_obj,
            bars,
            command: 0,
        });
    }

    fn find(&mut self, bus: u8, dev: u8, func: u8) -> Option<&mut Slot> {
        self.slots
            .iter_mut()
            .find(|s| s.bus == bus && s.dev == dev && s.func == func)
    }
    fn find_ref(&self, bus: u8, dev: u8, func: u8) -> Option<&Slot> {
        self.slots
            .iter()
            .find(|s| s.bus == bus && s.dev == dev && s.func == func)
    }

    /// Decode the legacy config address latch into (enable, bus, dev, func, reg).
    pub fn decode_addr(a: u32) -> (bool, u8, u8, u8, u8) {
        let enable = a & CONFIG_ENABLE != 0;
        let bus = ((a >> 16) & 0xff) as u8;
        let dev = ((a >> 11) & 0x1f) as u8;
        let func = ((a >> 8) & 0x7) as u8;
        let reg = (a & 0xfc) as u8;
        (enable, bus, dev, func, reg)
    }

    /// Read `len` bytes of config space at `reg` for the function, synthesizing the standard type-0
    /// header (ids, class, header type, BARs) and delegating vendor-specific bytes as zero.
    pub fn read_config(&mut self, bus: u8, dev: u8, func: u8, reg: u8, len: usize) -> u32 {
        let slot = match self.find_ref(bus, dev, func) {
            Some(s) => s,
            None => return 0xFFFF_FFFF, // no function: all ones (PCI "absent")
        };
        let mut out = [0u8; 4];
        for (i, o) in out.iter_mut().enumerate().take(len.min(4)) {
            *o = self.config_byte(slot, reg.wrapping_add(i as u8));
        }
        u32::from_le_bytes(out)
    }

    /// One byte of type-0 config space for a function.
    fn config_byte(&self, slot: &Slot, off: u8) -> u8 {
        // Device-specific config bytes (e.g. the LPC bridge's PMBASE at 0x40) take precedence for
        // offsets beyond the standard header. They never overlap vendor caps (those devices don't
        // also set config_read).
        if off >= 0x40 {
            if let Some(b) = slot.dev_obj.config_read(off) {
                return b;
            }
        }
        // Vendor capability chain, if any, lives at 0x40.. (served below).
        let caps = slot.dev_obj.config_caps();
        // Standard type-0 header fields.
        let (vid, did) = (slot.dev_obj.vendor_id(), slot.dev_obj.device_id());
        let (cls, sub, pi) = slot.dev_obj.class();
        match off {
            0x00 => (vid & 0xff) as u8,
            0x01 => (vid >> 8) as u8,
            0x02 => (did & 0xff) as u8,
            0x03 => (did >> 8) as u8,
            0x04 => (slot.command & 0xff) as u8, // command low
            0x05 => (slot.command >> 8) as u8,   // command high
            0x06 => {
                if caps.is_some() {
                    0x10
                } else {
                    0x00
                }
            } // status low: CAPABILITIES_LIST
            0x07 => 0x00,                        // status high
            0x08 => slot.dev_obj.revision(), // revision id (0 = transitional/legacy)
            0x09 => pi,
            0x0a => sub,
            0x0b => cls,
            0x0c => 0x00, // cache line
            0x0d => 0x00, // latency
            0x0e => slot.dev_obj.header_type(),
            0x0f => 0x00, // BIST
            // BARs start at 0x10; each memory BAR is 4 bytes (or 8 for 64-bit), I/O 4 bytes.
            0x10..=0x27 => self.bar_byte(slot, off),
            0x2c => (vid & 0xff) as u8, // subsystem vendor = vendor for simplicity
            0x2d => (vid >> 8) as u8,
            0x2e => (slot.dev_obj.subsystem_id() & 0xff) as u8, // subsystem id (virtio: device type)
            0x2f => (slot.dev_obj.subsystem_id() >> 8) as u8,
            0x34 => {
                if caps.is_some() {
                    0x40
                } else {
                    0x00
                }
            } // capability list pointer
            0x06 => {
                if caps.is_some() {
                    0x10
                } else {
                    0x00
                }
            } // status low: CAPABILITIES_LIST (bit4)
            0x3c => 0x00, // interrupt line (filled by guest / ACPI)
            0x3d => slot.dev_obj.interrupt_pin(), // interrupt pin (INTA..D)
            0x3e => 0x00,
            0x3f => 0x00,
            _ if off >= 0x40 => {
                if let Some(c) = &caps {
                    let i = (off - 0x40) as usize;
                    return c.get(i).copied().unwrap_or(0);
                }
                0x00
            }
            _ => 0x00,
        }
    }

    /// BAR bytes, including the "size probe" behavior: writing all-ones and reading back tells the
    /// guest the BAR size (PCI 3.0 6.2.5.1). We don't track the all-ones probe explicitly; instead
    /// we report the BAR base, and on a size-probe (write 0xFFFFFFFF) we return ~(size-1) mask.
    fn bar_byte(&self, slot: &Slot, off: u8) -> u8 {
        // BAR index by walking slot.bars and their slot widths.
        let mut byte_off = 0x10u32;
        for (bi, bar) in slot.bars.iter().enumerate() {
            let width = if bar.is_64 && !bar.is_io { 8u32 } else { 4u32 };
            if (off as u32) >= byte_off && (off as u32) < byte_off + width {
                let rel = ((off as u32) - byte_off) as u64;
                // Value the guest reads: the programmed base (low bits masked per BAR type), except
                // in the "probe" state we return the size mask. Since we always report base, the
                // guest's sizing probe of 0xFFFFFFFF will read back our base; to be spec-correct for
                // sizing we return ~(size-1) masked with the address, but only the guest knows it is
                // probing. qemu tracks it; we emulate the common result by returning base for reads
                // and remembering writes below.
                let v = if bar.probe {
                    // Sizing probe: report ~(size-1), with the low type bits: I/O keeps bit1..0 = 01,
                    // memory keeps bit3..0 = 0.
                    let mask = !(bar.size - 1);
                    if bar.is_io {
                        (mask & !0x3u64) | 0x1
                    } else {
                        mask & !0xfu64
                    }
                } else if bar.is_io {
                    (bar.base & !0x3) | 0x1
                } else {
                    bar.base & !0xf
                };
                if let Some(b) = v.to_le_bytes().get(rel as usize) {
                    return *b;
                }
                return 0;
            }
            byte_off += width;
            let _ = bi;
        }
        0
    }

    /// Capability pointer (offset of first capability in config space). We place vendor caps after
    /// the 64-byte header. Devices that need caps implement `cap_pointer` via this default of 0x40.
    fn cap_pointer(&self, _slot: &Slot) -> u8 {
        0x40
    }

    /// Write config space. Handles BAR programming and the "write 0xFFFFFFFF then size" probe.
    pub fn write_config(&mut self, bus: u8, dev: u8, func: u8, reg: u8, len: usize, val: u32) {
        let slot = match self.find(bus, dev, func) {
            Some(s) => s,
            None => return,
        };
        // BARs at 0x10..0x28.
        if (0x10..0x28).contains(&reg) {
            let mut byte_off = 0x10u32;
            for bar in slot.bars.iter_mut() {
                let width = if bar.is_64 && !bar.is_io { 8u32 } else { 4u32 };
                if (reg as u32) >= byte_off && (reg as u32) < byte_off + width {
                    let shift = ((reg as u32) - byte_off) * 8;
                    if val == 0xFFFF_FFFF {
                        bar.probe = true; // next read reports the size mask
                    } else {
                        bar.probe = false;
                        // Program the (low 32 bits of the) base.
                        let w = (val & 0xFFFF_FFFF) as u64;
                        let clear = !((0xFFFF_FFFFu64) << shift);
                        bar.base = (bar.base & clear) | ((w & !0xf) << shift);
                    }
                    return;
                }
                byte_off += width;
            }
            return;
        }
        // Command register (0x04/0x05): persist the bits the guest sets.
        if reg == 0x04 || reg == 0x05 {
            let b = val.to_le_bytes();
            for (i, &byte) in b.iter().enumerate().take(len.min(4)) {
                let off = reg.wrapping_add(i as u8);
                if off == 0x04 {
                    slot.command = (slot.command & 0xff00) | byte as u16;
                } else if off == 0x05 {
                    slot.command = (slot.command & 0x00ff) | ((byte as u16) << 8);
                }
            }
            return;
        }
        // Device-specific config bytes (e.g. LPC PMBASE) at 0x40..: deliver to the device.
        if reg >= 0x40 {
            let bytes = val.to_le_bytes();
            let mut handled = false;
            for (i, &b) in bytes.iter().enumerate().take(len.min(4)) {
                if let Some(_) = slot.dev_obj.config_read(reg.wrapping_add(i as u8)) {
                    slot.dev_obj.config_write(reg.wrapping_add(i as u8), b);
                    handled = true;
                }
            }
            if handled {
                return;
            }
        }
        // Capability writes and other bytes: ignored (read-only model for this milestone).
        tracing::debug!(
            reg = format!("{:#x}", reg),
            val = format!("{:#x}", val),
            "pci cfg write (ignored)"
        );
    }

    /// Route an MMIO access to the function whose memory BAR contains `addr`. Returns Some(bar_index,
    /// offset) if matched.
    pub fn find_mmio(&self, addr: u64) -> Option<(usize, u8, u64)> {
        for (si, slot) in self.slots.iter().enumerate() {
            for (bi, bar) in slot.bars.iter().enumerate() {
                if !bar.is_io && bar.size > 0 && addr >= bar.base && addr < bar.base + bar.size {
                    return Some((si, bi as u8, addr - bar.base));
                }
            }
        }
        None
    }

    /// Route an I/O-port access to the function whose I/O BAR contains `port`. Returns
    /// Some(slot_index, bar_index, offset) if matched. Legacy virtio-0.9.5 uses an I/O BAR (OVMF's
    /// VirtioPciDevice reads it via PciIo->Io), so devices with a legacy I/O BAR are reached here.
    pub fn find_io(&self, port: u16) -> Option<(usize, u8, u64)> {
        let addr = port as u64;
        for (si, slot) in self.slots.iter().enumerate() {
            for (bi, bar) in slot.bars.iter().enumerate() {
                if bar.is_io && bar.size > 0 && addr >= bar.base && addr < bar.base + bar.size {
                    return Some((si, bi as u8, addr - bar.base));
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::GuestMem;

    struct Dummy;
    impl PciDevice for Dummy {
        fn vendor_id(&self) -> u16 {
            0x1AF4
        }
        fn device_id(&self) -> u16 {
            0x1042
        }
        fn class(&self) -> (u8, u8, u8) {
            (1, 0, 0)
        }
        fn bars(&self) -> Vec<Bar> {
            vec![Bar::mem(0x4000)]
        }
        fn mmio_read(&mut self, _b: u8, _o: u64, d: &mut [u8]) {
            for b in d.iter_mut() {
                *b = 0xAB;
            }
        }
        fn mmio_write(&mut self, _b: u8, _o: u64, _d: &[u8], _m: &GuestMem) {}
    }

    #[test]
    fn decode_addr_fields() {
        // enable | bus 0 | dev 2 | func 0 | reg 0
        let a = 0x8000_0000u32 | (2 << 11);
        let (en, bus, dev, func, reg) = PciBridge::decode_addr(a);
        assert!(en);
        assert_eq!(bus, 0);
        assert_eq!(dev, 2);
        assert_eq!(func, 0);
        assert_eq!(reg, 0);
    }

    #[test]
    fn absent_function_reads_all_ones() {
        let mut br = PciBridge::new();
        assert_eq!(br.read_config(0, 5, 0, 0, 4), 0xFFFF_FFFF);
    }

    #[test]
    fn vendor_device_and_class() {
        let mut br = PciBridge::new();
        br.add(0, 2, 0, Box::new(Dummy));
        let id = br.read_config(0, 2, 0, 0x00, 4);
        assert_eq!(id & 0xffff, 0x1AF4, "vendor id");
        assert_eq!((id >> 16) & 0xffff, 0x1042, "device id");
        let cls = br.read_config(0, 2, 0, 0x09, 3);
        assert_eq!(cls & 0xff, 0x00, "prog-if");
        assert_eq!((cls >> 8) & 0xff, 0x00, "subclass");
        assert_eq!((cls >> 16) & 0xff, 0x01, "class = mass storage");
    }

    #[test]
    fn bar_size_probe_and_assignment() {
        let mut br = PciBridge::new();
        br.add(0, 2, 0, Box::new(Dummy));
        // Size probe: write all-ones to BAR0, read back ~(size-1).
        br.write_config(0, 2, 0, 0x10, 4, 0xFFFF_FFFF);
        let mask = br.read_config(0, 2, 0, 0x10, 4);
        assert_eq!(mask, !(0x4000u32 - 1) & !0xf, "probe returns ~(size-1)");
        // Assign base.
        br.write_config(0, 2, 0, 0x10, 4, 0xC000_0000);
        assert_eq!(
            br.read_config(0, 2, 0, 0x10, 4),
            0xC000_0000,
            "base readback"
        );
        // find_mmio routes a hit.
        assert_eq!(br.find_mmio(0xC000_0010).map(|(_, _, off)| off), Some(0x10));
        assert!(br.find_mmio(0xD000_0000).is_none());
    }
}

#[cfg(test)]
mod cap_tests {
    use super::*;
    #[test]
    fn virtio_pci_cap_chain() {
        let mut br = PciBridge::new();
        let f = std::fs::File::create(
            std::env::temp_dir().join(format!("pci-cap-{}.img", std::process::id())),
        )
        .unwrap();
        let dev = crate::virtio_pci_blk::VirtioPciBlk::new(
            Box::new(crate::disk::RawDisk::new(f).unwrap()), 15).unwrap();
        br.add(0, 2, 0, Box::new(dev));
        // Capability pointer at 0x34 must be 0x40.
        assert_eq!(
            br.read_config(0, 2, 0, 0x34, 1) & 0xff,
            0x40,
            "cap pointer = 0x40"
        );
        // Status (0x06) bit4 (CAPABILITIES_LIST) set.
        assert_ne!(
            br.read_config(0, 2, 0, 0x06, 1) & 0x10,
            0,
            "status CAP list"
        );
        // First cap at 0x40 is the COMMON vendor capability (0x09), next -> 0x50 (NOTIFY).
        let c0 = br.read_config(0, 2, 0, 0x40, 4);
        assert_eq!(c0 & 0xff, 0x09, "PCI_CAP_ID_VNDR (COMMON) at 0x40");
        assert_eq!((c0 >> 8) & 0xff, 0x50, "next cap 0x50");
        assert_eq!((c0 >> 24) & 0xff, 1, "COMMON_CFG type");
        // NOTIFY at 0x50: cap_vndr=0x09, type = 2 at offset +3.
        let c1 = br.read_config(0, 2, 0, 0x50, 4);
        assert_eq!(c1 & 0xff, 0x09, "PCI_CAP_ID_VNDR (NOTIFY) at 0x50");
        assert_eq!((c1 >> 24) & 0xff, 2, "NOTIFY type");
        // MSI-X cap is last, at 0x84 (id 0x11).
        assert_eq!(
            br.read_config(0, 2, 0, 0x84, 1) & 0xff,
            0x11,
            "PCI_CAP_ID_MSIX at 0x84"
        );
    }

    #[test]
    fn read_0x40_single_byte() {
        let mut br = PciBridge::new();
        let f = std::fs::File::create(
            std::env::temp_dir().join(format!("pci-40-{}.img", std::process::id())),
        )
        .unwrap();
        let dev = crate::virtio_pci_blk::VirtioPciBlk::new(
            Box::new(crate::disk::RawDisk::new(f).unwrap()), 15).unwrap();
        br.add(0, 2, 0, Box::new(dev));
        // 1-byte read at 0x40 must be 0x09 (PCI_CAP_ID_VNDR): COMMON cap leads the chain.
        assert_eq!(
            br.read_config(0, 2, 0, 0x40, 1) & 0xff,
            0x09,
            "cap id at 0x40 = VNDR (COMMON)"
        );
    }
}

#[cfg(test)]
mod hostbridge_tests {
    use super::*;
    #[test]
    fn host_bridge_present_at_0_0_0() {
        let mut br = PciBridge::new();
        br.add(0, 0, 0, Box::new(HostBridge::new()));
        let id = br.read_config(0, 0, 0, 0x00, 4);
        assert_eq!(id, 0x29C0_8086, "vendor 8086 device 29c0");
        let cls = br.read_config(0, 0, 0, 0x09, 3);
        assert_eq!((cls >> 16) & 0xff, 0x06, "class bridge");
    }
}

#[cfg(test)]
mod read_width_tests {
    use super::*;
    #[test]
    fn host_bridge_word_read_at_2_is_device_id() {
        let mut br = PciBridge::new();
        br.add(0, 0, 0, Box::new(HostBridge::new()));
        // 16-bit read at 0x2 should be 0x29c0 (device id).
        assert_eq!(br.read_config(0, 0, 0, 0x02, 2) & 0xffff, 0x29c0);
        // 16-bit read at 0x0 = vendor 0x8086.
        assert_eq!(br.read_config(0, 0, 0, 0x00, 2) & 0xffff, 0x8086);
        // 4-byte at 0 = 0x29c08086.
        assert_eq!(br.read_config(0, 0, 0, 0x00, 4), 0x29c0_8086);
    }
}

#[cfg(test)]
mod gpucap_test {
    use super::*;
    #[test]
    fn gpu_common_cap_4byte_read() {
        let mut br = PciBridge::new();
        br.add(
            0,
            3,
            0,
            Box::new(crate::virtio_pci_gpu::VirtioPciGpu::new(16)),
        );
        let v = br.read_config(0, 3, 0, 0x40, 4);
        eprintln!("0x40 4-byte = {:#x}", v);
        assert_eq!(v & 0xff, 0x09, "cap id");
        assert_eq!((v >> 8) & 0xff, 0x50, "next");
        assert_eq!((v >> 16) & 0xff, 16, "cap_len should be 16");
        assert_eq!((v >> 24) & 0xff, 1, "COMMON cfg_type");
    }
}

#[cfg(test)]
mod nvme_class_test {
    use super::*;
    #[test]
    fn nvme_classcode_3byte_at_0x09() {
        let mut br = PciBridge::new();
        let f = std::fs::File::create(
            std::env::temp_dir().join(format!("nvme-cls-{}.img", std::process::id())),
        )
        .unwrap();
        let dev = crate::nvme::Nvme::new(f, 17).unwrap();
        br.add(0, 4, 0, Box::new(dev));
        // 3-byte read at 0x09: prog-if=0x02, subclass=0x08, class=0x01
        let v = br.read_config(0, 4, 0, 0x09, 3);
        assert_eq!(v & 0xff, 0x02, "prog-if NVMHCI");
        assert_eq!((v >> 8) & 0xff, 0x08, "subclass NVM");
        assert_eq!((v >> 16) & 0xff, 0x01, "class mass storage");
        assert_eq!(v, 0x010802, "full 3-byte class code");
    }
}
