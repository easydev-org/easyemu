//! A userspace-emulated second IOAPIC (ioapic2), matching qemu microvm's default layout.
//!
//! qemu's microvm enables a second IOAPIC by default (via split-irqchip): IO-APIC[1] at
//! `0xfed00000` (IO_APIC_DEFAULT_ADDRESS + 0x10000) with GSI base 24, and routes virtio-mmio IRQs
//! onto GSIs 24..47. KVM's *in-kernel* irqchip models only one IOAPIC, so we cannot ask the kernel to
//! deliver GSIs 24+. Instead we emulate IOAPIC2 in userspace: the guest programs the RTE (vector,
//! destination LAPIC, mask, trigger) through the standard IOREGSEL/IOREGWIN registers, and when a
//! device raises a GSI >= 24 we translate the RTE into an MSI (LAPIC address + vector) and inject it
//! with KVM_SIGNAL_MSI — the same delivery mechanism the NVMe MSI path already uses. This gives the
//! guest an observably qemu-identical interrupt topology (two IOAPICs described in MADT, virtio on
//! GSI 24+) while keeping the working in-kernel IOAPIC0 for legacy lines (PIT/serial/RTC).

pub const IOAPIC2_BASE: u64 = 0xFED0_0000;
pub const IOAPIC2_SIZE: u64 = 0x1000;
/// Primary IOAPIC (IOAPIC0) base. Under split-irqchip KVM drops the in-kernel IOAPIC0, so it reads
/// back all-ones and Linux "skips" it — leaving GSI 0-23 (PIT timer on GSI2, GED on GSI9, ...) with no
/// route. qemu emulates IOAPIC0 in userspace for split mode; we do the same. GSI base 0, 24 entries.
pub const IOAPIC0_BASE: u64 = 0xFEC0_0000;
/// GSI base of IOAPIC2 (qemu IO_APIC_SECONDARY_IRQBASE): GSIs 24..47.
pub const IOAPIC2_GSI_BASE: u32 = 24;
const NUM_RTE: usize = 24;

const IOREGSEL: u64 = 0x00;
const IOWIN: u64 = 0x10;

const REG_ID: u32 = 0x00;
const REG_VER: u32 = 0x01;
const REG_ARB: u32 = 0x02;
const RTE_BASE: u32 = 0x10; // 0x10..0x10+2*NUM_RTE, two dwords per RTE

#[derive(Clone, Copy, Default)]
struct Rte {
    /// Low 32 bits (vector in bits 0..8, delivery mode, dest mode, polarity, trigger, mask bit16).
    lo: u32,
    /// High 32 bits (destination APIC id in bits 24..32).
    hi: u32,
}

impl Rte {
    fn masked(&self) -> bool {
        self.lo & (1 << 16) != 0
    }
    fn vector(&self) -> u8 {
        (self.lo & 0xff) as u8
    }
    fn dest(&self) -> u8 {
        (self.hi >> 24) as u8
    }
}

pub struct IoApic2 {
    id: u32,
    ioregsel: u32,
    rte: [Rte; NUM_RTE],
    base: u64,
    gsi_base: u32,
}

impl Default for IoApic2 {
    fn default() -> Self {
        Self::new()
    }
}

impl IoApic2 {
    pub fn new() -> Self {
        IoApic2 {
            id: 1,
            ioregsel: 0,
            rte: [Rte::default(); NUM_RTE],
            base: IOAPIC2_BASE,
            gsi_base: IOAPIC2_GSI_BASE,
        }
    }

    /// Build a userspace IOAPIC at an arbitrary base / GSI base / id. IOAPIC0 =
    /// `with(IOAPIC0_BASE, 0, 0)`; IOAPIC2 = `new()`.
    pub fn with(base: u64, gsi_base: u32, id: u32) -> Self {
        IoApic2 {
            id,
            ioregsel: 0,
            rte: [Rte::default(); NUM_RTE],
            base,
            gsi_base,
        }
    }

    pub fn owns(addr: u64) -> bool {
        addr >= IOAPIC2_BASE && addr < IOAPIC2_BASE + IOAPIC2_SIZE
    }
    pub fn owns_addr(&self, addr: u64) -> bool {
        addr >= self.base && addr < self.base + IOAPIC2_SIZE
    }
    /// Current IOREGSEL index (diagnostic).
    pub fn sel(&self) -> u32 {
        self.ioregsel
    }

    /// GSIs whose RTE is programmed (vector != 0) and unmasked (diagnostic + generic delivery).
    pub fn programmed_gsis(&self) -> Vec<u32> {
        let mut v = Vec::new();
        for (i, r) in self.rte.iter().enumerate() {
            if !r.masked() && r.vector() != 0 {
                v.push(self.gsi_base + i as u32);
            }
        }
        v
    }

    fn reg_read(&self, reg: u32) -> u32 {
        match reg {
            REG_ID => self.id << 24,
            // IOAPIC version register layout (Intel 82093AA): bits 0-7 = version, bits 16-23 =
            // maximum redirection entry (NUM_RTE-1). qemu reports version 0x20 for both IOAPICs;
            // we had the fields swapped (version in 16-23), so Linux logged "version 23" and derived
            // the wrong pin count (GSI 24-41 instead of 24-47). Match qemu exactly.
            REG_VER => (0x20 << 0) | (((NUM_RTE as u32) - 1) << 16),
            REG_ARB => 0,
            r if r >= RTE_BASE => {
                let idx = ((r - RTE_BASE) / 2) as usize;
                if idx < NUM_RTE {
                    if (r - RTE_BASE) % 2 == 0 {
                        self.rte[idx].lo
                    } else {
                        self.rte[idx].hi
                    }
                } else {
                    0
                }
            }
            _ => 0,
        }
    }

    fn reg_write(&mut self, reg: u32, val: u32) {
        match reg {
            REG_ID => self.id = (val >> 24) & 0xf,
            r if r >= RTE_BASE => {
                let idx = ((r - RTE_BASE) / 2) as usize;
                if idx < NUM_RTE {
                    if (r - RTE_BASE) % 2 == 0 {
                        self.rte[idx].lo = val
                    } else {
                        self.rte[idx].hi = val
                    }
                }
            }
            _ => {}
        }
    }

    pub fn read(&mut self, addr: u64, data: &mut [u8]) {
        let off = addr - self.base;
        let v = if off == IOREGSEL {
            self.ioregsel
        } else if off == IOWIN {
            self.reg_read(self.ioregsel)
        } else {
            0
        };
        for (i, b) in data.iter_mut().enumerate() {
            *b = (v >> (8 * (i & 3))) as u8; // little-endian lane within a dword access
        }
    }

    pub fn write(&mut self, addr: u64, data: &[u8]) {
        let off = addr - self.base;
        let v = data
            .iter()
            .take(4)
            .enumerate()
            .fold(0u32, |a, (i, b)| a | ((*b as u32) << (8 * i)));
        if off == IOREGSEL {
            self.ioregsel = v;
        } else if off == IOWIN {
            self.reg_write(self.ioregsel, v);
        }
    }

    /// Translate a raised GSI (>= our GSI base) into an MSI (LAPIC address, data) to inject, if the
    /// corresponding RTE is programmed and unmasked. Returns None if masked or out of range.
    pub fn msi_for_gsi(&self, gsi: u32, level: bool) -> Option<(u64, u32)> {
        if gsi < self.gsi_base {
            return None;
        }
        let idx = (gsi - self.gsi_base) as usize;
        if idx >= NUM_RTE {
            return None;
        }
        let rte = self.rte[idx];
        if rte.masked() {
            return None;
        }
        let vec = rte.vector();
        if vec == 0 {
            return None;
        }
        // Fixed-delivery to the destination LAPIC: MSI address = 0xFEE00000 | (dest << 12).
        let dest = rte.dest();
        let addr = 0xFEE0_0000u64 | ((dest as u64) << 12);
        // Level-triggered RTEs set bit 15 (trigger mode) in lo; we don't model level re-assert here
        // beyond the poll loop's deassert handling, so the data is just the vector.
        let _ = level;
        Some((addr, vec as u32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn madtable_regs() {
        let mut io = IoApic2::new();
        io.write(IOAPIC2_BASE + IOREGSEL, &REG_ID.to_le_bytes());
        let mut b = [0u8; 4];
        io.read(IOAPIC2_BASE + IOWIN, &mut b);
        assert_eq!(u32::from_le_bytes(b) >> 24, 1, "IOAPIC id = 1");
        io.write(IOAPIC2_BASE + IOREGSEL, &REG_VER.to_le_bytes());
        io.read(IOAPIC2_BASE + IOWIN, &mut b);
        let ver = u32::from_le_bytes(b);
        assert_eq!(ver & 0xff, 0x20, "version 0x20 (matches qemu)");
        assert_eq!(
            (ver >> 16) & 0xff,
            NUM_RTE as u32 - 1,
            "max redirection = 23"
        );
    }

    #[test]
    fn rte_program_yields_msi() {
        let mut io = IoApic2::new();
        // Program RTE for GSI 24 (idx 0): lo = vector 0x40 (unmasked, bit16=0), hi = dest 0.
        io.write(IOAPIC2_BASE + IOREGSEL, &RTE_BASE.to_le_bytes());
        io.write(IOAPIC2_BASE + IOWIN, &0x40u32.to_le_bytes());
        io.write(IOAPIC2_BASE + IOREGSEL, &(RTE_BASE + 1).to_le_bytes());
        io.write(IOAPIC2_BASE + IOWIN, &0u32.to_le_bytes());
        let msi = io.msi_for_gsi(24, true).expect("unmasked RTE -> msi");
        assert_eq!(msi.1, 0x40, "vector");
        assert_eq!(msi.0, 0xFEE0_0000, "LAPIC addr, dest 0");
    }

    #[test]
    fn masked_rte_no_msi() {
        let mut io = IoApic2::new();
        io.write(IOAPIC2_BASE + IOREGSEL, &RTE_BASE.to_le_bytes());
        io.write(IOAPIC2_BASE + IOWIN, &(0x40u32 | (1 << 16)).to_le_bytes()); // masked
        io.write(IOAPIC2_BASE + IOREGSEL, &(RTE_BASE + 1).to_le_bytes());
        io.write(IOAPIC2_BASE + IOWIN, &0u32.to_le_bytes());
        assert!(io.msi_for_gsi(24, true).is_none());
    }
}
