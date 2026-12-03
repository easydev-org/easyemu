//! A minimal MC146818-compatible CMOS/RTC at I/O 0x70 (index) / 0x71 (data).
//!
//! WHY IT MATTERS FOR UEFI: OVMF reads the conventional-memory and extended-memory sizes from CMOS
//! (registers 0x17/0x18, 0x30/0x31, 0x34/0x35, 0x5b/0x5c) exactly as SeaBIOS does - qemu programs
//! those in pc.c. If CMOS reads garbage (an unmodeled 0xFF), the firmware believes RAM is enormous and
//! builds page tables above 4 GiB, then triple-faults. MEASURED: OVMF died at rip=0x8361c5 touching
//! 0x100fef000 (>4GiB) with no CMOS modelled. This provides the memory-size registers with qemu's
//! formulas, plus a ticking-free RTC (time fields are static 0; only the memory size is load-bearing
//! for boot).
//!
//! Register file is 128 bytes. 0x70 write selects the index (bit7 = NMI disable, masked off); 0x71
//! reads/writes the selected byte.

pub struct Cmos {
    regs: [u8; 128],
    index: u8,
}

impl Cmos {
    /// Build the CMOS with qemu's memory-size registers filled from the low RAM size.
    pub fn new(below_4g: u64) -> Self {
        let mut regs = [0u8; 128];
        // Status registers: a valid RTC/CMOS state so OVMF does not think it is broken.
        regs[0x0A] = 0x26; // UIP=0, DV=010, RS=0110
        regs[0x0B] = 0x02; // 24h, BCD off? use binary (bit2=0 -> BCD); keep 0x02
        regs[0x0D] = 0x80; // valid RAM and time
        regs[0x0F] = 0x00; // shutdown status
        regs[0x10] = 0x00; // floppy type
        regs[0x32] = 0x00; // century placeholder (BCD)
        // Memory sizes (qemu hw/i386/pc.c), in the units each register expects:
        //   0x17/0x18: extended memory (next 64 MiB) in KiB, clamped 0xffff
        //   0x30/0x31: same value (duplicate)
        //   0x34/0x35: memory 16MiB..4GiB in 64 KiB units
        //   0x5b/0x5c: memory above 4 GiB in 64 KiB units  (0 here - we map no RAM above 4GiB)
        let kib64 = if below_4g > 1 * 1024 * 1024 { ((below_4g - 1 * 1024 * 1024) / 1024).min(0xffff) } else { 0 };
        regs[0x17] = (kib64 & 0xff) as u8;
        regs[0x18] = ((kib64 >> 8) & 0xff) as u8;
        regs[0x30] = (kib64 & 0xff) as u8;
        regs[0x31] = ((kib64 >> 8) & 0xff) as u8;
        let m16_4g = if below_4g > 16 * 1024 * 1024 { ((below_4g - 16 * 1024 * 1024) / (64 * 1024)).min(0xffff) } else { 0 };
        regs[0x34] = (m16_4g & 0xff) as u8;
        regs[0x35] = ((m16_4g >> 8) & 0xff) as u8;
        regs[0x5b] = 0; // above-4GiB mem / 64KiB = 0
        regs[0x5c] = 0;
        // Base memory in KiB at 0x15/0x16 (640).
        regs[0x15] = 0x80;
        regs[0x16] = 0x02; // 0x0280 = 640 KiB
        Cmos { regs, index: 0 }
    }

    /// Write the index port 0x70. Bit 7 is the NMI-disable flag; the low 7 bits select the register.
    pub fn write_index(&mut self, v: u8) {
        self.index = v & 0x7F;
    }

    /// Read the selected data register.
    pub fn read_data(&self) -> u8 {
        self.regs[(self.index & 0x7F) as usize]
    }

    /// Write the selected data register (memory-size regs are read-only to the guest here, but RTC
    /// time/status writes are accepted so the firmware's probes don't fault).
    pub fn write_data(&mut self, v: u8) {
        let i = (self.index & 0x7F) as usize;
        // Keep the memory-size registers authoritative even if the guest writes them.
        if matches!(i, 0x17|0x18|0x30|0x31|0x34|0x35|0x5b|0x5c|0x15|0x16) {
            return;
        }
        self.regs[i] = v;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rd(c: &mut Cmos, idx: u8) -> u8 { c.write_index(idx); c.read_data() }

    #[test]
    fn extended_memory_kib_for_1gib() {
        // below_4g = 1 GiB -> extended memory = (1GiB - 1MiB)/1KiB = 1047552 -> clamped 0xffff.
        let mut c = Cmos::new(1 << 30);
        let hi = rd(&mut c, 0x30) as u16 | ((rd(&mut c, 0x31) as u16) << 8);
        assert_eq!(hi, 0xffff, "ext mem clamped to 0xffff");
    }

    #[test]
    fn mem_16m_4g_units_for_1gib() {
        // (1GiB - 16MiB)/64KiB = 16128 = 0x3F00.
        let mut c = Cmos::new(1 << 30);
        let v = rd(&mut c, 0x34) as u16 | ((rd(&mut c, 0x35) as u16) << 8);
        assert_eq!(v, 0x3f00);
    }

    #[test]
    fn above_4g_is_zero() {
        let mut c = Cmos::new(1 << 30);
        assert_eq!(rd(&mut c, 0x5b), 0);
        assert_eq!(rd(&mut c, 0x5c), 0);
    }

    #[test]
    fn base_memory_640k() {
        let mut c = Cmos::new(1 << 30);
        let v = rd(&mut c, 0x15) as u16 | ((rd(&mut c, 0x16) as u16) << 8);
        assert_eq!(v, 640);
    }
}
