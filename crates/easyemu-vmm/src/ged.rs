//! ACPI Generic Event Device (GED), matching qemu's microvm default (`hw/acpi/generic_event_device.c`).
//!
//! On a hardware-reduced ACPI machine like `microvm` there is no PM1 control block; poweroff and reset
//! are driven through the GED instead. The guest's `acpi_ged` driver reads the event-select register at
//! `GED_BASE + 0` (a 4-byte read-to-clear selector) inside its `_EVT` handler, and writes the sleep
//! control / reset registers in the `REGS` page at `GED_BASE + 0x200`.
//!
//! Layout (qemu microvm: GED_MMIO_BASE = 0xfea00000):
//!   +0x000  EVT region, offset 0:  4-byte event selector (read clears)
//!   +0x200  REGS region:  +0x00 SLEEP_CTL (write: SLP_TYP=5 & SLP_EN -> poweroff)
//!                         +0x01 SLEEP_STS (read 0)
//!                         +0x02 RESET     (write 0x42 -> reset request)

pub const GED_BASE: u64 = 0xfea0_0000;
pub const GED_LEN: u64 = 0x400;
const REGS_OFF: u64 = 0x200;

// REGS register offsets within the REGS page (qemu ACPI_GED_REG_*).
const REG_SLEEP_CTL: u64 = 0x00;
const REG_SLEEP_STS: u64 = 0x01;
const REG_RESET: u64 = 0x02;
const RESET_VALUE: u8 = 0x42;
const SLP_TYP_S5: u32 = 5;

#[derive(Default)]
pub struct Ged {
    /// Event selector returned by the EVT read (bit0 = mem hotplug, bit1 = power-down, ...). qemu
    /// leaves it 0 until an event fires; we currently only model the power-button path via PM, so the
    /// selector stays 0 unless set. Kept for correctness of the read-to-clear register.
    sel: u32,
    /// Set when the guest asked for S5 (poweroff) by writing SLEEP_CTL.
    pub power_off: bool,
    /// Set when the guest asked for a reset via the RESET register.
    pub reset: bool,
}

impl Ged {
    pub fn new() -> Self {
        Ged::default()
    }

    pub fn owns(addr: u64) -> bool {
        addr >= GED_BASE && addr < GED_BASE + GED_LEN
    }

    /// Set the pending event selector (e.g. power-down event bit) before raising IRQ9.
    pub fn set_event(&mut self, sel: u32) {
        self.sel |= sel;
    }

    pub fn read(&mut self, addr: u64, data: &mut [u8]) {
        let off = addr - GED_BASE;
        for b in data.iter_mut() {
            *b = 0;
        }
        if off < REGS_OFF {
            // EVT region: selector is read-to-clear at offset 0 (4-byte little-endian).
            if off == 0 && data.len() >= 4 {
                let v = self.sel;
                self.sel = 0;
                data[..4].copy_from_slice(&v.to_le_bytes());
            }
        } else {
            let roff = off - REGS_OFF;
            match roff {
                REG_SLEEP_STS => {
                    if let Some(b) = data.first_mut() {
                        *b = 0;
                    }
                }
                _ => {}
            }
        }
    }

    pub fn write(&mut self, addr: u64, data: &[u8]) {
        let off = addr - GED_BASE;
        if off < REGS_OFF {
            return;
        }
        let roff = off - REGS_OFF;
        let v = data.first().copied().unwrap_or(0) as u32;
        match roff {
            REG_SLEEP_CTL => {
                let slp_typ = (v >> 2) & 0x7;
                let slp_en = (v >> 5) & 0x1;
                if slp_en == 1 && slp_typ == SLP_TYP_S5 {
                    self.power_off = true;
                }
            }
            REG_SLEEP_STS => {}
            REG_RESET => {
                if v as u8 == RESET_VALUE {
                    self.reset = true;
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sleep_ctl_s5_requests_poweroff() {
        let mut g = Ged::new();
        // SLP_TYP=5 (bits 2..4), SLP_EN=1 (bit5) => 0x20 | (5<<2) = 0x34
        g.write(GED_BASE + REGS_OFF + REG_SLEEP_CTL, &[0x34]);
        assert!(g.power_off);
    }

    #[test]
    fn reset_register_value() {
        let mut g = Ged::new();
        g.write(GED_BASE + REGS_OFF + REG_RESET, &[RESET_VALUE]);
        assert!(g.reset);
    }

    #[test]
    fn evt_selector_read_to_clear() {
        let mut g = Ged::new();
        g.set_event(0x2);
        let mut b = [0u8; 4];
        g.read(GED_BASE, &mut b);
        assert_eq!(u32::from_le_bytes(b), 2);
        let mut b2 = [0u8; 4];
        g.read(GED_BASE, &mut b2);
        assert_eq!(u32::from_le_bytes(b2), 0, "selector cleared after read");
    }

    #[test]
    fn owns_range() {
        assert!(Ged::owns(GED_BASE));
        assert!(Ged::owns(GED_BASE + 0x3FF));
        assert!(!Ged::owns(GED_BASE + GED_LEN));
    }
}
