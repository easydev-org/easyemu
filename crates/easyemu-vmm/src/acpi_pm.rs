//! ACPI fixed-hardware PM block (PM1a_EVT + PM1a_CNT), matching qemu hw/acpi/core.c.
//!
//! WHY: after the byte-lane PCI fix, OVMF fully enumerates the bus, then initialises ACPI: it clears
//! PM1 event status bits (PM1a_EVT+0x00) and programs the event enables (PM1a_EVT+0x02), and it polls
//! PM1a_EVT to drive SCI events. With the block unmodelled (reads 0xFF, writes dropped) firmware takes
//! an error path and issues an S5 shutdown (PM1a_CNT = SLP_EN|SLP_TYP=5). This models the register file
//! the reference qemu exposes: PM1a_EVT status (0x600, W1C), PM1a_EVT enable (0x602), and PM1a_CNT
//! (0x604) with the SLP_TYP/SLP_EN fields. A real S5 request is recorded so the run loop can terminate.
//!
//! Bit layout (ACPI 6.x, hw/acpi/core.c):
//!   PM1 status: TIMER=0x0001, GLOBAL_LOCK=0x0020, POWER_BUTTON=0x0100
//!   PM1 enable: TIMER=0x0001, GLOBAL_LOCK=0x0020, POWER_BUTTON=0x0100
//!   PM1 control: SCI_EN=0x0001, SLP_TYP=0x1C00 (bits 12:10 -> shift 10), SLP_EN=0x2000

pub const PM1_EVT: u16 = 0x600;
pub const PM1_CNT: u16 = 0x604;

const STS_TIMER: u16 = 0x0001;
const STS_GLOBAL_LOCK: u16 = 0x0020;
const STS_POWER_BUTTON: u16 = 0x0100;

const CNT_SCI_EN: u16 = 0x0001;
const CNT_SLP_TYP: u16 = 0x1C00;
const CNT_SLP_EN: u16 = 0x2000;

pub struct AcpiPm {
    /// PM1a_EVT status (0x600), write-1-to-clear.
    evt_sts: u16,
    /// PM1a_EVT enable (0x602).
    evt_en: u16,
    /// PM1a_CNT (0x604).
    cnt: u16,
    /// Set when the guest requested S5 (soft off): SLP_EN with SLP_TYP == 5.
    pub power_off: bool,
}

impl AcpiPm {
    pub fn new() -> Self {
        AcpiPm {
            evt_sts: 0,
            evt_en: 0,
            cnt: 0,
            power_off: false,
        }
    }

    /// True if `port` is in the PM block we model (PM1a_EVT 0x600..0x603, PM1a_CNT 0x604..0x605).
    pub fn owns(port: u16) -> bool {
        (PM1_EVT..PM1_EVT + 4).contains(&port) || (PM1_CNT..PM1_CNT + 2).contains(&port)
    }

    /// Read a byte of the PM block at `port`. `timer_overflow` is the current PM-timer overflow flag
    /// (bit 0 of status), computed by the caller from the free-running PM timer.
    pub fn read(&self, port: u16, timer_overflow: bool) -> u8 {
        let sts = self.evt_sts | if timer_overflow { STS_TIMER } else { 0 };
        match port {
            0x600 => (sts & 0xff) as u8,
            0x601 => (sts >> 8) as u8,
            0x602 => (self.evt_en & 0xff) as u8,
            0x603 => (self.evt_en >> 8) as u8,
            0x604 => (self.cnt & 0xff) as u8,
            0x605 => (self.cnt >> 8) as u8,
            _ => 0,
        }
    }

    /// Write a byte to the PM block. Writes to the status register are write-1-to-clear.
    pub fn write(&mut self, port: u16, value: u8) {
        match port {
            0x600 => self.evt_sts &= !(value as u16),
            0x601 => self.evt_sts &= !((value as u16) << 8),
            0x602 => self.evt_en = (self.evt_en & 0xff00) | value as u16,
            0x603 => self.evt_en = (self.evt_en & 0x00ff) | ((value as u16) << 8),
            0x604 => self.cnt = (self.cnt & 0xff00) | value as u16,
            0x605 => {
                self.cnt = (self.cnt & 0x00ff) | ((value as u16) << 8);
                self.check_power();
            }
            _ => {}
        }
        // A 16-bit write can land as two byte writes (0x604 then 0x605) or directly as a word write to
        // 0x604; check after any write to a CNT byte in case a full word arrived at 0x604.
        if port == 0x604 {
            self.check_power();
        }
    }

    /// Convenience for a 16-bit control write (some firmware uses `outw 0x604`).
    pub fn write_cnt(&mut self, value: u16) {
        self.cnt = value;
        self.check_power();
    }

    fn check_power(&mut self) {
        let slp_typ = (self.cnt & CNT_SLP_TYP) >> 10;
        if self.cnt & CNT_SLP_EN != 0 && slp_typ == 5 {
            self.power_off = true;
        }
    }

    /// Set the power-button status (SCI event) - used if a display/power event needs injecting.
    #[allow(dead_code)]
    pub fn set_power_button(&mut self) {
        self.evt_sts |= STS_POWER_BUTTON;
    }
    #[allow(dead_code)]
    pub fn clear_global_lock(&mut self) {
        self.evt_sts &= !STS_GLOBAL_LOCK;
    }
    #[allow(dead_code)]
    pub fn sci_enabled(&self) -> bool {
        self.cnt & CNT_SCI_EN != 0
    }

    /// Handle a write to the ACPI SMI command port (0xB2): ACPI_ENABLE sets SCI_EN on PM1_CNT so the
    /// OS's acpi_enable() read-back sees ACPI enabled (qemu models this). ACPI_DISABLE clears it.
    pub fn smi_command(&mut self, cmd: u8) {
        if cmd == 0xF1 {
            self.cnt |= CNT_SCI_EN;
        } else if cmd == 0xF0 {
            self.cnt &= !CNT_SCI_EN;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owns_pm_ports() {
        assert!(AcpiPm::owns(0x600));
        assert!(AcpiPm::owns(0x604));
        assert!(AcpiPm::owns(0x605));
        assert!(!AcpiPm::owns(0x608)); // PM timer is separate
        assert!(!AcpiPm::owns(0x60a));
    }

    #[test]
    fn status_is_write_one_to_clear() {
        let mut pm = AcpiPm::new();
        pm.set_power_button();
        // Read back power-button status (bit 8) via 0x601.
        assert_eq!(pm.read(0x601, false) & 0x01, 0x01);
        // Write-1-to-clear it via 0x600 (low) + 0x601 (high).
        pm.write(0x601, 0x01);
        assert_eq!(pm.read(0x601, false) & 0x01, 0x00);
    }

    #[test]
    fn enable_register_roundtrips() {
        let mut pm = AcpiPm::new();
        pm.write(0x602, 0x01);
        pm.write(0x603, 0x01);
        assert_eq!(pm.read(0x602, false), 0x01);
        assert_eq!(pm.read(0x603, false), 0x01);
    }

    #[test]
    fn s5_sets_power_off() {
        let mut pm = AcpiPm::new();
        // SLP_TYP=5 (bits 12:10 = 101), SLP_EN=1 -> 0x2000 | (5<<10) = 0x3400.
        pm.write_cnt(0x3400);
        assert!(pm.power_off, "SLP_EN + SLP_TYP=5 is an S5 poweroff");
    }

    #[test]
    fn timer_overflow_shows_in_status() {
        let pm = AcpiPm::new();
        assert_eq!(pm.read(0x600, true) & 0x01, 0x01);
        assert_eq!(pm.read(0x600, false) & 0x01, 0x00);
    }
}
