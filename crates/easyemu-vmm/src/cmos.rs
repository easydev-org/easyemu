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
    raw_index: u8,
    /// When register B bit7 (SET) is set by the guest, the RTC freezes its time registers (a real
    /// MC146818 stops updating in SET mode). MEASURED (Windows HAL): the HAL sets B.SET, reads the
    /// whole time block, then clears SET; if time keeps advancing DURING the SET window the two reads
    /// of a straddling second disagree and the HAL's consistency retry loop never terminates (the
    /// observed port-0x71 spin). We snapshot the wall clock at the 0->1 SET transition and serve it
    /// until SET clears.
    frozen_secs: Option<u64>,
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
        let kib64 = if below_4g > 1 * 1024 * 1024 {
            ((below_4g - 1 * 1024 * 1024) / 1024).min(0xffff)
        } else {
            0
        };
        regs[0x17] = (kib64 & 0xff) as u8;
        regs[0x18] = ((kib64 >> 8) & 0xff) as u8;
        regs[0x30] = (kib64 & 0xff) as u8;
        regs[0x31] = ((kib64 >> 8) & 0xff) as u8;
        let m16_4g = if below_4g > 16 * 1024 * 1024 {
            ((below_4g - 16 * 1024 * 1024) / (64 * 1024)).min(0xffff)
        } else {
            0
        };
        regs[0x34] = (m16_4g & 0xff) as u8;
        regs[0x35] = ((m16_4g >> 8) & 0xff) as u8;
        regs[0x5b] = 0; // above-4GiB mem / 64KiB = 0
        regs[0x5c] = 0;
        // Base memory in KiB at 0x15/0x16 (640).
        regs[0x15] = 0x80;
        regs[0x16] = 0x02; // 0x0280 = 640 KiB
        Cmos { regs, index: 0, raw_index: 0, frozen_secs: None }
    }

    /// Write the index port 0x70. Bit 7 is the NMI-disable flag; the low 7 bits select the register.
    pub fn write_index(&mut self, v: u8) {
        self.raw_index = v;
        self.index = v & 0x7F;
    }

    /// Current selected register index (for diagnostics).
    pub fn peek_index(&self) -> u8 {
        self.index
    }

    /// Raw value last written to port 0x70 (incl. the bit-7 NMI-disable flag).
    pub fn peek_raw_index(&self) -> u8 {
        self.raw_index
    }

    /// Read the selected data register.
    pub fn read_data(&self) -> u8 {
        let i = self.index & 0x7F;
        // RTC time registers are synthesized from the host clock (BCD, per register B bit2=0), so
        // firmware's PcRtc reads see a valid, advancing time. MEASURED: with static-0 time fields and
        // a writable register D, OVMF's PcRtc wrote D=0 (clearing Vrt) and then RtcWaitToUpdate failed
        // with EFI_DEVICE_ERROR -> ASSERT [PcRtc] PcRtcEntry.c(181) -> the pc machine never reached BDS.
        match i {
            0x00 => return bcd(self.rtc_now().5 as u32), // seconds
            0x02 => return bcd(self.rtc_now().4 as u32), // minutes
            0x04 => return bcd(self.rtc_now().3 as u32), // hours (24h, register B bit1=1)
            0x06 => return self.rtc_now().6,             // day of week (1..7)
            0x07 => return bcd(self.rtc_now().2 as u32), // day of month
            0x08 => return bcd(self.rtc_now().1 as u32), // month
            0x09 => return bcd((self.rtc_now().0 % 100) as u32), // year (2-digit BCD)
            0x32 => return bcd((self.rtc_now().0 / 100) as u32), // century (2-digit BCD)
            // Register A: report a real update cycle by toggling UIP (bit 7) briefly each second, as a
            // real MC146818 does. MEASURED: Windows HAL busy-polled this register forever (34M+ reads
            // of port 0x71, 0x0A selected) with UIP hardwired to 0; a driver that waits for an update
            // cycle to begin never observed one. Keep DV=010 and RS=0110 (0x26) in bits 6:0.
            0x0A => {
                let uip = if Self::uip_active() { 0x80 } else { 0x00 };
                return uip | (self.regs[0x0A] & 0x7F);
            }
            // Register C: interrupt flags (IRQF/PF/AF/UF). Reading clears them; we never latch any.
            0x0C => return 0x00,
            // Register D: Vrt (bit7) is the "valid RAM and time" battery flag and MUST read 1; it is
            // read-only. OVMF clears D then re-reads it and requires Vrt=1.
            0x0D => return 0x80,
            _ => {}
        }
        self.regs[i as usize]
    }

    /// Current broken-down UTC time as (year, month, day, hour, minute, second, day_of_week).
    fn rtc_now(&self) -> (u32, u8, u8, u8, u8, u8, u8) {
        use std::time::{SystemTime, UNIX_EPOCH};
        // SET-mode freeze: while register B bit7 is set, return the snapshot taken when SET was set,
        // so a read-block straddling a second boundary is self-consistent (see frozen_secs).
        if let Some(f) = self.frozen_secs {
            return civil_from_unix(f);
        }
        // Optional frozen clock (EASYEMU_RTC_FREEZE): every register read returns the SAME instant, so a
        // driver that reads the time block twice and retries until two reads match cannot see a
        // second-boundary mismatch. Diagnostic for the Windows HAL RTC retry loop.
        let secs = if std::env::var_os("EASYEMU_RTC_FREEZE").is_some() {
            1_700_000_000 // fixed instant (2023-11-14)
        } else {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        };
        civil_from_unix(secs)
    }

    /// True during a (simulated) RTC update cycle. A real MC146818 keeps UIP set ~2 ms around each
    /// one-second boundary (toggling 500 Hz state). We mark UIP for the first ~3 ms of each wall-clock
    /// second (based on sub-second nanoseconds), which is what Windows' HAL and other waiters expect
    /// to see occasionally.
    fn uip_active() -> bool {
        use std::time::{SystemTime, UNIX_EPOCH};
        // Real MC146818: UIP is set for ~2 ms ending at each 1-second update boundary, and CLEAR the
        // rest of the second. MEASURED (Windows): a fast 15ms-on/15ms-off toggle made Windows' RTC
        // "read time then verify UIP unchanged" loop retry forever (Status A 0x0A polled 21713x) --
        // the bit flipped mid-read every time. Report UIP set only for the first 2 ms of each second
        // so a read that starts when UIP=0 sees it stay 0 for the whole (~microsecond) register read.
        if std::env::var_os("EASYEMU_NO_UIP").is_some() { return false; }
        if std::env::var_os("EASYEMU_UIP_ALWAYS").is_some() { return true; }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_millis() < 2)
            .unwrap_or(false)
    }

    /// Write the selected data register (memory-size regs are read-only to the guest here, but RTC
    /// time/status writes are accepted so the firmware's probes don't fault).
    pub fn write_data(&mut self, v: u8) {
        let i = (self.index & 0x7F) as usize;
        // Keep the memory-size registers authoritative even if the guest writes them.
        if matches!(
            i,
            0x17 | 0x18 | 0x30 | 0x31 | 0x34 | 0x35 | 0x5b | 0x5c | 0x15 | 0x16
        ) {
            return;
        }
        // RTC time registers are synthesized on read; ignore writes to them.
        if matches!(i, 0x00 | 0x02 | 0x04 | 0x06 | 0x07 | 0x08 | 0x09 | 0x32) {
            return;
        }
        // Register D bit7 (Vrt) is read-only battery status; never let a write clear it.
        if i == 0x0D {
            self.regs[0x0D] = 0x80;
            return;
        }
        // Register A/0x0A: keep DV/RS bits sane even if written.
        if i == 0x0A {
            self.regs[0x0A] = (v & 0x7F) & !0x80; // force UIP=0
            return;
        }
        // Register B/0x0B: bit7 = SET (freeze updates). Freeze the time snapshot on the 0->1 edge and
        // release it on the 1->0 edge, so a HAL that sets SET, reads the block, then clears SET sees a
        // consistent time. MEASURED (Windows HAL): not freezing here made the port-0x71 retry loop.
        if i == 0x0B {
            let was_set = self.regs[0x0B] & 0x80 != 0;
            let now_set = v & 0x80 != 0;
            if now_set && !was_set {
                use std::time::{SystemTime, UNIX_EPOCH};
                self.frozen_secs = Some(
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0),
                );
            } else if !now_set && was_set {
                self.frozen_secs = None;
            }
            self.regs[0x0B] = v;
            return;
        }
        self.regs[i] = v;
    }
}

/// Route the MC146818 over the generic `Bus`: port 0x70 is the index latch (reads return 0xFF, as
/// qemu's mc146818 does), port 0x71 reads/writes the selected register. `base` is expected to be 0x70.
impl crate::bus::BusDevice for Cmos {
    fn read(&mut self, base: u64, offset: u64, data: &mut [u8]) {
        let port = base + offset;
        let v = match port {
            0x70 => 0xFF, // index port is write-only; a read returns 0xFF (qemu parity)
            0x71 => self.read_data(),
            _ => return,
        };
        for b in data.iter_mut() {
            *b = v;
        }
    }

    fn write(&mut self, base: u64, offset: u64, data: &[u8]) {
        let port = base + offset;
        let Some(&b) = data.first() else { return };
        match port {
            0x70 => self.write_index(b),
            0x71 => self.write_data(b),
            _ => {}
        }
    }
}

/// Convert a value to 2-digit BCD.
fn bcd(v: u32) -> u8 {
    let d = (v % 100) as u8;
    ((d / 10) << 4) | (d % 10)
}

/// Convert Unix seconds to (year, month, day, hour, minute, second, day_of_week[1..7]).
/// Standard civil-from-days algorithm (Howard Hinnant).
fn civil_from_unix(secs: u64) -> (u32, u8, u8, u8, u8, u8, u8) {
    let days = (secs / 86400) as i64;
    let sec_of_day = (secs % 86400) as u32;
    let hour = (sec_of_day / 3600) as u8;
    let minute = ((sec_of_day % 3600) / 60) as u8;
    let second = (sec_of_day % 60) as u8;
    // 1970-01-01 was a Thursday; UEFI day-of-week is 1=Sunday..7=Saturday.
    let dow0 = (((days % 7) + 7) % 7) as u8; // 0 for Thursday
    let dow = ((dow0 + 4) % 7) + 1;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u8;
    let year = (y + if m <= 2 { 1 } else { 0 }) as u32;
    (year, m, d, hour, minute, second, dow)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::BusDevice;

    #[test]
    fn busdevice_index_and_data_ports() {
        let mut c = Cmos::new(1 << 30);
        // Read of index port 0x70 returns 0xFF (write-only).
        let mut buf = [0u8; 1];
        c.read(0x70, 0, &mut buf);
        assert_eq!(buf[0], 0xFF);
        // Select reg 0x15 (base memory low) via 0x70, read it via 0x71 = 640 & 0xff = 0x80.
        c.write(0x70, 0, &[0x15]);
        c.read(0x70, 1, &mut buf);
        assert_eq!(buf[0], 640u32 as u8);
        // Writing data via 0x71 to a time register is ignored (synthesized on read).
        c.write(0x70, 0, &[0x00]);
        c.write(0x70, 1, &[0x99]);
        c.read(0x70, 1, &mut buf);
        assert_ne!(buf[0], 0x99, "time regs are synthesized, not stored");
    }

    #[test]
    fn cmos_through_generic_bus() {
        use std::sync::{Arc, RwLock};
        let bus = crate::bus::Bus::new();
        let dev: Arc<RwLock<dyn BusDevice>> = Arc::new(RwLock::new(Cmos::new(1 << 30)));
        bus.insert(dev.clone(), 0x70, 2).unwrap(); // owns 0x70..0x72
        // Select reg 0x15 then read 0x71 over the bus.
        bus.write(0x70, &[0x15]).unwrap();
        let mut buf = [0u8; 1];
        bus.read(0x71, &mut buf).unwrap();
        assert_eq!(buf[0], 640u32 as u8);
        // Index-port read returns 0xFF (write-only), not the bus default 0x00.
        bus.read(0x70, &mut buf).unwrap();
        assert_eq!(buf[0], 0xFF);
    }
    fn rd(c: &mut Cmos, idx: u8) -> u8 {
        c.write_index(idx);
        c.read_data()
    }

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
