//! A minimal ACPI HPET (High Precision Event Timer) MMIO model at 0xFED0_0000, matching the device
//! qemu q35 exposes by default (and advertises in an HPET ACPI table + the FADT HPET_BLK field).
//!
//! WHY: MEASURED against a qemu q35 boot of the same Windows/BlissOS disks, qemu's ACPI includes an
//! HPET table pointing at 0xFED00000, and both the Windows 10 HAL and the Linux kernel pick HPET (or
//! fall back to it) as a clocksource/clockevent. easyemu exposed no HPET at all, so a guest that
//! programs HPET (or probes it and finds nothing) can stall in its timer/HAL init. This model reports
//! the standard capabilities, a free-running main counter derived from the host monotonic clock, and
//! three comparators (enough for the "3 timers, 64-bit, 1 comparator each" qemu default: GCAP says
//! NUM_TIM_CAP=2). Interrupt delivery is intentionally not wired (guests here use the LAPIC timer / PIT
//! for ticks); the counter alone satisfies clocksource selection and HAL probing.

pub const HPET_BASE: u64 = 0xFED0_0000;
pub const HPET_SIZE: u64 = 0x400;

// Register block (offsets from HPET_BASE, all 64-bit, accessed 32-bit halves by guests).
const REG_GCAP_ID: u64 = 0x00; // General Capabilities and ID
const REG_PERIOD: u64 = 0x04; // Main Counter Tick Period (femtoseconds)
const REG_GEN_CONF: u64 = 0x10; // General Configuration
const REG_GEN_INT_STS: u64 = 0x20; // General Interrupt Status
const REG_MAIN_COUNTER: u64 = 0xF0; // Main Counter Value

/// Femto-seconds per tick. MEASURED: qemu's HPET_CLK_PERIOD is 10 ns (100 MHz) — the guests calibrate
/// the HPET frequency from GCAP/period and from the observed counter rate, so a wrong period makes the
/// Windows 10 HAL's timer init fail (bugcheck 0x5C Arg1=0x110 HAL_TIMER_INITIALIZATION_FAILURE). Use
/// 10 ns to match qemu exactly.
const CLK_PERIOD_FS: u64 = 10_000_000; // 10 ns

pub struct Hpet {
    gen_conf: u64,
    gen_int_sts: u64,
    /// Guest-programmed per-timer config/compare (3 timers, 0x20 bytes each from 0x100).
    timers: [[u32; 8]; 3], // 8 dwords per timer: cfg/complo/comphi/fsb (0x20 bytes)
    /// Host instant at construction, for the counter.
    start: std::time::Instant,
}

impl Default for Hpet {
    fn default() -> Self {
        Self::new()
    }
}

impl Hpet {
    pub fn new() -> Self {
        Hpet {
            gen_conf: 0,
            gen_int_sts: 0,
            timers: [[0u32; 8]; 3],
            start: std::time::Instant::now(),
        }
    }

    pub fn owns(addr: u64) -> bool {
        (HPET_BASE..HPET_BASE + HPET_SIZE).contains(&addr)
    }

    /// GCAP_ID: REV_ID=1 (bits 0..8), NUM_TIM_CAP=2 (3 timers, bits 8..13), COUNT_SIZE_CAP=1 (64-bit,
    /// bit 13), LEG_RT_CAP=1 (bit 15), VENDOR_ID=0x8086 (bits 16..32), COUNTER_SIZE=1 (bit 32).
    /// GCAP_ID (offset 0x00) + PERIOD (offset 0x04). In the 64-bit view of the first register,
    /// bits 32..63 are the main-counter tick period in femtoseconds. MEASURED: qemu reports 10 ns
    /// (10_000_000 fs); returning anything else (we returned 1 fs via a stray 1<<32) makes the Windows
    /// 10 HAL compute a bogus HPET frequency and fail timer init (bugcheck 0x5C Arg1=0x110
    /// HAL_TIMER_INITIALIZATION_FAILURE). REV_ID=1, NUM_TIM_CAP=2 (3 timers), COUNT_SIZE_CAP=1 (bit13,
    /// 64-bit), LEG_RT_CAP=1 (bit15), VENDOR_ID=0x8086 (bits16..31).
    fn gcap_id(&self) -> u64 {
        (1u64)
            | (2u64 << 8)
            | (1u64 << 13)
            | (1u64 << 15)
            | (0x8086u64 << 16)
            | (CLK_PERIOD_FS << 32)
    }

    fn main_counter(&self) -> u64 {
        // Elapsed ns / 10 ns per tick (100 MHz, qemu's HPET_CLK_PERIOD).
        let ns = self.start.elapsed().as_nanos() as u64;
        ns / 10
    }

    /// Advance the HPET and report a fired periodic/one-shot timer interrupt this tick, if any.
    /// Returns (gsi, fire) where `gsi` is the IOAPIC GSI the timer is routed to (qemu routing rules:
    /// legacy mode -> timer0=GSI2, timer1=GSI8; otherwise config bits 9..13 = the GSI). `fire` is true
    /// when a timer's comparator was reached AND its interrupt is enabled (HPET_TN_INT_ENB bit2).
    /// The Windows HAL's timer init arms an HPET timer and waits for the interrupt; easyemu previously
    /// never delivered it -> bugcheck 0x5C Arg1=0x110 HAL_TIMER_INITIALIZATION_FAILURE.
    pub fn advance(&mut self) -> Option<(u32, bool)> {
        if self.gen_conf & 0x1 == 0 {
            return None; // ENABLE_CNF clear
        }
        let counter = self.main_counter();
        let legacy = self.gen_conf & 0x2 != 0; // LEG_RT_CNF
        for tn in 0..3usize {
            let cfg = self.timers[tn][0]; // lower dword: bits0-1 type,2 int_enb,3 type_level...
            let enable = cfg & 0x4 != 0; // HPET_TN_INT_ENB
            if !enable {
                continue;
            }
            let comp = (self.timers[tn][1] as u64) | ((self.timers[tn][2] as u64) << 32);
            // Periodic (type bit0=1 with period) or one-shot. Use simple expiry on comparator.
            let hit = counter >= comp;
            // Re-arm periodic timer: if (cfg bit3?) we treat type low bits; advance comparator by
            // period for periodic. We approximate: on hit, bump comparator by main-counter delta so it
            // fires again (periodic), else leave (one-shot, cleared).
            if hit {
                self.gen_int_sts |= 1u64 << tn;
                let route = if legacy && tn <= 1 { if tn == 0 { 2 } else { 8 } }
                            else { (cfg >> 9) & 0x1f };
                // periodic if bit3 of config (TYPE_CNF) is set -> re-arm by moving comparator forward.
                if cfg & 0x8 != 0 {
                    let period = comp; // best-effort
                    let _ = period;
                    // re-arm relative to now
                    let next = counter.saturating_add(1);
                    self.timers[tn][1] = next as u32;
                    self.timers[tn][2] = (next >> 32) as u32;
                }
                return Some((route, true));
            }
        }
        None
    }

    pub fn read(&self, off: u64, data: &mut [u8]) {
        let (base, word): (u64, u64) = match off & !0x7 {
            REG_GCAP_ID => (REG_GCAP_ID, self.gcap_id()),
            REG_GEN_CONF => (REG_GEN_CONF, self.gen_conf),
            REG_GEN_INT_STS => (REG_GEN_INT_STS, self.gen_int_sts),
            REG_MAIN_COUNTER => (REG_MAIN_COUNTER, self.main_counter()),
            o if (0x100..0x100 + 3 * 0x20).contains(&o) => {
                let t = ((o - 0x100) / 0x20) as usize;
                let w = ((o - 0x100) % 0x20) / 4;
                let lo = self.timers[t][w as usize] as u64;
                let hi = if w < 7 { self.timers[t][w as usize + 1] as u64 } else { 0 };
                (o, (hi << 32) | lo)
            }
            o => (o, 0),
        };
        let lane = (off - base) as usize; // 0..8 byte lane within the selected 64-bit word
        for (k, b) in data.iter_mut().enumerate() {
            let byte_idx = lane + k;
            *b = if byte_idx < 8 { (word >> (8 * byte_idx)) as u8 } else { 0 };
        }
    }

    pub fn write(&mut self, off: u64, data: &[u8]) {
        // Assemble the written bytes into a 64-bit word at the aligned register.
        let base = off & !0x7;
        let lane = (off - base) as usize;
        let mut word: u64 = match base {
            REG_GEN_CONF => self.gen_conf,
            REG_GEN_INT_STS => self.gen_int_sts,
            o if (0x100..0x100 + 3 * 0x20).contains(&o) => {
                let t = ((o - 0x100) / 0x20) as usize;
                let w = ((o - 0x100) % 0x20) / 4;
                let lo = self.timers[t][w as usize] as u64;
                let hi = if w < 7 { self.timers[t][w as usize + 1] as u64 } else { 0 };
                (hi << 32) | lo
            }
            _ => 0,
        };
        for (k, &b) in data.iter().enumerate() {
            let byte_idx = lane + k;
            if byte_idx < 8 {
                word &= !(0xFFu64 << (8 * byte_idx));
                word |= (b as u64) << (8 * byte_idx);
            }
        }
        match base {
            REG_GEN_CONF => self.gen_conf = word & 0x3, // ENABLE_CNF (bit0), LEG_RT_CNF (bit1)
            REG_GEN_INT_STS => self.gen_int_sts = word, // write-1-to-clear; harmless to store
            o if (0x100..0x100 + 3 * 0x20).contains(&o) => {
                let t = ((o - 0x100) / 0x20) as usize;
                let w = ((o - 0x100) % 0x20) / 4;
                self.timers[t][w as usize] = word as u32;
                if w < 7 {
                    self.timers[t][w as usize + 1] = (word >> 32) as u32;
                }
            }
            _ => {}
        }
    }
}
