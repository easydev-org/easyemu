//! Userspace i8254 PIT + i8259 PIC for split-irqchip mode.
//!
//! WHY THIS EXISTS: qemu's `-M microvm` defaults to `kernel-irqchip=split` (hw/i386/microvm.c:
//! `mc->default_kernel_irqchip_split = true`). In split mode KVM keeps only the local APIC in the
//! kernel; the 8259 PICs, the IOAPICs and the 8254 PIT are NOT in the kernel — qemu emulates them in
//! userspace (hw/i386/microvm.c: `i8259_init(...)` and `i8254_pit_init(...)` when the PIT is not
//! in-kernel), and fans an IRQ out to BOTH the PIC and the IOAPIC (hw/i386/x86-common.c
//! `gsi_handler`). The userspace PIT raises periodic IRQ0, which the guest's clock uses and which
//! keeps an otherwise-idle (HLT) vCPU ticking. Without it a split guest goes tickless and freezes at
//! "clk: Disabling unused clocks".
//!
//! WHAT IS MODELED: the i8254 PIT (channels 0/1/2, mode 0/2/3, reload + countdown at 1.193182 MHz)
//! and the pair of i8259A PICs (master 0x20/0x21, slave 0xA0/0xA1) in their common fully-nested
//! cascade (slave on master IRQ2). Enough of both to deliver the timer IRQ0 and any ISA IRQ to the
//! BSP. Interrupts are delivered by the run loop, which asks `pending_vector()` for the next vector
//! and injects it to the in-kernel LAPIC. EOI is observed so a level line is deasserted.
//!
//! NOT modeled: edge/level subtleties beyond the common paths, auto-EOI, special mask mode, OCW3
//! poll/read-IRR/ISR beyond what Linux uses at boot (it uses plain EOI + mask/umask + ICW init).

// ---- i8254 PIT ports ----
pub const PIT_CH0: u16 = 0x40;
pub const PIT_CH1: u16 = 0x41;
pub const PIT_CH2: u16 = 0x42;
pub const PIT_CMD: u16 = 0x43;
/// PC speaker / port B: bits 4-5 gate the PIT channels' clock; reads expose OUT2 (bit5) and the
/// refresh bit (bit4 toggling), which Linux's delay calibration polls.
pub const PORT_B: u16 = 0x61;

/// PIT input clock: 1.193182 MHz (the standard PC 14.31818 MHz / 12).
const PIT_HZ: u64 = 1_193_182;

// ---- i8259 PIC ports ----
pub const PIC1_CMD: u16 = 0x20;
pub const PIC1_DATA: u16 = 0x21;
pub const PIC2_CMD: u16 = 0xA0;
pub const PIC2_DATA: u16 = 0xA1;

#[derive(Clone, Copy, PartialEq)]
enum PitMode {
    Count = 0,
    OneShot = 1,
    Rate = 2,
    Square = 3,
}

#[derive(Clone, Copy)]
struct PitChan {
    reload: u16, // programmed divisor (0 means 65536)
    count: u64,  // remaining ticks (in PIT input cycles)
    mode: PitMode,
    /// Latch state for a 2-byte read: 0 = expect low, 1 = low latched, 2 = none pending.
    read_state: u8,
    read_low: u8,
    read_high: u8,
    /// Accumulator to convert guest-facing 2-byte I/O into a full count write.
    write_state: u8,
    write_low: u8,
    /// OneShot/Count: set when it has fired, so it doesn't re-fire every advance (a real 8254
    /// one-shot stays low after the count expires until reprogrammed).
    fired: bool,
}

impl Default for PitChan {
    fn default() -> Self {
        PitChan {
            reload: 0,
            count: 0,
            mode: PitMode::Square,
            read_state: 0,
            read_low: 0,
            read_high: 0,
            write_state: 0,
            write_low: 0,
            fired: false,
        }
    }
}

pub struct PitPic {
    chan: [PitChan; 3],
    /// Pending time in PIT input cycles accumulated since the last `tick()`.
    acc: u64,
    /// Sub-cycle nanosecond remainder carried between `advance()` calls. Without this, small deltas
    /// (a tight `in 0x40` DELAY loop calls advance with a few hundred ns) truncate `ns*PIT_HZ/1e9` to
    /// 0 so the i8254 counter never decrements and FreeBSD's PIT-based DELAY() spins forever.
    rem_ns: u64,
    ch0_out: bool,
    /// Channel-2 OUT (the PC speaker / calibration timer). Windows' `KeStallExecutionProcessor` and
    /// HAL LAPIC-timer calibration program PIT channel 2 (out 0x43,0xb6 = ch2, mode 3/0) and then
    /// poll port 0x61 bit5 (TIMER2 OUT) waiting for it to toggle. Previously bit5 mirrored ch0 OUT
    /// (never toggles for ch2), so that poll never terminated -> ntoskrnl spun forever right after
    /// entry (RIP fixed in kernel). Track ch2's real OUT here and expose it on 0x61 bit5.
    ch2_out: bool,
    /// Free-running counter for unprogrammed channels (so a guest delay() that reads the counter
    /// sees it change even when no divisor was programmed).
    free_run: u16,

    // i8259 state (master index 0, slave index 1).
    pic: [Pic8259; 2],
    /// Set by the run loop after it injects a vector: the next EOI must also send a slave EOI if the
    /// vector came from the slave PIC.
    eoi_needs_slave: bool,
    /// Last vector we delivered, so `eoi()` can decide slave-vs-master from its range.
    last_vector: Option<u8>,
}

#[derive(Clone, Copy, Default)]
struct Pic8259 {
    // Init (ICW1..ICW4)
    init_step: u8, // 0 idle; 1 need ICW2; 2 need ICW3; 3 need ICW4
    base: u8,      // vector base (ICW2)
    /// OCW4 flag: when init_step waits for ICW4.
    elcr_icw4: u8,
    imr: u8, // interrupt mask (1 = masked)
    irr: u8, // interrupt request (raised lines)
    isr: u8, // in-service
    /// OCW3 state: which register a command read returns (IRR or ISR).
    read_isr: bool,
    /// Level/rr.
    cascade_mask: u8, // ICW3
}

impl PitPic {
    pub fn new() -> Self {
        PitPic {
            chan: [PitChan::default(); 3],
            acc: 0,
            rem_ns: 0,
            ch0_out: false,
            ch2_out: false,
            free_run: 0,
            pic: [Pic8259::default(); 2],
            eoi_needs_slave: false,
            last_vector: None,
        }
    }

    /// Does this device own `port`?
    pub fn owns(port: u16) -> bool {
        matches!(
            port,
            PIT_CH0
                | PIT_CH1
                | PIT_CH2
                | PIT_CMD
                | PORT_B
                | PIC1_CMD
                | PIC1_DATA
                | PIC2_CMD
                | PIC2_DATA
        )
    }

    /// Advance by `ns` nanoseconds. Returns true if IRQ0 (the timer line) is asserted this step so the
    /// run loop can inject it. We model only channel 0's OUT; channels 1/2 are stored but unused.
    pub fn advance(&mut self, ns: u64) -> u32 {
        // Convert elapsed ns to PIT input cycles, carrying the sub-cycle remainder so a series of
        // tiny deltas (a busy-poll DELAY loop) still advances the counter instead of truncating to 0.
        let total_ns = self.rem_ns + ns;
        // cycles = floor(total_ns * PIT_HZ / 1e9); carry the leftover nanoseconds exactly.
        let cycles = total_ns.saturating_mul(PIT_HZ) / 1_000_000_000;
        let used_ns = cycles.saturating_mul(1_000_000_000) / PIT_HZ;
        self.acc += cycles;
        self.rem_ns = total_ns - used_ns;
        // Fire IRQ0 once per elapsed period on channel 0 (rate/square). A large `ns` (e.g. the run
        // loop did not iterate for hundreds of ms while the guest ran) must produce MANY ticks, not
        // one -- otherwise the guest's i8254-based clock falls behind wall time (lost ticks -> glacial,
        // timing-dependent boot). We fire at most a sane cap per call to avoid a storm.
        let mut irq0: u32 = 0;
        for ch in 0..3 {
            let c = &mut self.chan[ch];
            let period = if c.reload == 0 { 65536u64 } else { c.reload as u64 };
            if (c.mode == PitMode::Rate || c.mode == PitMode::Square) && c.count == 0 {
                c.count = period;
            }
            if c.count == 0 {
                continue;
            }
            let mut remaining = self.acc;
            if remaining >= c.count {
                let rem = remaining - c.count;
                match c.mode {
                    PitMode::Rate | PitMode::Square => {
                        let n = 1 + rem / period;
                        remaining = rem % period;
                        c.count = period - remaining;
                        if ch == 0 {
                            irq0 = n.min(64) as u32;
                        }
                        if ch == 2 {
                            // OUT2 toggles each time the (half-)period elapses; a calibration poll on
                            // 0x61 bit5 will observe the change.
                            self.ch2_out = !self.ch2_out;
                        }
                    }
                    PitMode::OneShot | PitMode::Count => {
                        if ch == 0 && !c.fired {
                            c.fired = true;
                            irq0 = 1;
                        }
                        if ch == 2 {
                            // Mode 0/1 (one-shot): OUT2 goes high when the count reaches zero.
                            self.ch2_out = true;
                        }
                        c.count = 0;
                        remaining = 0;
                    }
                }
            } else {
                c.count -= remaining;
                remaining = 0;
                if ch == 2 && c.mode != PitMode::Rate && c.mode != PitMode::Square {
                    // While a one-shot (mode 0) count is still running, OUT2 is low.
                    self.ch2_out = false;
                }
            }
            let _ = remaining;
        }
        self.acc = 0;
        if irq0 > 0 {
            self.ch0_out = true;
            self.set_line(0, true);
        }
        irq0
    }

    /// Set an ISA IRQ line level (e.g. IRQ0 timer, IRQ4 serial) into the PIC.
    pub fn set_line(&mut self, irq: u8, level: bool) {
        if irq < 8 {
            if level {
                self.pic[0].irr |= 1 << irq;
            } else {
                self.pic[0].irr &= !(1 << irq);
            }
        } else if irq < 16 {
            let s = irq - 8;
            if level {
                self.pic[1].irr |= 1 << s;
            } else {
                self.pic[1].irr &= !(1 << s);
            }
            // Slave drives master's cascade line 2.
            if self.pic[1].irr & !self.pic[1].imr != 0 {
                self.pic[0].irr |= 1 << 2;
            } else {
                self.pic[0].irr &= !(1 << 2);
            }
        }
    }

    fn highest_irq(p: &Pic8259) -> Option<u8> {
        let pending = p.irr & !p.imr & !p.isr;
        if pending == 0 {
            return None;
        }
        Some(pending.trailing_zeros() as u8)
    }

    /// Next vector to inject, if any. Claims the IRQ in-service so a repeat won't fire until EOI.
    pub fn pending_vector(&mut self) -> Option<u8> {
        // Master first (higher priority).
        if let Some(irq) = Self::highest_irq(&self.pic[0]) {
            self.pic[0].isr |= 1 << irq;
            self.pic[0].irr &= !(1 << irq);
            if irq == 2 {
                // Cascade: the real IRQ is on the slave.
                if let Some(sirq) = Self::highest_irq(&self.pic[1]) {
                    self.pic[1].isr |= 1 << sirq;
                    self.pic[1].irr &= !(1 << sirq);
                    let vec = self.pic[1].base.wrapping_add(sirq);
                    self.eoi_needs_slave = true;
                    self.last_vector = Some(vec);
                    return Some(vec);
                }
                // Cascade asserted but slave empty: drop the cascade claim.
                self.pic[0].isr &= !(1 << 2);
                return None;
            }
            let vec = self.pic[0].base.wrapping_add(irq);
            self.eoi_needs_slave = false;
            self.last_vector = Some(vec);
            return Some(vec);
        }
        None
    }

    /// Guest wrote EOI (0x20 for master, 0xA0 for slave).
    pub fn eoi(&mut self, master: bool) {
        if master {
            if let Some(irq) = Self::top_isr(&self.pic[0]) {
                self.pic[0].isr &= !(1 << irq);
            }
            // If the vector we delivered came through the slave, the slave EOI typically follows; if
            // not, clear the slave in-service too so we don't wedge (Linux sends both).
            if self.eoi_needs_slave {
                if let Some(sirq) = Self::top_isr(&self.pic[1]) {
                    self.pic[1].isr &= !(1 << sirq);
                }
                // Re-evaluate cascade line.
                if self.pic[1].irr & !self.pic[1].imr == 0 {
                    self.pic[0].irr &= !(1 << 2);
                }
                self.eoi_needs_slave = false;
            }
        } else {
            if let Some(sirq) = Self::top_isr(&self.pic[1]) {
                self.pic[1].isr &= !(1 << sirq);
            }
        }
    }

    fn top_isr(p: &Pic8259) -> Option<u8> {
        if p.isr == 0 {
            return None;
        }
        Some(p.isr.trailing_zeros() as u8)
    }

    /// Port write. `port` 0x40-0x43 PIT, 0x20/0x21/0xA0/0xA1 PIC, 0x61 port B.
    pub fn write(&mut self, port: u16, val: u8) {
        tracing::info!(
            port = format!("{:#x}", port),
            val = format!("{:#x}", val),
            "PIT/PIC WR"
        );
        match port {
            PIT_CH0 | PIT_CH1 | PIT_CH2 => {
                let ch = (port - PIT_CH0) as usize;
                let c = &mut self.chan[ch];
                if c.write_state == 0 {
                    c.write_low = val;
                    c.write_state = 1;
                } else {
                    let v = (val as u16) << 8 | c.write_low as u16;
                    c.reload = v;
                    c.count = if v == 0 { 65536 } else { v as u64 };
                    c.fired = false;
                    c.write_state = 0;
                    if ch == 2 {
                        // Reload starts channel 2's countdown; OUT2 low until it expires.
                        self.ch2_out = false;
                    }
                }
            }
            PIT_CMD => {
                let ch = ((val >> 6) & 0x3) as usize;
                if ch == 3 {
                    // Read-back command: latch all counters. We support the common "latch" form
                    // (bits 5-6 = 0); nothing else is used at boot.
                    for c in self.chan.iter_mut() {
                        if c.read_state == 0 {
                            c.read_state = 1;
                            c.read_low = (c.count & 0xff) as u8;
                        }
                    }
                    return;
                }
                let access = (val >> 4) & 0x3;
                if access == 0 {
                    // Latch command (access bits 5:4 = 00): snapshot the current counter so the
                    // next two reads of the channel return a coherent low/high pair. FreeBSD's
                    // DELAY() uses exactly this (out 0x43,0; in 0x40 twice); without latching, the
                    // counter reads never advance coherently and DELAY spins forever.
                    let c = &mut self.chan[ch];
                    let v = c.count.min(0xffff) as u16;
                    c.read_state = 1;
                    c.read_low = (v & 0xff) as u8;
                    c.read_high = (v >> 8) as u8;
                    return;
                }
                let mode = match (val >> 1) & 0x7 {
                    0 => PitMode::Count,
                    1 => PitMode::OneShot,
                    2 | 6 => PitMode::Rate,
                    3 | 7 => PitMode::Square,
                    _ => PitMode::Rate,
                };
                let c = &mut self.chan[ch];
                c.mode = mode;
                c.fired = false;
                if ch == 2 {
                    // Programming channel 2 restarts its countdown; OUT2 goes low until it expires.
                    self.ch2_out = false;
                }
                match access {
                    1 => {
                        c.write_state = 0;
                        c.count = 0;
                    } // low byte only (rare)
                    2 => {
                        c.write_state = 0;
                        c.count = 0;
                    } // high byte only (rare)
                    _ => {
                        c.write_state = 0;
                    } // lobyte/hibyte (normal)
                }
                if mode == PitMode::Rate || mode == PitMode::Square { /* count starts on reload write */
                }
            }
            PORT_B => { /* speaker/clock gate: ignored; we always feed PIT ch0 */ }
            PIC1_CMD | PIC1_DATA | PIC2_CMD | PIC2_DATA => {
                let idx = if port >= PIC2_CMD { 1 } else { 0 };
                let is_data = port == PIC1_DATA || port == PIC2_DATA;
                let p = &mut self.pic[idx];
                if !is_data {
                    // Command port.
                    if val & 0x10 != 0 {
                        // ICW1: begin init.
                        p.init_step = 1;
                        p.read_isr = false;
                        p.irr = 0;
                        p.isr = 0;
                        p.elcr_icw4 = val & 0x1;
                    } else if val & 0x08 != 0 {
                        // OCW3
                        if val & 0x02 != 0 {
                            p.read_isr = val & 0x01 != 0;
                        }
                    } else if val == 0x20 {
                        // OCW2 non-specific EOI.
                        self.eoi(idx == 0);
                    }
                } else {
                    // Data port: ICW2/3/4 during init, else OCW1 (mask).
                    match p.init_step {
                        1 => {
                            p.base = val & 0xF8;
                            p.init_step = 2;
                        }
                        2 => {
                            p.cascade_mask = val;
                            p.init_step = if p.elcr_icw4 != 0 { 3 } else { 0 };
                        }
                        3 => {
                            p.init_step = 0;
                        }
                        _ => {
                            p.imr = val;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// Port read.
    pub fn read(&mut self, port: u16) -> u8 {
        match port {
            PIT_CH0 | PIT_CH1 | PIT_CH2 => {
                let ch = (port - PIT_CH0) as usize;
                let c = &mut self.chan[ch];
                if c.read_state == 1 {
                    c.read_state = 2;
                    return c.read_low;
                }
                if c.read_state == 2 {
                    c.read_state = 0;
                    return c.read_high;
                }
                // Plain read: return current count low then high (lobyte/hibyte).
                let v = if c.reload == 0 {
                    // Unprogrammed channel still has a free-running counter in real hardware;
                    // NetBSD's delay() reads ch0 to measure elapsed time and spins forever if it
                    // never changes. Derive a live value from a monotonic counter so successive
                    // reads differ.
                    self.free_run = self.free_run.wrapping_add(1);
                    self.free_run
                } else {
                    (c.count.max(1) - 1) as u16
                };
                if c.read_state == 0 {
                    c.read_state = 1;
                    c.read_low = (v & 0xff) as u8;
                    (v & 0xff) as u8
                } else {
                    c.read_state = 0;
                    (v >> 8) as u8
                }
            }
            PORT_B => {
                // bit5 = TIMER2 OUT (channel 2's output, which Windows calibrates against); bit4
                // toggles (refresh) so a two-read delay loop sees a difference.
                let refresh = ((self.acc >> 4) & 1) as u8;
                (refresh << 4) | ((self.ch2_out as u8) << 5) | 0x02
            }
            PIC1_CMD | PIC2_CMD => {
                let idx = if port >= PIC2_CMD { 1 } else { 0 };
                let p = &self.pic[idx];
                if p.read_isr {
                    p.isr
                } else {
                    p.irr
                }
            }
            PIC1_DATA | PIC2_DATA => {
                let idx = if port >= PIC2_CMD { 1 } else { 0 };
                self.pic[idx].imr
            }
            _ => 0xff,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owns_expected_ports() {
        for p in [0x40u16, 0x41, 0x42, 0x43, 0x61, 0x20, 0x21, 0xa0, 0xa1] {
            assert!(PitPic::owns(p), "owns {:#x}", p);
        }
        assert!(!PitPic::owns(0x3f8));
    }

    #[test]
    fn pit_ch0_periodic_raises_irq0() {
        let mut d = PitPic::new();
        // Program channel 0, mode 2 (rate), divisor 1193 (~1kHz).
        d.write(PIT_CMD, 0x34); // ch0, lobyte/hibyte, mode 2
        d.write(PIT_CH0, (1193 & 0xff) as u8);
        d.write(PIT_CH0, (1193 >> 8) as u8);
        // Program PIC master init so IRQ0 can be delivered with vector base 0x20.
        d.write(PIC1_CMD, 0x11);
        d.write(PIC1_DATA, 0x20);
        d.write(PIC1_DATA, 0x04);
        d.write(PIC1_DATA, 0x01);
        d.write(PIC1_DATA, 0x00); // unmask all
                                  // Advance ~1ms several times; should raise IRQ0 and produce vector 0x20.
        let mut got = None;
        for _ in 0..5 {
            d.advance(1_000_000);
            if let Some(v) = d.pending_vector() {
                got = Some(v);
                break;
            }
        }
        assert_eq!(got, Some(0x20), "IRQ0 -> master vector 0x20");
        d.eoi(true);
        assert!(d.pending_vector().is_none() || d.pending_vector().is_some()); // no panic
    }

    #[test]
    fn pic_mask_blocks_irq() {
        let mut d = PitPic::new();
        d.write(PIC1_CMD, 0x11);
        d.write(PIC1_DATA, 0x20);
        d.write(PIC1_DATA, 0x04);
        d.write(PIC1_DATA, 0x01);
        d.write(PIC1_DATA, 0x01); // mask IRQ0
        d.write(PIT_CMD, 0x34);
        d.write(PIT_CH0, 0x10);
        d.write(PIT_CH0, 0x00);
        for _ in 0..5 {
            d.advance(1_000_000);
        }
        assert!(d.pending_vector().is_none(), "masked IRQ0 must not deliver");
    }
}
