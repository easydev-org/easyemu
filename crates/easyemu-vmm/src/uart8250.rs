//! A 16550A-compatible UART on COM1 (I/O ports 0x3F8..0x3FF), now backed by the rust-vmm
//! `vm-superio` crate's `Serial`.
//!
//! WHY THIS SHAPE: this module used to hand-model the full 16550A register set (IER/FCR/LCR/MCR/IIR/
//! LSR/MSR/SCR/DLL/DLM) so that a probing guest driver (Linux, FreeBSD's `ns8250`, ...) would see a
//! sane chip instead of a per-guest constant hack. `vm-superio` provides exactly that model — the
//! documented 16550A programming interface with the correct reset state, loopback semantics and (here
//! unused) interrupt triggering. We keep only the glue specific to easyemu:
//!   * the console sink is an `Arc<Mutex<File>>` shared with the `isa-debugcon` (0x402) path, so both
//!     the UART's THR writes and OVMF's debug port land in the same serial log;
//!   * input is fed from the `serial_rx` queue via `enqueue_raw_bytes` (the crate owns the RX FIFO and
//!     the RBR/LSR behaviour, so reading RBR pops correctly and LSR.DR reflects queued data).
//!
//! The only piece not delegated is conversion of the absolute COM1 port to a bank offset
//! (`port_offset`), which stays here because it is routing, not device state.

use std::io::Write;
use std::sync::{Arc, Mutex};

use vm_superio::serial::NoEvents;
use vm_superio::{Serial, Trigger};

/// The UART interrupt trigger: raises a shared "IRQ asserted" flag that the run loop uses to drive the
/// COM1 GSI4 line. qemu delivers IRQ4 for the serial port (MEASURED: ~21k IRQ4 assertions during a
/// boot) — the guest's serial driver uses TX-empty/RX interrupts, so without GSI4 the guest's console
/// write path stalls waiting for an IRQ that never comes.
#[derive(Clone)]
pub struct SerialTrigger {
    pub irq: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Trigger for SerialTrigger {
    type E = ();
    fn trigger(&self) -> Result<(), Self::E> {
        self.irq.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
}

/// Shared console sink: the serial log file. Both COM1 THR writes and the debugcon (0x402) write to
/// it, so it is `Arc<Mutex<…>>` and cheap to clone for either path.
pub type SharedSink = Arc<Mutex<std::fs::File>>;

/// A `Write` adapter over a shared, mutex-guarded `File`. `vm-superio`'s `Serial` writes the guest's
/// THR bytes through this, so the log file is shared with the debugcon path without each holding a
/// distinct fd/offset.
#[derive(Clone)]
pub struct MutexFile(pub SharedSink);

impl Write for MutexFile {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut f = self
            .0
            .lock()
            .map_err(|_| std::io::Error::other("serial log mutex poisoned"))?;
        // NO per-byte flush: a guest console write happens with IRQs off holding console_lock, so a
        // synchronous flush() on EVERY byte starves the guest (it spends all time in io_serial_out and
        // never reaches login — MEASURED). Write to the file buffer only; the OS flushes on its own.
        f.write_all(buf)?;
        // Optional per-write flush (EASYEMU_SERIAL_FLUSH=1) so a diagnostic run can see a guest that
        // floods its console (macOS XNU) actually advance; off by default to avoid starving the guest
        // (see the note above).
        if std::env::var_os("EASYEMU_SERIAL_FLUSH").is_some() {
            let _ = f.flush();
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        let mut f = self
            .0
            .lock()
            .map_err(|_| std::io::Error::other("serial log mutex poisoned"))?;
        f.flush()
    }
}

/// The COM1-ish UART: a `vm-superio` `Serial` writing into a shared `File` sink.
pub struct Uart8250 {
    inner: Serial<SerialTrigger, NoEvents, MutexFile>,
    /// Shared COM1 IRQ-asserted flag, driven by the crate's Trigger and read by the run loop.
    pub irq: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Uart8250 {
    /// Build the UART around the shared serial-log sink.
    pub fn new(sink: SharedSink) -> Self {
        let irq = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let trig = SerialTrigger { irq: irq.clone() };
        Uart8250 {
            inner: Serial::new(trig, MutexFile(sink)),
            irq,
        }
    }

    /// Read a byte from bank `offset`. Returns the register value; reading RBR (offset 0, not DLAB)
    /// pops the next queued RX byte from the crate's internal FIFO, and LSR reflects whether data is
    /// available — the same contract the caller relied on before.
    pub fn read(&mut self, offset: u8) -> u8 {
        self.inner.read(offset)
    }

    /// Write a byte to bank `offset`. A THR write (offset 0, not DLAB) is forwarded by the crate to the
    /// injected sink as console output; every other register is latched inside the crate's model.
    pub fn write(&mut self, offset: u8, value: u8) {
        // The crate returns a Trigger/IO error; with NoTrigger and a File sink the only failure is an
        // I/O error on the log write, which we deliberately ignore (a full/closed log must not wedge
        // the guest's console).
        let _ = self.inner.write(offset, value);
    }

    /// Feed received bytes (typed into COM1) into the crate's RX FIFO, honoring loopback and FIFO
    /// capacity. Returns how many bytes were accepted.
    pub fn enqueue_input(&mut self, bytes: &[u8]) -> usize {
        self.inner.enqueue_raw_bytes(bytes).unwrap_or(0)
    }
}

/// Convert an absolute I/O port in the COM1 range into a bank offset, or None if outside it.
pub fn port_offset(port: u16) -> Option<u8> {
    if (0x3F8..=0x3FF).contains(&port) {
        Some((port - 0x3F8) as u8)
    } else {
        None
    }
}

/// A sink that discards output, used when no serial log is configured. Implemented as a write to a
/// throwaway file is unnecessary; we instead wrap `std::io::sink()` — but `Serial` wants a specific
/// `Arc<Mutex<File>>` type, so callers without a log use `std::fs::File::open("/dev/null")`.
pub fn null_sink() -> SharedSink {
    // /dev/null always exists on the Unix hosts we target (Linux KVM). If it somehow fails to open,
    // fall back to a temp file so the UART still has a Write target.
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .or_else(|_| {
            let p = std::env::temp_dir().join(format!("easyemu-null-{}.log", std::process::id()));
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(p)
        })
        .expect("a writable sink for the UART");
    Arc::new(Mutex::new(f))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sink() -> SharedSink {
        let p = std::env::temp_dir().join(format!("easyemu-uart-test-{}.log", std::process::id()));
        Arc::new(Mutex::new(std::fs::File::create(p).unwrap()))
    }

    #[test]
    fn iir_says_no_interrupt_pending() {
        // IIR bits 3:1 encode the pending-interrupt cause; all zero means "no interrupt pending".
        // The bug that broke FreeBSD: the old constant 0xFF has bits 3:1 = 0b111 (a bogus cause),
        // which a driver's probe mis-handled. vm-superio's IIR must have cause == 0.
        let mut u = Uart8250::new(sink());
        let v = u.read(2); // IIR
        assert_eq!((v >> 1) & 0x7, 0, "IIR cause bits must be 0, got {v:#x}");
        assert_eq!(v & 0x01, 0x01, "IIR bit0 = 1 when no interrupt pending");
    }

    #[test]
    fn lsr_reports_thr_empty_at_reset() {
        let mut u = Uart8250::new(sink());
        let lsr = u.read(5); // LSR
        assert_ne!(lsr & 0x20, 0, "THRE set (transmitter empty)");
        assert_ne!(lsr & 0x40, 0, "TEMT set");
    }

    #[test]
    fn thr_write_reaches_sink_and_lsr_clears_dr() {
        let s = sink();
        let mut u = Uart8250::new(s.clone());
        u.write(0, b'A'); // THR
                          // LSR.DR should be clear after no input queued.
        let lsr = u.read(5);
        assert_eq!(lsr & 0x01, 0, "no data ready when RX FIFO empty");
        let s = s.lock().unwrap();
        let n = s.metadata().unwrap().len();
        assert!(n >= 1, "at least one byte written to the sink");
    }

    #[test]
    fn port_offset_maps_com1_range() {
        assert_eq!(port_offset(0x3F8), Some(0));
        assert_eq!(port_offset(0x3FD), Some(5));
        assert_eq!(port_offset(0x3FF), Some(7));
        assert_eq!(port_offset(0x400), None);
        assert_eq!(port_offset(0x2F8), None);
    }

    #[test]
    fn enqueued_input_is_readable_back() {
        let mut u = Uart8250::new(sink());
        let n = u.enqueue_input(b"hi");
        assert_eq!(n, 2, "two bytes accepted");
        let lsr = u.read(5);
        assert_ne!(lsr & 0x01, 0, "LSR.DR set when RX has data");
        assert_eq!(u.read(0), b'h');
        assert_eq!(u.read(0), b'i');
    }

    #[test]
    fn divisor_latch_round_trips() {
        // With LCR.DLAB set, offsets 0/1 are DLL/DLM. A driver programs the baud divisor then clears
        // DLAB; reading the latches back must return what was written (a real 16550A contract).
        let mut u = Uart8250::new(sink());
        u.write(3, 0x80); // LCR: DLAB=1
        u.write(0, 0x01); // DLL
        u.write(1, 0x00); // DLM
        assert_eq!(u.read(0), 0x01, "DLL readback");
        assert_eq!(u.read(1), 0x00, "DLM readback");
        u.write(3, 0x03); // LCR: 8N1, DLAB=0
        assert_eq!(u.read(3) & 0x80, 0, "DLAB cleared in LCR readback");
    }

    #[test]
    fn scratch_register_round_trips() {
        // SCR (offset 7) is a plain read/write scratch byte on the 16550A.
        let mut u = Uart8250::new(sink());
        u.write(7, 0xA5);
        assert_eq!(u.read(7), 0xA5, "scratch readback");
    }
}
