//! A 16550A-compatible UART on COM1 (I/O ports 0x3F8..0x3FF).
//!
//! WHY A REAL MODEL: an earlier version answered every unimplemented register with a constant
//! (`0xFF`, or `0x60` for the whole bank). That "works" for a Linux guest, whose serial console is
//! polled and only looks at LSR (0x3FD) to decide "can I send". But a guest that *probes* the chip
//! (FreeBSD's `ns8250`) reads IIR/LCR/MSR and, e.g., saw IIR bit0=1 ("interrupt pending") forever and
//! spun. A wrong constant silently lies to the guest. This module models the full 16550A register set
//! with the documented semantics (QEMU hw/char/serial.c), so any conforming guest driver sees a sane
//! chip instead of a per-guest hack.
//!
//! SCOPE: enough of the 16550A to talk to real drivers over the console - line control, divisor
//! latch, FIFO/IIR state, loopback, modem-status lines and interrupt enable. No real interrupt
//! between the UART and the PIC is generated; the guest reads/masks it through IER/IIR and we keep
//! those registers self-consistent (the transmit path here is polled, which is what these microVMs
//! use).

/// Register offsets from the base (0x3F8), in "byte" terms; the bank is selected by DLAB (LCR bit 7).
const R_RBR_THR_DLL: u8 = 0; // read RBR / write THR, or DLL when DLAB=1
const R_IER_DLM: u8 = 1; // IER, or DLM when DLAB=1
const R_IIR_FCR: u8 = 2; // read IIR / write FCR
const R_LCR: u8 = 3;
const R_MCR: u8 = 4;
const R_LSR: u8 = 5;
const R_MSR: u8 = 6;
const R_SCR: u8 = 7;

// LSR bits
const LSR_DR: u8 = 0x01; // data ready
const LSR_OE: u8 = 0x02; // overrun error
const LSR_THRE: u8 = 0x20; // transmit holding register empty
const LSR_TEMT: u8 = 0x40; // transmitter empty

// LCR bits
const LCR_DLAB: u8 = 0x80;

// IIR: bits 3:1 = pending-interrupt cause (0 == none); bit0 = 1 when none pending;
// bits 7:6 = FIFO status.
const IIR_NO_INT_FIFO: u8 = 0xC1; // FIFOs enabled, no pending interrupt
const IIR_NO_INT_NOFIFO: u8 = 0x01;

// MCR bits
const MCR_LOOP: u8 = 0x10;

/// The UART's programming model state that a driver can read back.
pub struct Uart8250 {
    ier: u8,
    fcr: u8,
    lcr: u8,
    mcr: u8,
    scr: u8,
    dll: u8,
    dlm: u8,
    fifo_enabled: bool,
}

impl Default for Uart8250 {
    /// The power-on/reset state, copied value-for-value from qemu hw/char/serial.c serial_reset():
    /// IIR = UART_IIR_NO_INT (0x01, no FIFO), LSR = TEMT|THRE, MSR = DCD|DSR|CTS, MCR = OUT2 (0x04),
    /// divisor = 0x0C (9600 baud). Matching the reference chip's reset state means a guest's probe
    /// sees exactly what it would on qemu.
    fn default() -> Self {
        Uart8250 {
            ier: 0,
            fcr: 0,
            lcr: 0,
            mcr: 0x04, // UART_MCR_OUT2
            scr: 0,
            dll: 0x0C, // default divisor low byte (9600 baud)
            dlm: 0,
            fifo_enabled: false,
        }
    }
}

impl Uart8250 {
    pub fn new() -> Self {
        Self::default()
    }

    /// Read a byte from `offset`. `input_ready` is true when the caller has a queued RX byte; the
    /// caller supplies the actual byte for RBR separately (the run loop owns the RX queue).
    /// Returns (value, is_rbr_read) so the caller knows to consume an RX byte when reading RBR.
    pub fn read(&self, offset: u8, input_ready: bool) -> UartRead {
        // DLAB swaps RBR/THR (0) and IER (1) for the divisor latch.
        let dlab = self.lcr & LCR_DLAB != 0;
        match offset {
            R_RBR_THR_DLL => {
                if dlab {
                    UartRead { value: self.dll, is_rbr: false }
                } else {
                    // RBR: the caller substitutes the real byte; value here is a placeholder.
                    UartRead { value: 0, is_rbr: true }
                }
            }
            R_IER_DLM => UartRead { value: if dlab { self.dlm } else { self.ier }, is_rbr: false },
            R_IIR_FCR => {
                let no_int = if self.fifo_enabled { IIR_NO_INT_FIFO } else { IIR_NO_INT_NOFIFO };
                UartRead { value: no_int, is_rbr: false }
            }
            R_LCR => UartRead { value: self.lcr, is_rbr: false },
            R_MCR => {
                // In loopback, the modem-status inputs mirror the modem-control outputs.
                UartRead { value: self.mcr, is_rbr: false }
            }
            R_LSR => {
                let mut v = LSR_THRE | LSR_TEMT; // transmitter always empty (we drain instantly)
                if input_ready {
                    v |= LSR_DR;
                }
                if self.fifo_enabled {
                    // FIFO error bits are clear; nothing else to add.
                }
                UartRead { value: v, is_rbr: false }
            }
            R_MSR => {
                // Modem status: in loopback, reflect MCR. Otherwise report DCD|DSR|CTS asserted
                // (a "connected" modem) so drivers that gate on CTS do not stall.
                let v = if self.mcr & MCR_LOOP != 0 {
                    // Loopback, copied exactly from qemu serial_ioport_read() case 6:
                    //   ret = (mcr & 0x0c) << 4 | (mcr & 0x02) << 3 | (mcr & 0x01) << 5
                    let m = self.mcr;
                    ((m & 0x0c) << 4) | ((m & 0x02) << 3) | ((m & 0x01) << 5)
                } else {
                    // DCD|DSR|CTS asserted, matching qemu's serial_reset default MSR.
                    0xB0
                };
                UartRead { value: v, is_rbr: false }
            }
            R_SCR => UartRead { value: self.scr, is_rbr: false },
            _ => UartRead { value: 0, is_rbr: false },
        }
    }

    /// Write a byte to `offset`. Returns true when the byte is a THR (console) write that the caller
    /// must forward to the serial sink.
    pub fn write(&mut self, offset: u8, value: u8) -> bool {
        let dlab = self.lcr & LCR_DLAB != 0;
        match offset {
            R_RBR_THR_DLL => {
                if dlab {
                    self.dll = value;
                    false
                } else {
                    true // THR: caller writes to the console
                }
            }
            R_IER_DLM => {
                if dlab {
                    self.dlm = value;
                } else {
                    self.ier = value;
                }
                false
            }
            R_IIR_FCR => {
                self.fcr = value;
                // FCR bit0 enables the FIFOs; bit1 clears RX FIFO; bit2 clears TX FIFO.
                self.fifo_enabled = value & 0x01 != 0;
                false
            }
            R_LCR => {
                self.lcr = value;
                false
            }
            R_MCR => {
                self.mcr = value;
                false
            }
            R_LSR => false, // read-only
            R_MSR => false, // read-only
            R_SCR => {
                self.scr = value;
                false
            }
            _ => false,
        }
    }
}

pub struct UartRead {
    pub value: u8,
    /// True when this read was the Receive Buffer Register: the caller must consume an RX byte.
    pub is_rbr: bool,
}

/// Convert an absolute I/O port in the COM1 range into a bank offset, or None if outside it.
pub fn port_offset(port: u16) -> Option<u8> {
    if (0x3F8..=0x3FF).contains(&port) {
        Some((port - 0x3F8) as u8)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iir_says_no_interrupt_pending() {
        // IIR bits 3:1 encode the pending-interrupt cause; all zero means "no interrupt pending".
        // The bug that broke FreeBSD: the old constant 0xFF has bits 3:1 = 0b111 (a bogus cause),
        // which a driver's probe mis-handled. Our value must have cause == 0.
        let u = Uart8250::new();
        let v = u.read(R_IIR_FCR, false).value;
        assert_eq!((v >> 1) & 0x7, 0, "IIR cause bits must be 0 (no pending interrupt), got {v:#x}");
        assert_eq!(v & 0x01, 0x01, "IIR bit0 = 1 when no interrupt pending (16550A)");
    }

    #[test]
    fn lsr_reports_transmitter_empty_and_data_ready() {
        let u = Uart8250::new();
        let r = u.read(R_LSR, false);
        assert_ne!(r.value & LSR_THRE, 0, "THRE must be set (can send)");
        assert_ne!(r.value & LSR_TEMT, 0, "TEMT must be set");
        assert_eq!(r.value & LSR_DR, 0, "DR clear when no input queued");
        let r2 = u.read(R_LSR, true);
        assert_ne!(r2.value & LSR_DR, 0, "DR set when input is queued");
    }

    #[test]
    fn dlab_swaps_divisor_latch_for_rbr_ier() {
        let mut u = Uart8250::new();
        // DLAB=0: offset 1 is IER.
        u.write(R_IER_DLM, 0x05);
        assert_eq!(u.read(R_IER_DLM, false).value, 0x05);
        // Set LCR DLAB, then offset 1 becomes DLM and offset 0 becomes DLL.
        u.write(R_LCR, LCR_DLAB);
        u.write(R_IER_DLM, 0xAB); // DLM
        u.write(R_RBR_THR_DLL, 0x12); // DLL
        assert_eq!(u.read(R_IER_DLM, false).value, 0xAB);
        assert_eq!(u.read(R_RBR_THR_DLL, false).value, 0x12);
        assert!(!u.read(R_RBR_THR_DLL, false).is_rbr, "with DLAB, offset0 is DLL not RBR");
    }

    #[test]
    fn thr_write_requests_console_forward() {
        let mut u = Uart8250::new();
        assert!(u.write(R_RBR_THR_DLL, b'X'), "THR write must be forwarded to console");
        // A write to LCR must NOT be forwarded.
        assert!(!u.write(R_LCR, 0x03));
        // Writing THR is not forwarded when DLAB is set (it is DLL).
        let mut u2 = Uart8250::new();
        u2.write(R_LCR, LCR_DLAB);
        assert!(!u2.write(R_RBR_THR_DLL, 0x05));
    }

    #[test]
    fn fcr_toggles_fifo_state_in_iir() {
        let mut u = Uart8250::new();
        assert_eq!(u.read(R_IIR_FCR, false).value, IIR_NO_INT_NOFIFO);
        u.write(R_IIR_FCR, 0x01); // enable FIFO
        assert_eq!(u.read(R_IIR_FCR, false).value, IIR_NO_INT_FIFO);
    }

    #[test]
    fn lcr_and_mcr_read_back() {
        let mut u = Uart8250::new();
        u.write(R_LCR, 0x03);
        assert_eq!(u.read(R_LCR, false).value, 0x03);
        u.write(R_MCR, 0x0B);
        assert_eq!(u.read(R_MCR, false).value, 0x0B);
    }

    #[test]
    fn msr_reports_modem_connected_without_loopback() {
        let u = Uart8250::new();
        let v = u.read(R_MSR, false).value;
        // DCD|DSR|CTS asserted so CTS-gated drivers proceed.
        assert_ne!(v & 0x80, 0, "DCD");
        assert_ne!(v & 0x20, 0, "DSR");
        assert_ne!(v & 0x10, 0, "CTS");
    }

    #[test]
    fn reset_state_matches_qemu_serial_reset() {
        // Ground truth: qemu hw/char/serial.c serial_reset(). A probing driver reads these first.
        let u = Uart8250::new();
        assert_eq!(u.read(R_IIR_FCR, false).value, 0x01, "IIR = UART_IIR_NO_INT, no FIFO");
        assert_eq!(u.read(R_LSR, false).value, 0x60, "LSR = TEMT|THRE");
        assert_eq!(u.read(R_MSR, false).value, 0xB0, "MSR = DCD|DSR|CTS");
        assert_eq!(u.read(R_MCR, false).value, 0x04, "MCR = OUT2");
        assert_eq!(u.read(R_LCR, false).value, 0x00, "LCR = 0");
        // DLAB to read the divisor latch: default divider 0x0C, so DLL=0x0C, DLM=0x00.
        let mut u2 = Uart8250::new();
        u2.write(R_LCR, LCR_DLAB);
        assert_eq!(u2.read(R_RBR_THR_DLL, false).value, 0x0C, "DLL default 0x0C (9600 baud)");
        assert_eq!(u2.read(R_IER_DLM, false).value, 0x00, "DLM default 0x00");
    }

    #[test]
    fn loopback_msr_matches_qemu_bit_math() {
        // qemu case 6 loopback: ret = (mcr&0x0c)<<4 | (mcr&0x02)<<3 | (mcr&0x01)<<5
        let mut u = Uart8250::new();
        u.write(R_MCR, MCR_LOOP | 0x0F); // loopback + all outputs set
        let v = u.read(R_MSR, false).value;
        let expect = ((0x0F_u8 & 0x0c) << 4) | ((0x0F_u8 & 0x02) << 3) | ((0x0F_u8 & 0x01) << 5);
        assert_eq!(v, expect);
    }

    #[test]
    fn port_offset_maps_com1_range() {
        assert_eq!(port_offset(0x3F8), Some(0));
        assert_eq!(port_offset(0x3FF), Some(7));
        assert_eq!(port_offset(0x3F7), None);
        assert_eq!(port_offset(0x400), None);
    }
}
