//! Minimal AT keyboard controller (i8042) model.
//!
//! WHY THIS EXISTS: FreeBSD's atkbdc/atkbd driver drives the controller through a real
//! command/response protocol, and the kernel's `DELAY()`/pause also polls the status register.
//! Returning a single constant on ports 0x64/0x60 cannot satisfy all of the guests' poll loops at
//! once:
//!
//!   * `in al,64; test al,2; je done`  -- waits for IBF (bit1) to be CLEAR before writing;
//!   * `in al,64; test al,1; je back`  -- waits for OBF (bit0) to be SET before reading data;
//!   * atkbdc self-test / atkbd probe  -- issues commands and reads back ACKs / results.
//!
//! A constant 0xFF keeps the first loop spinning the full 0xFFFF iterations, a constant 0x00 hangs
//! the second, and neither completes the keyboard protocol, so the boot stalls. This module models
//! just enough of the controller: an output queue (OBF set iff non-empty), IBF always clear (we
//! consume each write immediately), a config byte, and the controller/keyboard command responses
//! (self-test 0x55, interface-test 0x00, keyboard ACK 0xFA, reset 0xFA+0xAA, identify 0xFA+0xAB+0x83).
//!
//! The net effect: every status poll terminates promptly and the keyboard protocol completes, so a
//! headless guest proceeds past keyboard init.

use std::collections::VecDeque;

pub const STATUS: u16 = 0x64;
pub const DATA: u16 = 0x60;

#[derive(Default)]
pub struct I8042 {
    /// Bytes the controller will return on reads of the data port (0x60). OBF is set iff non-empty.
    outq: VecDeque<u8>,
    /// Controller configuration byte (returned by the 0x20 "read config" command).
    config: u8,
    /// Controller command that expects one data byte to follow on port 0x60.
    expect_ctrl_data: Option<u8>,
    /// Keyboard command that expects one parameter byte to follow on port 0x60.
    kbd_expect: Option<u8>,
    /// True if the last write was to the command port (0x64) rather than the data port (0x60).
    last_was_cmd: bool,
    /// Self-test (0xAA) has passed -> status bit2 (SYS) set.
    sys: bool,
}

impl I8042 {
    pub fn new() -> Self {
        let mut s = I8042::default();
        // A real controller reports SYS=1 and translation enabled in its config byte after reset.
        s.config = 0x45;
        s.sys = true;
        s
    }

    /// Read the status register (port 0x64).
    ///
    /// bit0 OBF: output buffer full (guest may read 0x60)
    /// bit1 IBF: input buffer full -> always 0 (writes are consumed synchronously)
    /// bit2 SYS: system flag (self-test passed)
    /// bit3 CMD: 1 if the last write was a command (0x64), 0 if data (0x60)
    pub fn read_status(&self) -> u8 {
        let mut s = 0u8;
        if !self.outq.is_empty() {
            s |= 0x01;
        }
        if self.sys {
            s |= 0x04;
        }
        if self.last_was_cmd {
            s |= 0x08;
        }
        s
    }

    /// Read the data port (port 0x60): pop the next queued response byte.
    pub fn read_data(&mut self) -> u8 {
        self.outq.pop_front().unwrap_or(0x00)
    }

    /// Write the command port (0x64).
    pub fn write_status(&mut self, b: u8) {
        self.last_was_cmd = true;
        match b {
            // Read configuration byte.
            0x20 => self.outq.push_back(self.config),
            // Write configuration byte: one data byte follows.
            0x60 => self.expect_ctrl_data = Some(0x60),
            // Controller self-test.
            0xAA => {
                self.sys = true;
                self.outq.push_back(0x55);
            }
            // Interface (keyboard port) test.
            0xAB => self.outq.push_back(0x00),
            // Write keyboard output buffer / write keyboard input buffer / write to keyboard.
            0xD2 => self.expect_ctrl_data = Some(0xD2),
            0xD3 => self.expect_ctrl_data = Some(0xD3),
            0xD4 => self.expect_ctrl_data = Some(0xD4),
            // Pulse output line / enable-address-line / disable/enable keyboard / enable/disable
            // keyboard interface / read input port etc.: no data response.
            0xA7 | 0xA8 | 0xAD | 0xAE | 0xC0 | 0xD0 | 0xD1 => {}
            // Reset: ACK then the 0xAA "self-test OK" completion byte.
            0xFF => {
                self.outq.clear();
                self.outq.push_back(0xFA);
                self.outq.push_back(0xAA);
            }
            // Unknown controller command: no response (guests that issue it know its semantics).
            _ => {}
        }
    }

    /// Write the data port (0x60).
    pub fn write_data(&mut self, b: u8) {
        self.last_was_cmd = false;
        if let Some(cmd) = self.expect_ctrl_data.take() {
            match cmd {
                0x60 => self.config = b,
                0xD4 => self.kbd_command(b),
                // 0xD2/0xD3 inject a byte into the keyboard/output path; ignore.
                _ => {}
            }
            return;
        }
        self.kbd_command(b);
    }

    /// Handle a byte addressed to the keyboard itself.
    fn kbd_command(&mut self, b: u8) {
        if let Some(cmd) = self.kbd_expect.take() {
            // Parameter byte for a prior two-byte keyboard command: ACK it.
            if cmd == 0xF0 {
                // Set-scancode takes two parameters (code 0x00 = "get", or 1/2/3). Keep expecting
                // one more so the classic 0xF0 0x00 sequence is fully consumed.
                if b == 0x00 {
                    self.kbd_expect = Some(0xF0);
                }
            }
            self.outq.push_back(0xFA);
            return;
        }
        match b {
            // Set LEDs: ACK, then one parameter byte follows.
            0xED => {
                self.outq.push_back(0xFA);
                self.kbd_expect = Some(0xED);
            }
            // Set scancode set: ACK, then parameter byte(s).
            0xF0 => {
                self.outq.push_back(0xFA);
                self.kbd_expect = Some(0xF0);
            }
            // Set typematic rate/delay: ACK, then one parameter byte follows.
            0xF3 => {
                self.outq.push_back(0xFA);
                self.kbd_expect = Some(0xF3);
            }
            // Identify: ACK then a two-byte device id (MF2 keyboard + translation).
            0xF2 => {
                self.outq.push_back(0xFA);
                self.outq.push_back(0xAB);
                self.outq.push_back(0x83);
            }
            // Enable / disable / set defaults / resend / echo: ACK.
            0xF4 | 0xF5 | 0xF6 | 0xEE | 0xFE | 0xE8 => self.outq.push_back(0xFA),
            // Reset: ACK then 0xAA (self-test passed).
            0xFF => {
                self.outq.push_back(0xFA);
                self.outq.push_back(0xAA);
            }
            // Anything else: acknowledge so the driver's protocol always makes progress.
            _ => self.outq.push_back(0xFA),
        }
    }

    pub fn owns(port: u16) -> bool {
        port == STATUS || port == DATA
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_data_addressed_to_the_keyboard() {
        let mut k = I8042::new();
        // 0xED (set LEDs) -> ACK, then one parameter byte -> ACK.
        k.write_data(0xED);
        assert_eq!(k.read_status() & 1, 1, "OBF set after ACK queued");
        assert_eq!(k.read_data(), 0xFA);
        assert_eq!(k.read_status() & 1, 0, "OBF clear once drained");
        k.write_data(0x02); // LED mask parameter
        assert_eq!(k.read_data(), 0xFA);
    }
}
