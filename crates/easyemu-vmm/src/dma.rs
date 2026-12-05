//! A minimal Intel 8237 DMA controller (master + cascaded slave) at the PC I/O ports.
//!
//! WHY: after CMOS was modelled, OVMF stopped triple-faulting but busy-looped reading I/O port 0x0
//! (the 8237 channel-0 address register). Firmware programs and probes the ISA DMA controller during
//! early chipset init; with no controller the reads never satisfy the loop. This models the register
//! file closely enough for firmware probing: address/count latches with the per-block flip-flop,
//! mode/mask/command, and the page registers - matching qemu hw/dma/i8257.c.
//!
//! Two 8237 blocks: master on ports 0x00-0x0F (channels 0-3), slave on 0xC0-0xDF (channels 4-7), plus
//! page registers 0x81-0x8F (low) / 0x88-0x8F (high). A read returns the current address (even iport)
//! or count (odd iport) with the low/high byte chosen by the block's flip-flop, exactly as qemu does.

#[derive(Clone, Copy, Default)]
struct Chan {
    base_addr: u16,
    base_count: u16,
    now_addr: u16,
    now_count: u16,
    mode: u8,
    page: u8,
}

/// One 4-channel 8237 block.
#[derive(Clone, Copy)]
struct Block {
    ch: [Chan; 4],
    command: u8,
    mask: u8,
    status: u8,
    flip_flop: bool,
}
impl Default for Block {
    fn default() -> Self {
        Block {
            ch: [Chan::default(); 4],
            command: 0,
            mask: 0x0F,
            status: 0,
            flip_flop: false,
        }
    }
}

pub struct Dma8237 {
    master: Block,
    slave: Block,
}

impl Dma8237 {
    pub fn new() -> Self {
        Dma8237 {
            master: Block::default(),
            slave: Block::default(),
        }
    }

    /// True if `port` is in the DMA controller space we model.
    pub fn owns(port: u16) -> bool {
        matches!(port, 0x00..=0x0F | 0x80..=0x8F | 0xC0..=0xDF)
    }

    pub fn read(&mut self, port: u16) -> u8 {
        match port {
            0x80 => 0, // page register 0 unused
            0x81..=0x87 => {
                // low page for channels 1..=7
                let ch = (port - 0x80) as usize; // 1..=7
                if ch < 4 {
                    self.master.ch[ch].page
                } else {
                    self.slave.ch[ch - 4].page
                }
            }
            0x88..=0x8F => 0, // high page (above 16MiB): keep 0
            0x08 => self.master.status,
            0x00..=0x0F => Self::read_chan(&mut self.master, (port & 0x0F) as usize),
            0xC0..=0xDF => Self::read_chan(&mut self.slave, (port - 0xC0) as usize & 0x0F),
            _ => 0,
        }
    }

    fn read_chan(b: &mut Block, iport: usize) -> u8 {
        let ichan = (iport >> 1) & 3;
        let nreg = iport & 1;
        let c = &b.ch[ichan];
        let val: u16 = if nreg == 1 { c.now_count } else { c.now_addr };
        let ff = b.flip_flop;
        b.flip_flop = !ff;
        if ff {
            (val >> 8) as u8
        } else {
            (val & 0xff) as u8
        }
    }

    pub fn write(&mut self, port: u16, value: u8) {
        match port {
            0x80 => {}
            0x81..=0x87 => {
                let ch = (port - 0x80) as usize;
                if ch < 4 {
                    self.master.ch[ch].page = value
                } else {
                    self.slave.ch[ch - 4].page = value
                }
            }
            0x88..=0x8F => {}
            0x08 => self.master.command = value,
            0x09 => {}
            0x0A => self.master.mask = (self.master.mask & 0xF0) | (value & 0x0F),
            0x0B => {
                let ch = (value & 3) as usize;
                self.master.ch[ch].mode = value;
            }
            0x0C => self.master.flip_flop = false,
            0x0D => {
                self.master.flip_flop = false;
                self.master.command = 0;
                self.master.mask = 0x0F;
                self.master.status = 0;
            }
            0x0E => self.master.mask = 0,
            0x0F => {}
            0x00..=0x0F => Self::write_chan(&mut self.master, (port & 0x0F) as usize, value),
            0xC0..=0xDF => Self::write_chan(&mut self.slave, (port - 0xC0) as usize & 0x0F, value),
            _ => {}
        }
    }

    fn write_chan(b: &mut Block, iport: usize, value: u8) {
        let ichan = (iport >> 1) & 3;
        let nreg = iport & 1;
        let ff = b.flip_flop;
        b.flip_flop = !ff;
        let c = &mut b.ch[ichan];
        let cur = if nreg == 1 {
            &mut c.now_count
        } else {
            &mut c.now_addr
        };
        if !ff {
            *cur = (*cur & 0xFF00) | value as u16;
        } else {
            *cur = (*cur & 0x00FF) | ((value as u16) << 8);
            if nreg == 1 {
                c.base_count = c.now_count
            } else {
                c.base_addr = c.now_addr;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn owns_ranges() {
        assert!(Dma8237::owns(0x00));
        assert!(Dma8237::owns(0x0F));
        assert!(Dma8237::owns(0xC0));
        assert!(Dma8237::owns(0x8F));
        assert!(!Dma8237::owns(0x40));
        assert!(!Dma8237::owns(0x70));
    }
    #[test]
    fn flipflop_returns_low_then_high() {
        let mut d = Dma8237::new();
        // Program channel 0 address = 0x1234 via the two flip-flop bytes.
        d.write(0x00, 0x34); // low
        d.write(0x00, 0x12); // high
                             // Clear flip-flop, then read back: low byte first, then high.
        d.write(0x0C, 0);
        assert_eq!(d.read(0x00), 0x34);
        assert_eq!(d.read(0x00), 0x12);
    }
    #[test]
    fn master_clear_resets_flipflop() {
        let mut d = Dma8237::new();
        d.write(0x00, 0x11); // one byte, flipflop now high
        d.write(0x0D, 0); // master clear -> flipflop low
        d.write(0x00, 0x22); // writes low now
        d.write(0x0C, 0);
        assert_eq!(d.read(0x00), 0x22);
    }
}
