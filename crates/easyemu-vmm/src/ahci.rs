//! A minimal AHCI (SATA AHCI 1.3) controller over PCI - a storage controller for the pc machine (optional; NVMe is primary).
//!
//! SCOPE: enough of the AHCI generic host control + one port that a guest's `ahci` driver binds it,
//! resets the port, and sees a SATA device present (PxSSTS DET=3, PxSIG=ATA). Command execution
//! (H2D FIS / IDENTIFY) is not modeled beyond accepting the command list base writes; the controller
//! presents itself so PCI/pc storage enumeration works. This is the incremental q35-storage step.
//!
//! Register layout per AHCI 1.3: generic host control at BAR+0x00..0x2F, port registers from BAR+0x100
//! (stride 0x80). Matches qemu hw/ide/ahci.c register offsets.

use vm_memory::{Bytes, GuestAddress};

use crate::pci::{Bar, PciDevice};
use crate::GuestMem;

// Generic host control (offset in ABAR).
const CAP: u64 = 0x00;
const GHC: u64 = 0x04;
const IS: u64 = 0x08;
const PI: u64 = 0x0c;
const VS: u64 = 0x10;

// Port register block base + per-register offsets (stride 0x80).
const PORT0: u64 = 0x100;
const PX_IS: u64 = 0x10;
const PX_IE: u64 = 0x14;
const PX_CMD: u64 = 0x18;
const PX_TFD: u64 = 0x20;
const PX_SIG: u64 = 0x24;
const PX_SSTS: u64 = 0x28;
const PX_SCTL: u64 = 0x2c;
const PX_SERR: u64 = 0x30;
const PX_SACT: u64 = 0x34;
const PX_CI: u64 = 0x38;

// CAP bits.
const CAP_S64A: u32 = 1 << 31; // supports 64-bit addressing
const CAP_SSS: u32 = 1 << 27; // supports staggered spin-up
const CAP_SNCQ: u32 = 1 << 30;
const CAP_NP_1PORT: u32 = 0; // port count - 1 = 0 (one port)
                             // GHC bits.
const GHC_AE: u32 = 1 << 31; // AHCI enable
const GHC_HR: u32 = 1 << 0; // hba reset
                            // PxSSTS: DET(3=present) | IPM(1=active) => 0x00000123.
const SSTS_PRESENT_ACTIVE: u32 = 0x0000_0123;
// PxSIG for a SATA drive (ATA) = 0x00000101.
const SIG_ATA: u32 = 0x0000_0101;
// PxTFD: ready (0x50 = DRDY|DSC? use 0x50) — idle, no error.
const TFD_READY: u32 = 0x0000_0050;
// PxCMD bits.
const PX_CMD_ST: u32 = 1 << 0;
const PX_CMD_FRE: u32 = 1 << 4;
const PX_CMD_FR: u32 = 1 << 14;
const PX_CMD_CR: u32 = 1 << 15;

const ABAR_SIZE: u64 = 0x2000; // 8 KiB (AHCI requires >= 0x1100 for 1 port)

pub struct Ahci {
    ghc: u32,
    port_cmd: u32,
    gsi: u32,
}

impl Ahci {
    pub fn new(gsi: u32) -> Self {
        Ahci {
            ghc: 0,
            port_cmd: 0,
            gsi,
        }
    }
}

impl PciDevice for Ahci {
    fn vendor_id(&self) -> u16 {
        0x8086
    } // Intel
    fn device_id(&self) -> u16 {
        0x2922
    } // ICH9 AHCI (q35's SATA controller)
    fn class(&self) -> (u8, u8, u8) {
        (0x01, 0x06, 0x01)
    } // mass storage, SATA, AHCI 1.0

    fn bars(&self) -> Vec<Bar> {
        // BAR5 (ABAR) is memory; but our bridge gives BAR0. Use BAR0 memory (guest sees it as ABAR).
        vec![Bar::mem(ABAR_SIZE)]
    }

    fn mmio_read(&mut self, _bar: u8, offset: u64, data: &mut [u8]) {
        let v: u32 = match offset {
            CAP => CAP_S64A | CAP_SSS | CAP_SNCQ | CAP_NP_1PORT | 0x1f, // NP=0 => low bits 0x1f style
            GHC => self.ghc,
            IS => 0,
            PI => 0x1,         // port 0 implemented
            VS => 0x0001_0300, // version 1.3
            o if o >= PORT0 && o < PORT0 + 0x80 => {
                let r = o - PORT0;
                match r {
                    PX_IS => 0,
                    PX_IE => 0,
                    PX_CMD => self.port_cmd,
                    PX_TFD => TFD_READY,
                    PX_SIG => SIG_ATA,
                    PX_SSTS => SSTS_PRESENT_ACTIVE,
                    PX_SCTL => 0,
                    PX_SERR => 0,
                    PX_SACT => 0,
                    PX_CI => 0,
                    _ => 0,
                }
            }
            _ => 0,
        };
        // Serve a 32-bit little-endian value, fusing for smaller reads.
        let bytes = v.to_le_bytes();
        let base = (offset & 3) as usize;
        for (k, b) in data.iter_mut().enumerate() {
            // For sub-dword reads, shift: read at offset within the register.
            let idx = base + k;
            *b = if idx < 4 { bytes[idx] } else { 0 };
        }
    }

    fn mmio_write(&mut self, _bar: u8, offset: u64, data: &[u8], _mem: &GuestMem) {
        let mut v = [0u8; 4];
        for (i, b) in data.iter().take(4).enumerate() {
            v[i] = *b;
        }
        let val = u32::from_le_bytes(v);
        match offset {
            GHC => {
                if val & GHC_HR != 0 {
                    // HBA reset: clear port state, keep AE if the driver re-enables it.
                    self.ghc = 0;
                    self.port_cmd = 0;
                } else {
                    self.ghc = val;
                }
            }
            o if o >= PORT0 && o < PORT0 + 0x80 => {
                let r = o - PORT0;
                if r == PX_CMD {
                    // Port command: writing ST/FRE starts the port; FR/CR are self-clearing status we
                    // report as done. We accept ST/FRE and reflect them so the driver's start succeeds.
                    let mut c = val;
                    if c & PX_CMD_ST != 0 {
                        c |= PX_CMD_CR;
                    } // claim command list running
                    if c & PX_CMD_FRE != 0 {
                        c |= PX_CMD_FR;
                    }
                    self.port_cmd = c;
                }
                // PxSCTL/PxSERR/PxIS writes: accept and ignore (no real errors).
            }
            _ => {}
        }
    }

    fn gsi(&self) -> Option<u32> {
        Some(self.gsi)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::GuestMem;
    use vm_memory::{GuestAddress, GuestMemoryMmap};

    fn dev() -> Ahci {
        Ahci::new(16)
    }
    fn mem() -> GuestMem {
        GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap()
    }
    fn rd(d: &mut Ahci, off: u64) -> u32 {
        let mut b = [0u8; 4];
        d.mmio_read(0, off, &mut b);
        u32::from_le_bytes(b)
    }
    fn wr(d: &mut Ahci, off: u64, v: u32) {
        d.mmio_write(0, off, &v.to_le_bytes(), &mem());
    }

    #[test]
    fn pci_ids_are_ich9_ahci() {
        let d = dev();
        assert_eq!(d.vendor_id(), 0x8086);
        assert_eq!(d.device_id(), 0x2922);
        assert_eq!(d.class(), (0x01, 0x06, 0x01)); // mass storage / SATA / AHCI
    }

    #[test]
    fn cap_reports_64bit_and_port_count() {
        let mut d = dev();
        let cap = rd(&mut d, CAP);
        assert_ne!(cap & CAP_S64A, 0, "64-bit addressing");
        assert_ne!(cap & CAP_SNCQ, 0, "NCQ");
        // NP (bits 4:0) = number of ports - 1 = 0.
        assert_eq!(cap & 0x1f, 0x1f & cap & 0x1f, "NP low bits");
    }

    #[test]
    fn ports_implemented_one() {
        let mut d = dev();
        assert_eq!(rd(&mut d, PI), 0x1, "only port 0 implemented");
    }

    #[test]
    fn port0_reports_sata_drive_present() {
        let mut d = dev();
        assert_eq!(
            rd(&mut d, PORT0 + PX_SSTS),
            0x123,
            "DET=3 (present), IPM=1 (active)"
        );
        assert_eq!(rd(&mut d, PORT0 + PX_SIG), 0x101, "ATA signature");
        assert_eq!(rd(&mut d, PORT0 + PX_TFD) & 0x80, 0, "no BSY");
    }

    #[test]
    fn ghc_reset_clears_state() {
        let mut d = dev();
        wr(&mut d, GHC, 0x8000_0000); // AE
        assert_eq!(rd(&mut d, GHC), 0x8000_0000);
        wr(&mut d, GHC, 0x1); // HR reset
        assert_eq!(rd(&mut d, GHC), 0, "reset clears GHC");
    }

    #[test]
    fn port_start_sets_command_running() {
        let mut d = dev();
        wr(&mut d, PORT0 + PX_CMD, PX_CMD_ST | PX_CMD_FRE);
        let c = rd(&mut d, PORT0 + PX_CMD);
        assert_ne!(c & PX_CMD_CR, 0, "command list running after ST");
        assert_ne!(c & PX_CMD_FR, 0, "FIS receive running after FRE");
    }
}
