//! A minimal NVMe controller over PCIe - the modern pc-machine storage device (replaces AHCI/SATA).
//!
//! SCOPE: enough of NVMe 1.4 that Linux's `nvme` driver binds it, brings the controller up (CC.EN ->
//! CSTS.RDY), runs the admin queue (IDENTIFY CONTROLLER / IDENTIFY NAMESPACE / SET/GET FEATURES /
//! CREATE IO CQ+SQ / DELETE), and does block I/O on one namespace backed by a raw disk file. intx is
//! used for completion (the driver's PCI_IRQ_ALL_TYPES accepts INTx), so no MSI-X table is required
//! for this milestone; MSI-X can be layered later without changing the block path.
//!
//! Register map (NVMe 1.4, BAR0): CAP 0x00, VS 0x08, INTMS 0x0c, INTMC 0x10, CC 0x14, CSTS 0x1c,
//! AQA 0x24, ASQ 0x28, ACQ 0x30, then doorbells at 0x1000 + (qid*2)*4 (SQ) and +4 (CQ).

use std::fs::File;
use std::os::unix::fs::FileExt;

use vm_memory::{Bytes, GuestAddress};

use crate::pci::{Bar, PciDevice};
use crate::virtio_ring;
use crate::GuestMem;

const SECTOR: u64 = 512;

// Registers.
const CAP: u64 = 0x00;
const VS: u64 = 0x08;
const INTMS: u64 = 0x0c;
const INTMC: u64 = 0x10;
const CC: u64 = 0x14;
const CSTS: u64 = 0x1c;
const AQA: u64 = 0x24;
const ASQ: u64 = 0x28;
const ACQ: u64 = 0x30;
const DOORBELL_BASE: u64 = 0x1000;

const CC_EN: u32 = 1 << 0;
const CSTS_RDY: u32 = 1 << 0;
const CSTS_CFS: u32 = 1 << 1;

const BAR0_SIZE: u64 = 0x4000;
const MAX_Q: u32 = 64;

// Admin opcodes.
const ADM_DELETE_SQ: u8 = 0x00;
const ADM_CREATE_SQ: u8 = 0x01;
const ADM_GET_FEATURES: u8 = 0x0a;
const ADM_DELETE_CQ: u8 = 0x04;
const ADM_CREATE_CQ: u8 = 0x05;
const ADM_IDENTIFY: u8 = 0x06;
const ADM_SET_FEATURES: u8 = 0x09;

// I/O opcodes.
const IO_WRITE: u8 = 0x01;
const IO_READ: u8 = 0x02;

struct Sq {
    base: u64,
    size: u16, // queue size (entries), 0 = unused
    head: u16,
    tail: u16,
    cqid: u16,
}
impl Default for Sq {
    fn default() -> Self {
        Sq {
            base: 0,
            size: 0,
            head: 0,
            tail: 0,
            cqid: 0,
        }
    }
}

struct Cq {
    base: u64,
    size: u16,
    head: u16,
    tail: u16,
    phase: u16,
    vector: u16,
}
impl Default for Cq {
    fn default() -> Self {
        Cq {
            base: 0,
            size: 0,
            head: 0,
            tail: 0,
            phase: 1,
            vector: 0,
        }
    }
}

pub struct Nvme {
    disk: File,
    capacity_sectors: u64,
    cc: u32,
    csts: u32,
    aqa: u32,
    asq: u64,
    acq: u64,
    /// admin q = index 0; io queues 1..=MAX_Q.
    sqs: Vec<Sq>,
    cqs: Vec<Cq>,
    int_mask: u32,
    /// Set when a completion has been posted (drive INTx).
    pub irq_pending: bool,
    /// PCI INTx line GSI for level-triggered completion when the driver does NOT use MSI (macOS's
    /// IONVMeController may use INTx/MSI; without an asserted line its completion wait never wakes).
    gsi: u32,
    /// Level-asserted state of the INTx line (set on completion, cleared by irq_actions deassert).
    intx_asserted: bool,
    initiated: bool,
    /// MSI state: whether MSI is enabled (config MSI cap Message Control bit0), and the address/data
    /// the driver programmed. When a command completes and MSI is enabled, we deliver via KVM
    /// signal_msi (address/data captured here).
    msi_enabled: bool,
    msi_addr: u64,
    msi_data: u32,
    /// Pending MSI to deliver (set on completion, drained by the run loop via take_pending_msi).
    pending_msi: Option<(u64, u32)>,
}

impl Nvme {
    pub fn new(disk: File, gsi: u32) -> std::io::Result<Self> {
        let len = disk.metadata()?.len();
        let mut sqs = Vec::with_capacity(MAX_Q as usize + 1);
        let mut cqs = Vec::with_capacity(MAX_Q as usize + 1);
        for _ in 0..=MAX_Q {
            sqs.push(Sq::default());
            cqs.push(Cq::default());
        }
        Ok(Nvme {
            disk,
            capacity_sectors: len / SECTOR,
            cc: 0,
            csts: 0,
            aqa: 0,
            asq: 0,
            acq: 0,
            sqs,
            cqs,
            int_mask: 0,
            irq_pending: false,
            gsi,
            intx_asserted: false,
            initiated: false,
            msi_enabled: false,
            msi_addr: 0,
            msi_data: 0,
            pending_msi: None,
        })
    }

    fn cap_value(&self) -> u64 {
        // CAP: MQES(15:0)=MAX_Q-1, CQR(16)=1, TO(31:24)=0xf, DSTRD(35:32)=0, NSSRS(36)=0,
        // CSS(44:37): bit37 (CSS bit0) must be 1 = the NVM command set is supported. MEASURED: OVMF's
        // NvmExpressDxe NvmeControllerInit rejects the controller with "doesn't support NVMe command
        // set" if CSS bit0 is clear, so it never binds the disk. MPSMIN(51:48)=0 (4KiB),
        // MPSMAX(55:52)=0.
        let mqes = (MAX_Q - 1) as u64;
        let cqr = 1u64 << 16; // contiguous queues required
        let to = 0xfu64 << 24;
        let css_nvm = 1u64 << 37; // CSS bit 0: NVM command set supported
        mqes | cqr | to | css_nvm
    }
}

impl PciDevice for Nvme {
    fn vendor_id(&self) -> u16 {
        0x1b36
    } // Red Hat / QEMU (nvme uses 0x1b36:0x0010 typically)
    fn device_id(&self) -> u16 {
        0x0010
    } // QEMU NVMe
    fn class(&self) -> (u8, u8, u8) {
        (0x01, 0x08, 0x02)
    } // mass storage / non-volatile memory / NVMHCI

    fn bars(&self) -> Vec<Bar> {
        vec![Bar::mem(BAR0_SIZE)]
    }

    fn config_caps(&self) -> Option<Vec<u8>> {
        // A single MSI capability (PCI 3.0 6.8.1) at 0x40, 64-bit address capable:
        //   byte0 cap_id=0x05, byte1 next=0, byte2-3 message control, byte4-7 msg addr lo,
        //   byte8-11 msg addr hi (64-bit), byte12-13 msg data.
        let mut c = vec![0u8; 14];
        c[0] = 0x05; // PCI_CAP_ID_MSI
        c[1] = 0x00; // next cap
                     // Message Control: bit7 = 64-bit capable, bits 6:4 = multiple message enable (0 = 1 vector),
                     // bits 3:1 = multiple message capable (0 = 1 vector), bit0 = MSI enable (driver sets).
        let ctrl: u16 = 0x0080;
        c[2..4].copy_from_slice(&ctrl.to_le_bytes());
        Some(c)
    }

    fn config_read(&self, off: u8) -> Option<u8> {
        // MSI cap bytes at 0x40..0x4E (mirrors config_caps, but with live enable bit + addr/data).
        if !(0x40..0x4E).contains(&off) {
            return None;
        }
        let mut c = vec![0u8; 14];
        c[0] = 0x05;
        c[1] = 0x00;
        let mut ctrl: u16 = 0x0080;
        if self.msi_enabled {
            ctrl |= 0x0001;
        }
        c[2..4].copy_from_slice(&ctrl.to_le_bytes());
        c[4..12].copy_from_slice(&self.msi_addr.to_le_bytes()); // msg addr lo+hi
        c[12..14].copy_from_slice(&(self.msi_data as u16).to_le_bytes());
        Some(c[(off - 0x40) as usize])
    }

    fn config_write(&mut self, off: u8, val: u8) {
        if !(0x40..0x4E).contains(&off) {
            return;
        }
        let mut c = vec![0u8; 14];
        let mut ctrl: u16 = 0x0080;
        if self.msi_enabled {
            ctrl |= 0x0001;
        }
        c[2..4].copy_from_slice(&ctrl.to_le_bytes());
        c[4..12].copy_from_slice(&self.msi_addr.to_le_bytes());
        c[12..14].copy_from_slice(&(self.msi_data as u16).to_le_bytes());
        c[(off - 0x40) as usize] = val;
        let nctrl = u16::from_le_bytes([c[2], c[3]]);
        self.msi_enabled = nctrl & 0x0001 != 0;
        self.msi_addr = virtio_ring::le_u64(&c, 4).unwrap_or(0);
        self.msi_data = u16::from_le_bytes([c[12], c[13]]) as u32;
    }

    fn take_pending_msi(&mut self) -> Option<(u64, u32)> {
        self.pending_msi.take()
    }

    /// Legacy INTx line so a guest that uses the PCI interrupt (not MSI) — e.g. macOS's
    /// IONVMeController on some paths — still gets command-completion interrupts. Level line:
    /// asserted while `intx_asserted`, deasserted after the guest reads the interrupt status (INTMC).
    fn gsi(&self) -> Option<u32> {
        Some(self.gsi)
    }
    fn interrupt_pin(&self) -> u8 {
        1
    }
    fn irq_actions(&mut self) -> (bool, bool) {
        if self.intx_asserted {
            (true, false)
        } else {
            (false, false)
        }
    }

    fn mmio_read(&mut self, _bar: u8, offset: u64, data: &mut [u8]) {
        // Serve a byte range that may start inside a register: firmware reads CAP as two 32-bit
        // accesses (0x00 and 0x04), and the CAP high dword (0x04) carries CSS. Matching only the exact
        // register start (0x00) made 0x04 read 0 and CSS bit0 vanish -> NvmExpressDxe rejected the
        // controller ("doesn't support NVMe command set"). Build the full register file and slice it.
        let mut regs = [0u8; 0x38];
        regs[0x00..0x08].copy_from_slice(&self.cap_value().to_le_bytes()); // CAP
        regs[0x08..0x0c].copy_from_slice(&0x0001_0400u32.to_le_bytes()); // VS 1.4
        regs[0x0c..0x10].copy_from_slice(&(self.int_mask).to_le_bytes()); // INTMS
        regs[0x10..0x14].copy_from_slice(&(self.int_mask).to_le_bytes()); // INTMC
        regs[0x14..0x18].copy_from_slice(&self.cc.to_le_bytes()); // CC
        regs[0x1c..0x20].copy_from_slice(&self.csts.to_le_bytes()); // CSTS
        regs[0x24..0x28].copy_from_slice(&self.aqa.to_le_bytes()); // AQA
        regs[0x28..0x30].copy_from_slice(&self.asq.to_le_bytes()); // ASQ
        regs[0x30..0x38].copy_from_slice(&self.acq.to_le_bytes()); // ACQ
        let off = offset as usize;
        for (k, b) in data.iter_mut().enumerate() {
            *b = regs.get(off + k).copied().unwrap_or(0);
        }
    }

    fn mmio_write(&mut self, _bar: u8, offset: u64, data: &[u8], mem: &GuestMem) {
        let mut v = [0u8; 8];
        for (i, b) in data.iter().take(8).enumerate() {
            v[i] = *b;
        }
        let val = u64::from_le_bytes(v);
        if tracing::enabled!(tracing::Level::DEBUG) {
            tracing::debug!(
                off = format!("{:#x}", offset),
                val = format!("{:#x}", val),
                "NVW"
            );
        }
        match offset {
            INTMS => self.int_mask |= val as u32,
            INTMC => {
                self.int_mask &= !(val as u32);
                // Clearing the interrupt deasserts the level INTx line (completion acknowledged).
                self.intx_asserted = false;
            }
            CC => {
                self.cc = val as u32;
                if self.cc & CC_EN != 0 {
                    // Controller enable: program the ADMIN queues from AQA (ASQS bits 11:0, ACQS bits
                    // 27:16, both = size-1) and the ASQ/ACQ base addresses, then report ready.
                    let asqs = (self.aqa & 0xfff) + 1;
                    let acqs = ((self.aqa >> 16) & 0xfff) + 1;
                    self.sqs[0].size = asqs as u16;
                    self.sqs[0].base = self.asq;
                    self.sqs[0].head = 0;
                    self.sqs[0].tail = 0;
                    self.cqs[0].size = acqs as u16;
                    self.cqs[0].base = self.acq;
                    self.cqs[0].head = 0;
                    self.cqs[0].tail = 0;
                    self.cqs[0].phase = 1;
                    self.csts = CSTS_RDY;
                    self.initiated = true;
                } else {
                    self.csts = 0;
                    self.initiated = false;
                }
            }
            AQA => self.aqa = val as u32,
            ASQ => self.asq = val,
            ACQ => self.acq = val,
            o if o >= DOORBELL_BASE => {
                // Doorbell: qid = (offset-0x1000)/8; even index = SQ tail, odd = CQ head.
                let idx = ((o - DOORBELL_BASE) / 4) as usize;
                let qid = idx / 2;
                let is_cq = idx % 2 == 1;
                if qid <= MAX_Q as usize {
                    if is_cq {
                        self.cqs[qid].head = val as u16;
                    } else {
                        self.sqs[qid].tail = val as u16;
                        self.process_queue(qid as u16, mem);
                    }
                }
            }
            _ => {}
        }
    }
}

impl Nvme {
    fn process_queue(&mut self, qid: u16, mem: &GuestMem) {
        let qi = qid as usize;
        if qi > MAX_Q as usize {
            return;
        }
        if self.sqs[qi].size == 0 && qid != 0 {
            return;
        }
        loop {
            let sq = &self.sqs[qi];
            if sq.base == 0 || sq.size == 0 {
                return;
            }
            if sq.head == sq.tail {
                return;
            }
            let idx = sq.head as u64 % sq.size as u64;
            let mut c = [0u8; 64];
            if mem
                .read_slice(&mut c, GuestAddress(sq.base + idx * 64))
                .is_err()
            {
                return;
            }
            let opcode = c[0];
            let cid = u16::from_le_bytes([c[2], c[3]]);
            let prp1 = virtio_ring::le_u64(&c, 24).unwrap_or(0);
            let _prp2 = virtio_ring::le_u64(&c, 32).unwrap_or(0);
            let cdw10 = virtio_ring::le_u32(&c, 40).unwrap_or(0);
            let cdw11 = virtio_ring::le_u32(&c, 44).unwrap_or(0);
            let cdw12 = virtio_ring::le_u32(&c, 48).unwrap_or(0);
            let prp2 = virtio_ring::le_u64(&c, 32).unwrap_or(0);
            self.sqs[qi].head = (self.sqs[qi].head + 1) % sq.size;

            let (status, result, cqid) = if qid == 0 {
                self.admin_cmd(opcode, prp1, cdw10, cdw11, mem)
            } else {
                self.io_cmd(opcode, prp1, prp2, cdw10, cdw11, cdw12, mem)
            };
            if std::env::var_os("EASYEMU_NVMETR").is_some() {
                eprintln!("NVME q={} op={:#x} cdw10={:#x} status={}", qid, opcode, cdw10, status);
            }
            let cqid = cqid.unwrap_or(self.sqs[qi].cqid);
            self.finish_cq(cqid, self.sqs[qi].head, qid, cid, status, result, mem);
        }
    }

    fn admin_cmd(
        &mut self,
        opcode: u8,
        prp1: u64,
        cdw10: u32,
        cdw11: u32,
        mem: &GuestMem,
    ) -> (u16, u32, Option<u16>) {
        match opcode {
            ADM_IDENTIFY => {
                let cns = cdw10 & 0xff;
                let mut buf = vec![0u8; 4096];
                if cns == 1 {
                    // Identify Controller: fill VID/SSVID/MN/SN/ONCS/etc.
                    buf[0..2].copy_from_slice(&0x1b36u16.to_le_bytes());
                    buf[2..4].copy_from_slice(&0x0010u16.to_le_bytes());
                    buf[4..24].copy_from_slice(b"EASYEMU NVME CTRL   ");
                    buf[24..44].copy_from_slice(b"EASYEMU0000000000001");
                    // FR (firmware revision) at 64, RAB at 72, IEEE at 73..76.
                    buf[73..76].copy_from_slice(&[0x00, 0x1b, 0x36]);
                    // OACS/MDTS at 256... leave 0. SGLS at 536: 0 (PRP only). SQES/CQES at 512:
                    // SQES = (max<<4)|min, CQES = (max<<4)|min => 0x66.
                    buf[512] = 0x66; // SQES
                    buf[513] = 0x44; // CQES (16-byte completion)
                                     // NN at 516 (number of namespaces) = 1.
                    buf[516..520].copy_from_slice(&1u32.to_le_bytes());
                    // SUBNQN at offset 768 (256 bytes): a valid NQN so Linux doesn't warn
                    // "missing or invalid SUBNQN field". Format: nqn.<domain>:<identifier>.
                    let nqn = b"nqn.2014-08.org.nvmexpress:EASYEMU-NVME0";
                    buf[768..768 + nqn.len()].copy_from_slice(nqn);
                    let _ = mem.write_slice(&buf, GuestAddress(prp1));
                } else if cns == 0 {
                    // Identify Namespace: NSZE/NCAP/NUSE at 0,8,16 (in LBAs), FLBAS at 26,
                    // LBADS at 128 (log2 bytes-per-lba = 9), NPWG etc.
                    buf[0..8].copy_from_slice(&self.capacity_sectors.to_le_bytes()); // NSZE
                    buf[8..16].copy_from_slice(&self.capacity_sectors.to_le_bytes()); // NCAP
                    buf[16..24].copy_from_slice(&self.capacity_sectors.to_le_bytes()); // NUSE
                    buf[26] = 0; // FLBAS format 0
                                 // LBA Format 0 descriptor at offset 128 (4 bytes): Ms(15:0) at [128..130]=0,
                                 // Lbads(23:16) at [130]=9 (2^9 = 512-byte LBA), Rp(25:24) at [131]=0.
                                 // MEASURED: writing 9 to byte 128 set Ms (metadata size)=9, which OVMF rejects with
                                 // "NVME IDENTIFY NAMESPACE [1] Ms(9) is not supported". Lbads belongs at byte 130.
                    buf[128] = 0; // Ms low
                    buf[129] = 0; // Ms high
                    buf[130] = 9; // Lbads
                    buf[131] = 0; // Rp
                    let _ = mem.write_slice(&buf, GuestAddress(prp1));
                } else if cns == 2 {
                    // Identify Active Namespace ID List (CNS 0x02): a u32 array of active NSIDs,
                    // terminated by 0. MEASURED: Linux nvme_scan_ns issues this (cdw10=0x2); without
                    // handling it returned an all-zero list, so no nvme0n1 was created. We expose one
                    // namespace, NSID 1.
                    buf[0..4].copy_from_slice(&1u32.to_le_bytes()); // NSID 1
                                                                    // rest is 0 terminator
                    let _ = mem.write_slice(&buf, GuestAddress(prp1));
                } else if cns == 3 {
                    // Identify Namespace Identification Descriptor List (CNS 0x03): for a single NS,
                    // one NID (type 0x01 EUI64 or type 0x04 UUID). Linux tolerates an empty list but
                    // some paths want at least the UUID. Emit a UUID type descriptor.
                    // struct nvme_ns_id_desc { u8 nidt; u8 nid[3]; u32 nidl; u8 nid[16] } ... use 0x01.
                    let mut off = 0usize;
                    // Type 0x03 = NID_CSI? Use NIDT=0x01 (EUI64), len 8.
                    buf[off] = 0x01;
                    off += 4; // nidt + reserved
                    buf[off..off + 4].copy_from_slice(&8u32.to_le_bytes());
                    off += 4;
                    buf[off..off + 8].copy_from_slice(&[0x01, 0, 0, 0, 0, 0, 0, 0u8]); // eui64 = 1
                    let _ = mem.write_slice(&buf, GuestAddress(prp1));
                }
                (0, 0, None)
            }
            ADM_SET_FEATURES | ADM_GET_FEATURES => {
                // FID (feature id) is cdw10 bits 7:0. FID=0x07 = Number of Queues: the completion's
                // result dword (DW0) must report the granted 0-based queue count as
                // (NSQR | NSQC<<16). MEASURED: returning 0 made Linux's nvme_set_queue_count compute
                // nr_io_queues == 0 and fail probe with -EINVAL (-22). Grant MAX_Q-1 of each.
                let fid = cdw10 & 0xff;
                if fid == 0x07 {
                    let n = (MAX_Q - 1) & 0xffff; // 0-based number of SQ and CQ
                    let result = n | (n << 16);
                    (0, result, None)
                } else {
                    (0, 0, None)
                }
            }
            ADM_CREATE_CQ => {
                // cdw10: QID(15:0) | QSIZE(31:16) ; cdw11: PC(0) | IEN(1) | IV(31:16)
                let qid = (cdw10 & 0xffff) as u16;
                let qsize = ((cdw10 >> 16) & 0xffff) as u16 + 1;
                if qid as usize <= MAX_Q as usize {
                    self.cqs[qid as usize].size = qsize;
                    self.cqs[qid as usize].base = prp1;
                    self.cqs[qid as usize].head = 0;
                    self.cqs[qid as usize].tail = 0;
                    self.cqs[qid as usize].phase = 1;
                    self.cqs[qid as usize].vector = ((cdw11 >> 16) & 0xffff) as u16;
                }
                (0, 0, None)
            }
            ADM_CREATE_SQ => {
                let qid = (cdw10 & 0xffff) as u16;
                let qsize = ((cdw10 >> 16) & 0xffff) as u16 + 1;
                let cqid = ((cdw11 >> 16) & 0xffff) as u16;
                if qid as usize <= MAX_Q as usize {
                    self.sqs[qid as usize].size = qsize;
                    self.sqs[qid as usize].base = prp1;
                    self.sqs[qid as usize].head = 0;
                    self.sqs[qid as usize].tail = 0;
                    self.sqs[qid as usize].cqid = cqid;
                }
                (0, 0, None)
            }
            ADM_DELETE_SQ => {
                let qid = (cdw10 & 0xffff) as usize;
                if qid <= MAX_Q as usize {
                    self.sqs[qid] = Sq::default();
                }
                (0, 0, None)
            }
            ADM_DELETE_CQ => {
                let qid = (cdw10 & 0xffff) as usize;
                if qid <= MAX_Q as usize {
                    self.cqs[qid] = Cq::default();
                }
                (0, 0, None)
            }
            _ => (0, 0, None), // unknown admin cmd: succeed quietly for robustness
        }
    }

    fn io_cmd(
        &mut self,
        opcode: u8,
        prp1: u64,
        prp2: u64,
        cdw10: u32,
        cdw11: u32,
        cdw12: u32,
        mem: &GuestMem,
    ) -> (u16, u32, Option<u16>) {
        let lba = ((cdw11 as u64) << 32) | cdw10 as u64;
        let nlb = (cdw12 & 0xffff) as u64 + 1; // number of logical blocks
        let bytes = nlb * SECTOR;
        // Gather up to two pages of guest buffer via PRP1 (+ PRP2 if a second page is needed). NVMe
        // PRP: PRP1 is the first page; PRP2 is either the second page address or a PRP list.
        let mut gbuf = vec![0u8; bytes as usize];
        if opcode == IO_READ || opcode == IO_WRITE {
            // Build the list of guest pages this transfer touches via the NVMe PRP mechanism:
            //   - PRP1 is the first page (offset within it honoured);
            //   - if the transfer spans more than (rest of page1 + 1 page), PRP2 points to a PRP LIST
            //     (an array of page-aligned guest addresses); otherwise PRP2 is the second page.
            // MEASURED: the GPT entry array is read as a 16 KiB (32-block) command spanning 4 pages;
            // handling only PRP1+PRP2 (2 pages) truncated it, so PartitionDxe saw an invalid GPT
            // ("Not Valid primary partition table") and the Ubuntu disk would not boot.
            let mut pages: Vec<(u64, usize)> = Vec::new(); // (guest page addr, length in this page)
            let first_len = (4096 - (prp1 & 0xfff)) as usize;
            let n1 = first_len.min(bytes as usize);
            pages.push((prp1, n1));
            let mut remaining = bytes as usize - n1;
            if remaining > 0 {
                let mut prp = prp2;
                let mut need_list = remaining > 4096;
                // If more than one additional page is needed, PRP2 is a PRP list. Walk it.
                let mut list_idx = 0usize;
                while remaining > 0 {
                    let page_addr = if need_list {
                        // Read the next entry from the PRP list at `prp`.
                        let mut b = [0u8; 8];
                        if mem
                            .read_slice(&mut b, GuestAddress(prp + (list_idx as u64) * 8))
                            .is_err()
                        {
                            return (1, 0, None);
                        }
                        list_idx += 1;
                        u64::from_le_bytes(b)
                    } else {
                        prp
                    };
                    let n = remaining.min(4096);
                    pages.push((page_addr, n));
                    remaining -= n;
                    if list_idx > 512 {
                        return (1, 0, None);
                    } // safety
                }
            }
            // Transfer each page chunk between disk and guest memory.
            let mut off = 0usize;
            for (addr, len) in pages {
                if opcode == IO_READ {
                    if self
                        .disk
                        .read_exact_at(&mut gbuf[off..off + len], lba * SECTOR + off as u64)
                        .is_err()
                    {
                        return (1, 0, None);
                    }
                    let _ = mem.write_slice(&gbuf[off..off + len], GuestAddress(addr));
                } else {
                    let _ = mem.read_slice(&mut gbuf[off..off + len], GuestAddress(addr));
                    if self
                        .disk
                        .write_all_at(&gbuf[off..off + len], lba * SECTOR + off as u64)
                        .is_err()
                    {
                        return (1, 0, None);
                    }
                }
                off += len;
            }
            return (0, 0, None);
        }
        // FLUSH etc: success.
        (0, 0, None)
    }

    fn finish_cq(
        &mut self,
        cqid: u16,
        sq_head: u16,
        sq_id: u16,
        cid: u16,
        status: u16,
        result: u32,
        mem: &GuestMem,
    ) {
        let cqi = cqid as usize;
        if cqi > MAX_Q as usize {
            return;
        }
        if self.cqs[cqi].size == 0 || self.cqs[cqi].base == 0 {
            return;
        }
        let idx = self.cqs[cqi].tail as u64 % self.cqs[cqi].size as u64;
        // NVMe Completion Queue Entry (16 bytes):
        //   DW0 (0..4)  command-specific / result
        //   DW1 (4..8)  reserved
        //   DW2 (8..12) SQHD(15:0) | SQID(31:16)
        //   DW3 (12..16) CID(15:0) | P(16) | STS(31:17)
        // MEASURED: OVMF polls Cq->Pt (DW3 bit16) to detect completion; with the fields shifted by 4
        // bytes (written at 4..12 instead of 8..16) the phase bit read as 0 and every admin command
        // timed out (Identify Controller -> EFI_NOT_FOUND, NVMe never bound, no boot device).
        let mut e = [0u8; 16];
        e[0..4].copy_from_slice(&result.to_le_bytes()); // DW0 command-specific result
        e[8..10].copy_from_slice(&sq_head.to_le_bytes()); // DW2 SQHD
        e[10..12].copy_from_slice(&sq_id.to_le_bytes()); // DW2 SQID
        e[12..14].copy_from_slice(&cid.to_le_bytes()); // DW3 CID
                                                       // DW3 upper half: bit16 = Phase (P), bits17.. = Status -> (status<<1 | phase) in bits 16..32.
        let st: u16 = ((status << 1) | (self.cqs[cqi].phase & 1)) as u16;
        e[14..16].copy_from_slice(&st.to_le_bytes());
        let _ = mem.write_slice(&e, GuestAddress(self.cqs[cqi].base + idx * 16));
        self.cqs[cqi].tail = self.cqs[cqi].tail.wrapping_add(1);
        if self.cqs[cqi].tail == self.cqs[cqi].size {
            self.cqs[cqi].tail = 0;
            self.cqs[cqi].phase ^= 1;
        }
        self.irq_pending = true;
        if self.msi_enabled {
            self.pending_msi = Some((self.msi_addr, self.msi_data));
            if std::env::var_os("EASYEMU_NVMSI").is_some() { eprintln!("NVCOMP MSI addr={:#x} data={:#x}", self.msi_addr, self.msi_data); }
        } else {
            // No MSI: assert the level INTx line so a guest using the PCI interrupt (macOS NVMe) wakes.
            self.intx_asserted = true;
            if std::env::var_os("EASYEMU_NVMSI").is_some() { eprintln!("NVCOMP INTX qid={}", cqi); }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::GuestMem;
    use vm_memory::{GuestAddress, GuestMemoryMmap};

    fn dev() -> Nvme {
        let f = std::fs::File::create(
            std::env::temp_dir().join(format!("nvme-{}.img", std::process::id())),
        )
        .unwrap();
        f.set_len(1 << 20).unwrap();
        Nvme::new(f, 17).unwrap()
    }
    fn mem() -> GuestMem {
        GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x100_000)]).unwrap()
    }
    fn rd64(d: &mut Nvme, off: u64) -> u64 {
        let mut b = [0u8; 8];
        d.mmio_read(0, off, &mut b);
        u64::from_le_bytes(b)
    }
    fn rd32(d: &mut Nvme, off: u64) -> u32 {
        let mut b = [0u8; 4];
        d.mmio_read(0, off, &mut b);
        u32::from_le_bytes(b)
    }
    fn wr(d: &mut Nvme, off: u64, v: u64, m: &GuestMem, len: usize) {
        d.mmio_write(0, off, &v.to_le_bytes()[..len], m);
    }

    #[test]
    fn pci_ids_are_nvme_class() {
        let d = dev();
        assert_eq!(d.vendor_id(), 0x1b36);
        assert_eq!(d.device_id(), 0x0010);
        assert_eq!(d.class(), (0x01, 0x08, 0x02), "mass storage / NVM / NVMHCI");
    }

    #[test]
    fn version_is_1_4() {
        let mut d = dev();
        assert_eq!(rd32(&mut d, VS), 0x0001_0400);
    }

    #[test]
    fn cap_reports_queues_and_timeout() {
        let mut d = dev();
        let cap = rd64(&mut d, CAP);
        assert_eq!((cap & 0xffff) as u32, MAX_Q - 1, "MQES");
        assert_ne!(cap & (1 << 16), 0, "CQR required");
        assert_eq!((cap >> 24) & 0xff, 0xf, "timeout");
    }

    #[test]
    fn cc_enable_sets_ready() {
        let mut d = dev();
        let m = mem();
        assert_eq!(rd32(&mut d, CSTS), 0, "not ready before enable");
        wr(&mut d, CC, CC_EN as u64, &m, 4);
        assert_ne!(rd32(&mut d, CSTS) & CSTS_RDY, 0, "RDY after EN");
        wr(&mut d, CC, 0, &m, 4);
        assert_eq!(rd32(&mut d, CSTS), 0, "RDY cleared on disable");
    }

    #[test]
    fn admin_identify_controller_fills_prp() {
        let mut d = dev();
        let m = mem();
        // set up admin SQ at 0x1000, CQ at 0x2000, AQA, ASQ, ACQ, then EN.
        wr(&mut d, AQA, (16u64 - 1) | ((16u64 - 1) << 16), &m, 4); // ASQS|ACQS
        wr(&mut d, ASQ, 0x1000, &m, 8);
        wr(&mut d, ACQ, 0x2000, &m, 8);
        wr(&mut d, CC, CC_EN as u64, &m, 4);
        // Build an IDENTIFY command at SQ[0] (64 bytes) with PRP1 = 0x10000, CNS=1 (controller).
        let mut c = [0u8; 64];
        c[0] = ADM_IDENTIFY;
        c[2..4].copy_from_slice(&1u16.to_le_bytes()); // cid=1
        c[24..32].copy_from_slice(&0x10000u64.to_le_bytes()); // PRP1
        c[40..44].copy_from_slice(&1u32.to_le_bytes()); // CDW10: CNS=1
        m.write_slice(&c, GuestAddress(0x1000)).unwrap();
        // ring admin SQ tail doorbell (qid0 SQ tail at 0x1000)
        wr(&mut d, DOORBELL_BASE, 1, &m, 4);
        // The 4KiB identify buffer at 0x10000 should now contain VID=0x1b36 at offset 0.
        let mut b = [0u8; 4];
        m.read_slice(&mut b, GuestAddress(0x10000)).unwrap();
        assert_eq!(
            u16::from_le_bytes([b[0], b[1]]),
            0x1b36,
            "identify controller VID"
        );
        // Completion written to CQ[0] at 0x2000 with cid=1.
        let mut e = [0u8; 16];
        m.read_slice(&mut e, GuestAddress(0x2000)).unwrap();
        assert_eq!(u16::from_le_bytes([e[8], e[9]]), 1, "completion cid");
    }

    #[test]
    fn admin_identify_namespace_reports_capacity() {
        let mut d = dev();
        let m = mem();
        wr(&mut d, AQA, 0x000f_000f, &m, 4);
        wr(&mut d, ASQ, 0x1000, &m, 8);
        wr(&mut d, ACQ, 0x2000, &m, 8);
        wr(&mut d, CC, CC_EN as u64, &m, 4);
        let mut c = [0u8; 64];
        c[0] = ADM_IDENTIFY;
        c[2..4].copy_from_slice(&2u16.to_le_bytes());
        c[24..32].copy_from_slice(&0x10000u64.to_le_bytes());
        c[40..44].copy_from_slice(&0u32.to_le_bytes()); // CNS=0 -> namespace
        m.write_slice(&c, GuestAddress(0x1000)).unwrap();
        wr(&mut d, DOORBELL_BASE, 1, &m, 4);
        let mut b = [0u8; 8];
        m.read_slice(&mut b, GuestAddress(0x10000)).unwrap();
        assert_eq!(
            u64::from_le_bytes(b),
            (1u64 << 20) / 512,
            "NSZE = capacity in 512B LBAs"
        );
    }
}
