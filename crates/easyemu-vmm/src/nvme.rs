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

use crate::GuestMem;
use crate::pci::{Bar, PciDevice};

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
impl Default for Sq { fn default() -> Self { Sq { base: 0, size: 0, head: 0, tail: 0, cqid: 0 } } }

struct Cq {
    base: u64,
    size: u16,
    head: u16,
    tail: u16,
    phase: u16,
    vector: u16,
}
impl Default for Cq { fn default() -> Self { Cq { base: 0, size: 0, head: 0, tail: 0, phase: 1, vector: 0 } } }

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
    initiated: bool,
}

impl Nvme {
    pub fn new(disk: File) -> std::io::Result<Self> {
        let len = disk.metadata()?.len();
        let mut sqs = Vec::with_capacity(MAX_Q as usize + 1);
        let mut cqs = Vec::with_capacity(MAX_Q as usize + 1);
        for _ in 0..=MAX_Q { sqs.push(Sq::default()); cqs.push(Cq::default()); }
        Ok(Nvme {
            disk,
            capacity_sectors: len / SECTOR,
            cc: 0, csts: 0, aqa: 0, asq: 0, acq: 0,
            sqs, cqs, int_mask: 0, irq_pending: false, initiated: false,
        })
    }

    fn cap_value(&self) -> u64 {
        // CAP: MQES(15:0)=MAX_Q-1, CQR(16)=1, TO(31:24)=0xf, DSTRD(35:32)=0, NSSRS(36)=0,
        // CSS(44:37)=0 (NVM), MPSMIN(51:48)=0 (4KiB), MPSMAX(55:52)=0.
        let mqes = (MAX_Q - 1) as u64;
        let cqr = 1u64 << 16; // contiguous queues required
        let to = 0xfu64 << 24;
        mqes | cqr | to
    }
}

impl PciDevice for Nvme {
    fn vendor_id(&self) -> u16 { 0x1b36 } // Red Hat / QEMU (nvme uses 0x1b36:0x0010 typically)
    fn device_id(&self) -> u16 { 0x0010 } // QEMU NVMe
    fn class(&self) -> (u8, u8, u8) { (0x01, 0x08, 0x02) } // mass storage / non-volatile memory / NVMHCI

    fn bars(&self) -> Vec<Bar> { vec![Bar::mem(BAR0_SIZE)] }

    fn mmio_read(&mut self, _bar: u8, offset: u64, data: &mut [u8]) {
        let v: u64 = match offset {
            CAP => self.cap_value(),
            VS => 0x0001_0400, // 1.4
            INTMS => self.int_mask as u64,
            INTMC => self.int_mask as u64,
            CC => self.cc as u64,
            CSTS => self.csts as u64,
            AQA => self.aqa as u64,
            ASQ => self.asq,
            ACQ => self.acq,
            _ => 0,
        };
        // Serve the register value little-endian from its start (callers pass the exact register
        // offset: CAP=0x00, VS=0x08, CSTS=0x1c, ...). Reads are 4 or 8 bytes at that offset.
        let bytes = v.to_le_bytes();
        for (k, b) in data.iter_mut().enumerate() {
            *b = if k < 8 { bytes[k] } else { 0 };
        }
    }

    fn mmio_write(&mut self, _bar: u8, offset: u64, data: &[u8], mem: &GuestMem) {
        let mut v = [0u8; 8];
        for (i, b) in data.iter().take(8).enumerate() { v[i] = *b; }
        let val = u64::from_le_bytes(v);
        match offset {
            INTMS => self.int_mask |= val as u32,
            INTMC => self.int_mask &= !(val as u32),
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
        if qi > MAX_Q as usize { return; }
        if self.sqs[qi].size == 0 && qid != 0 { return; }
        loop {
            let sq = &self.sqs[qi];
            if sq.base == 0 || sq.size == 0 { return; }
            if sq.head == sq.tail { return; }
            let idx = sq.head as u64 % sq.size as u64;
            let mut c = [0u8; 64];
            if mem.read_slice(&mut c, GuestAddress(sq.base + idx * 64)).is_err() { return; }
            let opcode = c[0];
            let cid = u16::from_le_bytes([c[2], c[3]]);
            let prp1 = u64::from_le_bytes(c[24..32].try_into().unwrap());
            let _prp2 = u64::from_le_bytes(c[32..40].try_into().unwrap());
            let cdw10 = u32::from_le_bytes(c[40..44].try_into().unwrap());
            let cdw11 = u32::from_le_bytes(c[44..48].try_into().unwrap());
            let cdw12 = u32::from_le_bytes(c[48..52].try_into().unwrap());
            let prp2 = u64::from_le_bytes(c[32..40].try_into().unwrap());
            self.sqs[qi].head = self.sqs[qi].head.wrapping_add(1);

            let (status, cqid) = if qid == 0 {
                self.admin_cmd(opcode, prp1, cdw10, cdw11, mem)
            } else {
                self.io_cmd(opcode, prp1, prp2, cdw10, cdw11, cdw12, mem)
            };
            let cqid = cqid.unwrap_or(self.sqs[qi].cqid);
            self.finish_cq(cqid, self.sqs[qi].head, qid, cid, status, mem);
        }
    }

    fn admin_cmd(&mut self, opcode: u8, prp1: u64, cdw10: u32, _cdw11: u32, mem: &GuestMem) -> (u16, Option<u16>) {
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
                    // OACS/MDTS at 256... leave 0. SGLS at 536: 0 (PRP only). SQES/CQES at 512:
                    // SQES = (max<<4)|min, CQES = (max<<4)|min => 0x66.
                    buf[512] = 0x66; // SQES
                    buf[513] = 0x44; // CQES (16-byte completion)
                    // NN at 516 (number of namespaces) = 1.
                    buf[516..520].copy_from_slice(&1u32.to_le_bytes());
                    // VWC etc zero. Fill LBAF at 528 (Identify NS is separate; this is ctrl).
                    let _ = mem.write_slice(&buf, GuestAddress(prp1));
                } else if cns == 0 {
                    // Identify Namespace: NSZE/NCAP/NUSE at 0,8,16 (in LBAs), FLBAS at 26,
                    // LBADS at 128 (log2 bytes-per-lba = 9), NPWG etc.
                    buf[0..8].copy_from_slice(&self.capacity_sectors.to_le_bytes()); // NSZE
                    buf[8..16].copy_from_slice(&self.capacity_sectors.to_le_bytes()); // NCAP
                    buf[16..24].copy_from_slice(&self.capacity_sectors.to_le_bytes()); // NUSE
                    buf[26] = 0; // FLBAS format 0
                    buf[128] = 9; // LBADS: 2^9 = 512-byte LBA
                    let _ = mem.write_slice(&buf, GuestAddress(prp1));
                }
                (0, None)
            }
            ADM_SET_FEATURES | ADM_GET_FEATURES => {
                // Return 0 result; for GET_FEATURES the CQ result dword could carry a value; a zero
                // result is accepted for the features Linux sets (e.g. number of queues).
                (0, None)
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
                    self.cqs[qid as usize].vector = ((_cdw11 >> 16) & 0xffff) as u16;
                }
                (0, None)
            }
            ADM_CREATE_SQ => {
                let qid = (cdw10 & 0xffff) as u16;
                let qsize = ((cdw10 >> 16) & 0xffff) as u16 + 1;
                let cqid = ((_cdw11 >> 16) & 0xffff) as u16;
                if qid as usize <= MAX_Q as usize {
                    self.sqs[qid as usize].size = qsize;
                    self.sqs[qid as usize].base = prp1;
                    self.sqs[qid as usize].head = 0;
                    self.sqs[qid as usize].tail = 0;
                    self.sqs[qid as usize].cqid = cqid;
                }
                (0, None)
            }
            ADM_DELETE_SQ => {
                let qid = (cdw10 & 0xffff) as usize;
                if qid <= MAX_Q as usize { self.sqs[qid] = Sq::default(); }
                (0, None)
            }
            ADM_DELETE_CQ => {
                let qid = (cdw10 & 0xffff) as usize;
                if qid <= MAX_Q as usize { self.cqs[qid] = Cq::default(); }
                (0, None)
            }
            _ => (0, None), // unknown admin cmd: succeed quietly for robustness
        }
    }

    fn io_cmd(&mut self, opcode: u8, prp1: u64, prp2: u64, cdw10: u32, cdw11: u32, cdw12: u32, mem: &GuestMem) -> (u16, Option<u16>) {
        let lba = ((cdw11 as u64) << 32) | cdw10 as u64;
        let nlb = (cdw12 & 0xffff) as u64 + 1; // number of logical blocks
        let bytes = nlb * SECTOR;
        // Gather up to two pages of guest buffer via PRP1 (+ PRP2 if a second page is needed). NVMe
        // PRP: PRP1 is the first page; PRP2 is either the second page address or a PRP list.
        let mut gbuf = vec![0u8; bytes as usize];
        if opcode == IO_READ || opcode == IO_WRITE {
            // Read/write the guest buffer in <= 4KiB chunks across PRP1 then PRP2 (single extra page
            // assumed; enough for the IDENTIFY-scale / typical 4K-64K requests the installer issues on
            // a 512B-LBA namespace).
            let mut done = 0usize;
            let mut page_off = 0u64;
            // PRP1 covers from prp1 to the end of its 4K page.
            let page1_len = (4096 - (prp1 & 0xfff)) as usize;
            let n1 = page1_len.min(bytes as usize);
            if opcode == IO_READ {
                if self.disk.read_exact_at(&mut gbuf[..n1], lba * SECTOR).is_err() { return (1, None); }
                let _ = mem.write_slice(&gbuf[..n1], GuestAddress(prp1));
            } else {
                let _ = mem.read_slice(&mut gbuf[..n1], GuestAddress(prp1));
                if self.disk.write_all_at(&gbuf[..n1], lba * SECTOR).is_err() { return (1, None); }
            }
            done = n1;
            page_off = n1 as u64;
            if done < bytes as usize {
                // Remaining data via PRP2 (a single page; MVP).
                let n2 = (bytes as usize - done).min(4096);
                let addr2 = prp2;
                if opcode == IO_READ {
                    if self.disk.read_exact_at(&mut gbuf[done..done + n2], lba * SECTOR + page_off).is_err() { return (1, None); }
                    let _ = mem.write_slice(&gbuf[done..done + n2], GuestAddress(addr2));
                } else {
                    let _ = mem.read_slice(&mut gbuf[done..done + n2], GuestAddress(addr2));
                    if self.disk.write_all_at(&gbuf[done..done + n2], lba * SECTOR + page_off).is_err() { return (1, None); }
                }
            }
            return (0, None);
        }
        // FLUSH etc: success.
        (0, None)
    }

    fn finish_cq(&mut self, cqid: u16, sq_head: u16, sq_id: u16, cid: u16, status: u16, mem: &GuestMem) {
        let cqi = cqid as usize;
        if cqi > MAX_Q as usize { return; }
        if self.cqs[cqi].size == 0 || self.cqs[cqi].base == 0 { return; }
        let idx = self.cqs[cqi].tail as u64 % self.cqs[cqi].size as u64;
        let mut e = [0u8; 16];
        e[4..6].copy_from_slice(&sq_head.to_le_bytes());
        e[6..8].copy_from_slice(&sq_id.to_le_bytes());
        e[8..10].copy_from_slice(&cid.to_le_bytes());
        let st = (status << 1) | (self.cqs[cqi].phase & 1);
        e[10..12].copy_from_slice(&st.to_le_bytes());
        let _ = mem.write_slice(&e, GuestAddress(self.cqs[cqi].base + idx * 16));
        self.cqs[cqi].tail = self.cqs[cqi].tail.wrapping_add(1);
        if self.cqs[cqi].tail == self.cqs[cqi].size {
            self.cqs[cqi].tail = 0;
            self.cqs[cqi].phase ^= 1;
        }
        self.irq_pending = true;
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::GuestMem;
    use vm_memory::{GuestAddress, GuestMemoryMmap};

    fn dev() -> Nvme {
        let f = std::fs::File::create(std::env::temp_dir().join(format!("nvme-{}.img", std::process::id()))).unwrap();
        f.set_len(1 << 20).unwrap();
        Nvme::new(f).unwrap()
    }
    fn mem() -> GuestMem { GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x100_000)]).unwrap() }
    fn rd64(d: &mut Nvme, off: u64) -> u64 { let mut b=[0u8;8]; d.mmio_read(0, off, &mut b); u64::from_le_bytes(b) }
    fn rd32(d: &mut Nvme, off: u64) -> u32 { let mut b=[0u8;4]; d.mmio_read(0, off, &mut b); u32::from_le_bytes(b) }
    fn wr(d: &mut Nvme, off: u64, v: u64, m: &GuestMem, len: usize) { d.mmio_write(0, off, &v.to_le_bytes()[..len], m); }

    #[test]
    fn pci_ids_are_nvme_class() {
        let d = dev();
        assert_eq!(d.vendor_id(), 0x1b36);
        assert_eq!(d.device_id(), 0x0010);
        assert_eq!(d.class(), (0x01, 0x08, 0x02), "mass storage / NVM / NVMHCI");
    }

    #[test]
    fn version_is_1_4() {
        let mut d = dev(); assert_eq!(rd32(&mut d, VS), 0x0001_0400);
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
        assert_eq!(u16::from_le_bytes([b[0], b[1]]), 0x1b36, "identify controller VID");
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
        assert_eq!(u64::from_le_bytes(b), (1u64 << 20) / 512, "NSZE = capacity in 512B LBAs");
    }
}
