//! A modern virtio-pci block device (virtio 1.2 chapter 4.1), reusing the block request logic.
//!
//! This is the PCI transport for the same virtio-blk the microvm exposes over mmio. Layout matches
//! qemu's virtio-pci modern device: a BAR0 memory window holding the CAP_COMMON_CFG, CAP_NOTIFY_CFG,
//! CAP_ISR_CFG and CAP_DEVICE_CFG structures, with four PCI vendor capabilities (type 1/2/3/4) in
//! config space (starting at 0x40) pointing at those offsets. The Linux `virtio_pci` driver reads the
//! caps, programs the common-cfg queue registers, and drives the queue - so this is a real PCI virtio
//! device, not a stub.

#![allow(clippy::absurd_extreme_comparisons)] // virtio-pci caps range starts at COMMON_OFF=0
use std::fs::File;
use std::os::unix::fs::FileExt;

use vm_memory::{Bytes, GuestAddress};

use crate::pci::{Bar, PciDevice};
use crate::virtio_ring;
use crate::GuestMem;

const SECTOR: u64 = 512;

// virtio-blk feature bits (same set as the mmio transport).
const BLK_F_SEG_MAX: u32 = 2;
const BLK_F_GEOMETRY: u32 = 4;
const BLK_F_BLK_SIZE: u32 = 6;
const BLK_F_FLUSH: u32 = 9;
const BLK_F_TOPOLOGY: u32 = 10;
const BLK_F_DISCARD: u32 = 13;
const BLK_F_CONFIG_WCE: u32 = 11;
const VIRTIO_F_INDIRECT_DESC: u32 = 28;

const VIRTIO_BLK_T_IN: u32 = 0;
const VIRTIO_BLK_T_OUT: u32 = 1;
const VIRTIO_BLK_T_FLUSH: u32 = 4;
const VIRTIO_BLK_T_DISCARD: u32 = 11;

const VIRTQ_DESC_F_NEXT: u16 = 1;
const VIRTQ_DESC_F_WRITE: u16 = 2;
const VIRTQ_DESC_F_INDIRECT: u16 = 4;

// BAR0 layout (silicon of the modern transport).
const COMMON_OFF: u64 = 0x0000; // struct virtio_pci_common_cfg
const NOTIFY_OFF: u64 = 0x1000; // queue notify (u16 per queue)
const ISR_OFF: u64 = 0x2000; // interrupt status (u8)
const DEVICE_CFG_OFF: u64 = 0x3000; // virtio-blk config space
const BAR0_SIZE: u64 = 0x4000;

const QUEUE_MAX: u16 = 128;

#[derive(Clone, Copy, Default)]
struct Desc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[derive(Default, Clone, Copy)]
struct Queue {
    num: u16,
    ready: bool,
    desc: u64,
    avail: u64,
    used: u64,
    last_avail: u16,
    notify_off: u16,
}

pub struct VirtioPciBlk {
    disk: File,
    capacity_sectors: u64,
    // common cfg state
    device_feature_select: u32,
    guest_feature_select: u32,
    driver_features: u64,
    device_status: u8,
    config_generation: u8,
    queue: Queue,
    // interrupt
    isr: u8,
    irq_pending: bool,
    deassert: bool,
    gsi: u32,
    wce: bool,
}

impl VirtioPciBlk {
    pub fn new(disk: File, gsi: u32) -> std::io::Result<Self> {
        let len = disk.metadata()?.len();
        Ok(VirtioPciBlk {
            disk,
            capacity_sectors: len / SECTOR,
            device_feature_select: 0,
            guest_feature_select: 0,
            driver_features: 0,
            device_status: 0,
            config_generation: 0,
            queue: Queue {
                notify_off: 0,
                ..Default::default()
            },
            isr: 0,
            irq_pending: false,
            deassert: false,
            gsi,
            wce: true,
        })
    }

    fn device_features(&self) -> u32 {
        match self.device_feature_select {
            0 => {
                (1u32 << BLK_F_SEG_MAX)
                    | (1u32 << BLK_F_GEOMETRY)
                    | (1u32 << BLK_F_BLK_SIZE)
                    | (1u32 << BLK_F_FLUSH)
                    | (1u32 << BLK_F_TOPOLOGY)
                    | (1u32 << VIRTIO_F_INDIRECT_DESC)
                    | (1u32 << BLK_F_DISCARD)
                    | (1u32 << BLK_F_CONFIG_WCE)
            }
            1 => 1, // VIRTIO_F_VERSION_1
            _ => 0,
        }
    }

    fn device_config_bytes(&self) -> Vec<u8> {
        // Same struct virtio_blk_config layout as the mmio transport.
        let mut c = vec![0u8; 48];
        c[0..8].copy_from_slice(&self.capacity_sectors.to_le_bytes());
        c[12..16].copy_from_slice(&126u32.to_le_bytes()); // seg_max
        c[20..24].copy_from_slice(&512u32.to_le_bytes()); // blk_size
        c[32] = if self.wce { 1 } else { 0 };
        c[36..40].copy_from_slice(&32768u32.to_le_bytes()); // max_discard_sectors
        c[40..44].copy_from_slice(&1u32.to_le_bytes()); // max_discard_seg
        c[44..48].copy_from_slice(&1u32.to_le_bytes()); // discard_sector_alignment
        c
    }
}

impl PciDevice for VirtioPciBlk {
    fn vendor_id(&self) -> u16 {
        0x1AF4
    } // Red Hat / virtio
    fn device_id(&self) -> u16 {
        0x1042
    } // virtio-blk modern (0x1040 + 2)
    fn class(&self) -> (u8, u8, u8) {
        (0x01, 0x00, 0x00)
    } // mass storage, SCSI, prog-if 0
    fn bars(&self) -> Vec<Bar> {
        vec![Bar::mem(BAR0_SIZE)]
    }

    fn mmio_read(&mut self, _bar: u8, offset: u64, data: &mut [u8]) {
        let mut out = vec![0u8; data.len()];
        match offset {
            o if o >= COMMON_OFF && o < COMMON_OFF + 0x100 => {
                self.read_common(o - COMMON_OFF, data);
                return;
            }
            o if o >= NOTIFY_OFF && o < NOTIFY_OFF + 0x100 => {
                // notify region: reading returns 0
                for b in data.iter_mut() {
                    *b = 0;
                }
                return;
            }
            o if o >= ISR_OFF && o < ISR_OFF + 0x100 => {
                // ISR: read returns and clears the status byte (virtio 1.2 4.1.4.5), and must also
                // deassert the level INTx (clear irq_pending -> deassert) or the host keeps re-raising
                // the interrupt (storm).
                if !data.is_empty() {
                    data[0] = self.isr;
                    self.isr = 0;
                    self.irq_pending = false;
                    self.deassert = true;
                    for b in data.iter_mut().skip(1) {
                        *b = 0;
                    }
                }
                return;
            }
            o if o >= DEVICE_CFG_OFF && o < DEVICE_CFG_OFF + 0x100 => {
                let cfg = self.device_config_bytes();
                let i = (o - DEVICE_CFG_OFF) as usize;
                for (k, b) in data.iter_mut().enumerate() {
                    *b = cfg.get(i + k).copied().unwrap_or(0);
                }
                return;
            }
            _ => {}
        }
        for b in data.iter_mut() {
            *b = out.pop().unwrap_or(0);
        }
    }

    fn mmio_write(&mut self, _bar: u8, offset: u64, data: &[u8], mem: &GuestMem) {
        match offset {
            o if o >= COMMON_OFF && o < COMMON_OFF + 0x100 => {
                self.write_common(o - COMMON_OFF, data);
            }
            o if o >= NOTIFY_OFF && o < NOTIFY_OFF + 0x100 => {
                // Queue notify: value is the queue index (we have one queue, index 0).
                self.process(mem);
            }
            _ => {}
        }
    }

    fn config_caps(&self) -> Option<Vec<u8>> {
        // Four PCI vendor capabilities (virtio 1.2 4.1.4), each a struct virtio_pci_cap (16 bytes):
        //   cap_vndr(0x09) cap_next cap_len(16) cfg_type bar(0) + pad(3) offset(4) length(4)
        // chained after the 0x40 config header. Offsets point into BAR0.
        let cap = |cfg_type: u8, off: u32, len: u32, next: u8| {
            let mut c = vec![0u8; 16];
            c[0] = 0x09; // PCI_CAP_ID_VNDR
            c[1] = next;
            c[2] = 16; // cap_len
            c[3] = cfg_type;
            c[4] = 0; // BAR 0
                      // 5,6,7 padding
            c[8..12].copy_from_slice(&off.to_le_bytes());
            c[12..16].copy_from_slice(&len.to_le_bytes());
            c
        };
        let mut caps = Vec::new();
        // COMMON_CFG (type 1). cap_len 16, next 0x50.
        caps.extend_from_slice(&cap(1, COMMON_OFF as u32, 0x40, 0x50));
        // NOTIFY_CFG (type 2): the cap is struct virtio_pci_notify_cap = virtio_pci_cap + a u32
        // notify_off_multiplier => cap_len 20, 4 extra bytes. cap_next points at the ISR cap.
        {
            let mut c = cap(2, NOTIFY_OFF as u32, 0x100, 0x60);
            c[2] = 20; // cap_len
            c.extend_from_slice(&1u32.to_le_bytes()); // notify_off_multiplier (x1)
            caps.extend_from_slice(&c);
        }
        // ISR_CFG (type 3): cap_len 16, next points at DEVICE_CFG.
        // NOTE: offsets are relative to the start of the cap list in config space, and cap_next is an
        // absolute config-space byte offset. Because NOTIFY now occupies 20 bytes (0x50..0x63), the
        // ISR cap starts at 0x64 and DEVICE at 0x74.
        let isr_at = 0x50 + 20; // 0x64
        let dev_at = isr_at + 16; // 0x74
                                  // Fix the NOTIFY cap's next pointer to isr_at.
        let notify_next_pos = 0x50 - 0x40 + 1; // index within caps of the notify cap_next byte
        caps[notify_next_pos] = isr_at as u8;
        caps.extend_from_slice(&cap(3, ISR_OFF as u32, 0x100, dev_at as u8));
        caps.extend_from_slice(&cap(4, DEVICE_CFG_OFF as u32, 0x100, 0x00));
        Some(caps)
    }

    fn gsi(&self) -> Option<u32> {
        Some(self.gsi)
    }
    fn interrupt_pin(&self) -> u8 {
        1
    } // INTA
    fn irq_actions(&mut self) -> (bool, bool) {
        let assert = self.irq_pending && !self.deassert;
        let deassert = std::mem::take(&mut self.deassert);
        if deassert {
            self.irq_pending = false;
        }
        (assert, deassert)
    }
}

impl VirtioPciBlk {
    fn u16_at(data: &[u8]) -> u16 {
        u16::from_le_bytes([data[0], *data.get(1).unwrap_or(&0)])
    }
    fn u32_at(data: &[u8]) -> u32 {
        u32::from_le_bytes([
            data[0],
            *data.get(1).unwrap_or(&0),
            *data.get(2).unwrap_or(&0),
            *data.get(3).unwrap_or(&0),
        ])
    }

    fn read_common(&self, off: u64, data: &mut [u8]) {
        // struct virtio_pci_common_cfg, REAL byte offsets (linux/virtio_pci.h): msix_config@0x10(u16),
        // num_queues@0x12(u16), device_status@0x14(u8), config_generation@0x15(u8),
        // queue_select@0x16(u16), queue_size@0x18(u16), queue_msix_vector@0x1a, queue_enable@0x1c,
        // queue_notify_off@0x1e, queue_desc@0x20(u64), queue_driver@0x28(u64), queue_device@0x30(u64).
        // Build a full image so every field lands at its true offset (the old 4-byte-per-register
        // assumption put num_queues at 0x10, so a driver reading 0x12 saw 0 queues and could not set up
        // virtqueues).
        let mut img = [0u8; 0x40];
        img[0x00..0x04].copy_from_slice(&self.device_feature_select.to_le_bytes());
        img[0x04..0x08].copy_from_slice(&self.device_features().to_le_bytes());
        img[0x08..0x0c].copy_from_slice(&self.guest_feature_select.to_le_bytes());
        let df = if self.guest_feature_select == 0 {
            (self.driver_features & 0xffff_ffff) as u32
        } else {
            (self.driver_features >> 32) as u32
        };
        img[0x0c..0x10].copy_from_slice(&df.to_le_bytes());
        // msix_config@0x10 = 0 (no MSI-X); num_queues@0x12 = 1.
        img[0x12..0x14].copy_from_slice(&1u16.to_le_bytes());
        img[0x14] = self.device_status;
        img[0x15] = self.config_generation as u8;
        // queue_select@0x16 = 0 (single queue)
        // queue_size@0x18: before the driver programs it (num == 0) report the device's max queue size,
        // exactly like the gpu transport. MEASURED: returning 0 here made virtio_blk's find_vqs read a
        // zero-size queue and fail probe with -ENOENT ("probe of virtio2 failed with error -2").
        let qsize = if self.queue.num == 0 {
            QUEUE_MAX
        } else {
            self.queue.num as u16
        };
        img[0x18..0x1a].copy_from_slice(&qsize.to_le_bytes());
        img[0x1c..0x1e].copy_from_slice(&(self.queue.ready as u16).to_le_bytes());
        img[0x1e..0x20].copy_from_slice(&self.queue.notify_off.to_le_bytes());
        img[0x20..0x28].copy_from_slice(&self.queue.desc.to_le_bytes());
        img[0x28..0x30].copy_from_slice(&self.queue.avail.to_le_bytes());
        img[0x30..0x38].copy_from_slice(&self.queue.used.to_le_bytes());
        let o = off as usize;
        for (k, b) in data.iter_mut().enumerate() {
            *b = img.get(o + k).copied().unwrap_or(0);
        }
    }

    fn write_common(&mut self, off: u64, data: &[u8]) {
        match off as usize {
            0x00 => self.device_feature_select = Self::u32_at(data),
            0x08 => self.guest_feature_select = Self::u32_at(data),
            0x0c => {
                if self.guest_feature_select == 0 {
                    self.driver_features =
                        (self.driver_features & !0xffff_ffff) | Self::u32_at(data) as u64;
                } else {
                    self.driver_features =
                        (self.driver_features & 0xffff_ffff) | ((Self::u32_at(data) as u64) << 32);
                }
            }
            0x14 => {
                if !data.is_empty() {
                    self.device_status = data[0];
                    if self.device_status == 0 {
                        self.queue = Queue {
                            notify_off: 0,
                            ..Default::default()
                        };
                    }
                }
            }
            0x16 => { /* queue_select: only queue 0 exists */ }
            0x18 => self.queue.num = Self::u16_at(data).min(QUEUE_MAX),
            0x1c => {
                let en = Self::u16_at(data) != 0;
                if en {
                    self.queue.ready = true;
                } else {
                    self.queue = Queue {
                        notify_off: 0,
                        ..Default::default()
                    };
                }
            }
            0x20 => self.queue.desc = (self.queue.desc & !0xFFFFFFFF) | Self::u32_at(data) as u64,
            0x24 => {
                self.queue.desc =
                    (self.queue.desc & 0xFFFFFFFF) | ((Self::u32_at(data) as u64) << 32)
            }
            0x28 => self.queue.avail = (self.queue.avail & !0xFFFFFFFF) | Self::u32_at(data) as u64,
            0x2c => {
                self.queue.avail =
                    (self.queue.avail & 0xFFFFFFFF) | ((Self::u32_at(data) as u64) << 32)
            }
            0x30 => self.queue.used = (self.queue.used & !0xFFFFFFFF) | Self::u32_at(data) as u64,
            0x34 => {
                self.queue.used =
                    (self.queue.used & 0xFFFFFFFF) | ((Self::u32_at(data) as u64) << 32)
            }
            _ => {}
        }
    }

    fn read_desc(&self, mem: &GuestMem, idx: u16) -> Desc {
        let base = self.queue.desc + (idx as u64) * 16;
        let mut b = [0u8; 16];
        mem.read_slice(&mut b, GuestAddress(base)).ok();
        Desc {
            addr: virtio_ring::le_u64(&b, 0).unwrap_or(0),
            len: virtio_ring::le_u32(&b, 8).unwrap_or(0),
            flags: virtio_ring::le_u16(&b, 12).unwrap_or(0),
            next: virtio_ring::le_u16(&b, 14).unwrap_or(0),
        }
    }

    fn collect_chain(&self, mem: &GuestMem, head: u16) -> Vec<Desc> {
        let mut chain = Vec::new();
        let mut idx = head;
        let mut guard = 0;
        loop {
            guard += 1;
            if guard > 512 {
                break;
            }
            let d = self.read_desc(mem, idx);
            if d.flags & VIRTQ_DESC_F_INDIRECT != 0 {
                let count = (d.len / 16) as u16;
                for i in 0..count {
                    if chain.len() >= 512 {
                        break;
                    }
                    let mut b = [0u8; 16];
                    if mem
                        .read_slice(&mut b, GuestAddress(d.addr + (i as u64) * 16))
                        .is_err()
                    {
                        break;
                    }
                    chain.push(Desc {
                        addr: virtio_ring::le_u64(&b, 0).unwrap_or(0),
                        len: virtio_ring::le_u32(&b, 8).unwrap_or(0),
                        flags: virtio_ring::le_u16(&b, 12).unwrap_or(0),
                        next: virtio_ring::le_u16(&b, 14).unwrap_or(0),
                    });
                }
                break;
            }
            chain.push(d);
            if d.flags & VIRTQ_DESC_F_NEXT == 0 {
                break;
            }
            idx = d.next;
        }
        chain
    }

    fn process(&mut self, mem: &GuestMem) {
        let q = self.queue;
        if !q.ready || q.num == 0 {
            return;
        }
        let mut idx_b = [0u8; 2];
        mem.read_slice(&mut idx_b, GuestAddress(q.avail + 2)).ok();
        let avail_idx = u16::from_le_bytes(idx_b);
        while self.queue.last_avail != avail_idx {
            let slot = (self.queue.last_avail % q.num) as u64;
            let mut hb = [0u8; 2];
            mem.read_slice(&mut hb, GuestAddress(q.avail + 4 + slot * 2))
                .ok();
            let head = u16::from_le_bytes(hb);
            let written = self.handle_chain(mem, head);
            let mut uidx_b = [0u8; 2];
            mem.read_slice(&mut uidx_b, GuestAddress(q.used + 2)).ok();
            let used_idx = u16::from_le_bytes(uidx_b);
            let entry = q.used + 4 + (used_idx as u64 % q.num as u64) * 8;
            let _ = mem.write_obj(head as u32, GuestAddress(entry));
            let _ = mem.write_obj(written, GuestAddress(entry + 4));
            let _ = mem.write_obj(used_idx.wrapping_add(1), GuestAddress(q.used + 2));
            self.queue.last_avail = self.queue.last_avail.wrapping_add(1);
        }
        self.isr |= 1;
        self.irq_pending = true;
        self.deassert = false;
    }

    fn handle_chain(&mut self, mem: &GuestMem, head: u16) -> u32 {
        let chain = self.collect_chain(mem, head);
        if chain.len() < 2 {
            return 0;
        }
        let mut hdr = [0u8; 16];
        mem.read_slice(&mut hdr, GuestAddress(chain[0].addr)).ok();
        let Some(req_type) = virtio_ring::le_u32(&hdr, 0) else {
            return 0;
        };
        let Some(sector) = virtio_ring::le_u64(&hdr, 8) else {
            return 0;
        };
        let Some(status_desc) = chain.last().copied() else {
            return 0;
        };
        let data_descs = &chain[1..chain.len() - 1];
        let mut status: u8 = 0;
        match req_type {
            VIRTIO_BLK_T_IN => {
                let mut off = sector * SECTOR;
                for d in data_descs {
                    let mut buf = vec![0u8; d.len as usize];
                    if self.disk.read_exact_at(&mut buf, off).is_err() {
                        status = 1;
                        break;
                    }
                    let _ = mem.write_slice(&buf, GuestAddress(d.addr));
                    off += d.len as u64;
                }
            }
            VIRTIO_BLK_T_OUT => {
                let mut off = sector * SECTOR;
                for d in data_descs {
                    let mut buf = vec![0u8; d.len as usize];
                    let _ = mem.read_slice(&mut buf, GuestAddress(d.addr));
                    if self.disk.write_all_at(&buf, off).is_err() {
                        status = 1;
                        break;
                    }
                    off += d.len as u64;
                }
            }
            VIRTIO_BLK_T_FLUSH => {
                let _ = self.disk.sync_data();
            }
            VIRTIO_BLK_T_DISCARD => {
                use std::os::unix::io::AsRawFd;
                for d in data_descs {
                    let n = (d.len / 16) as usize;
                    for i in 0..n {
                        let mut rec = [0u8; 16];
                        if mem
                            .read_slice(&mut rec, GuestAddress(d.addr + (i as u64) * 16))
                            .is_err()
                        {
                            break;
                        }
                        let Some(sec) = virtio_ring::le_u64(&rec, 0) else {
                            break;
                        };
                        let Some(num) = virtio_ring::le_u32(&rec, 8) else {
                            break;
                        };
                        let fd = self.disk.as_raw_fd();
                        // SAFETY: `fd` is a valid open disk fd; fallocate takes no user pointer; best-effort result ignored.
                        let _ = unsafe {
                            libc::fallocate(
                                fd,
                                0x03,
                                (sec * SECTOR) as i64,
                                (num as u64 * SECTOR) as i64,
                            )
                        };
                    }
                }
            }
            _ => status = 2,
        }
        if status_desc.flags & VIRTQ_DESC_F_WRITE != 0 {
            let _ = mem.write_obj(status, GuestAddress(status_desc.addr));
        }
        if req_type == VIRTIO_BLK_T_IN {
            data_descs.iter().map(|d| d.len).sum::<u32>() + 1
        } else {
            1
        }
    }
}
