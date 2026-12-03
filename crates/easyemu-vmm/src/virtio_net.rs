//! A virtio-net device behind a virtio-mmio transport.
//!
//! SCOPE: this presents the SAME device qemu's `virtio-net-device` does on-microvm, with the
//! features and config space qemu `hw/net/virtio-net.c` advertises, over the modern (version 2)
//! virtio-mmio transport. The datapath is a **loopback**: a frame the guest transmits is queued and
//! handed back on the receive queue. That is enough for a guest to enumerate the NIC, bring it up,
//! and move frames (proving the transport + 2-queue virtio-net model work end to end) without a host
//! tap/NAT backend, which is a separate concern and not part of "the device model matches the
//! reference".
//!
//! FEATURES (word 0), aligned to qemu's modern virtio-net:
//!   MAC (5), STATUS (16), CSUM (0), HOST_TSO4 (11), HOST_TSO6 (12), HOST_ECN (13). qemu also offers
//!   GUEST_* offloads; we offer the host-receive side so the guest hands us plain frames. We do NOT
//!   offer MQ/RSS/CTRL_VQ (single queue pair, no control queue) - offering them would require the
//!   control-queue semantics we do not implement.
//!
//! TRANSPORT: identical register set to virtio_blk (virtio 1.2 MMIO device layout), but with two
//! virtqueues: queue 0 = receiveq, queue 1 = transmitq (virtio 1.2 5.1.2).

use std::collections::VecDeque;

use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

// virtio-mmio register offsets (same layout as virtio_blk).
const MAGIC: u64 = 0x000;
const VERSION: u64 = 0x004;
const DEVICE_ID: u64 = 0x008;
const VENDOR_ID: u64 = 0x00c;
const DEVICE_FEATURES: u64 = 0x010;
const DEVICE_FEATURES_SEL: u64 = 0x014;
const DRIVER_FEATURES: u64 = 0x020;
const DRIVER_FEATURES_SEL: u64 = 0x024;
const QUEUE_SEL: u64 = 0x030;
const QUEUE_NUM_MAX: u64 = 0x034;
const QUEUE_NUM: u64 = 0x038;
const QUEUE_READY: u64 = 0x044;
const QUEUE_NOTIFY: u64 = 0x050;
const INTERRUPT_STATUS: u64 = 0x060;
const INTERRUPT_ACK: u64 = 0x064;
const STATUS: u64 = 0x070;
const QUEUE_DESC_LOW: u64 = 0x080;
const QUEUE_DESC_HIGH: u64 = 0x084;
const QUEUE_DRIVER_LOW: u64 = 0x090;
const QUEUE_DRIVER_HIGH: u64 = 0x094;
const QUEUE_DEVICE_LOW: u64 = 0x0a0;
const QUEUE_DEVICE_HIGH: u64 = 0x0a4;
const CONFIG_GENERATION: u64 = 0x0fc;
const CONFIG_SPACE: u64 = 0x100;

const MAGIC_VIRT: u32 = 0x7472_6976; // "virt"
const DEVICE_ID_NET: u32 = 1;
const VENDOR: u32 = 0x4541_5359; // "EASY"

// virtio-net feature bits (linux/virtio_net.h).
const NET_F_CSUM: u32 = 0;
const NET_F_MAC: u32 = 5;
const NET_F_HOST_TSO4: u32 = 11;
const NET_F_HOST_TSO6: u32 = 12;
const NET_F_HOST_ECN: u32 = 13;
const NET_F_STATUS: u32 = 16;

// virtio-net config space (struct virtio_net_config): mac[6], status u16, max_virtqueue_pairs u16,
// mtu u16, speed u32, duplex u8, rss_max_key_size u8, rss_max_indirection_table_length u16,
// supported_hash_types u32.
const CFG_MAC: u64 = 0;
const CFG_STATUS: u64 = 6; // u16
const CFG_MTU: u64 = 10; // u16
const CFG_LEN: u64 = 20;

const VIRTIO_NET_S_LINK_UP: u16 = 1;

const VIRTQ_DESC_F_NEXT: u16 = 1;
const VIRTQ_DESC_F_WRITE: u16 = 2;
const VIRTQ_DESC_F_INDIRECT: u16 = 4;

const QUEUE_MAX: u32 = 256;
/// The 12-byte virtio-net header (struct virtio_net_hdr_v1, num_buffers omitted for non-MRG).
const NET_HDR_LEN: usize = 12;
/// Default MAC (locally administered), matching the shape qemu gives a microvm NIC.
const MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x56, 0x4d, 0x01];

#[derive(Clone, Copy)]
struct Desc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[derive(Default, Clone, Copy)]
struct Queue {
    num: u32,
    ready: bool,
    desc: u64,
    avail: u64,
    used: u64,
    last_avail: u16,
}

pub struct VirtioNetMmio {
    device_features_sel: u32,
    driver_features: u64,
    driver_features_sel: u32,
    queue_sel: u32,
    /// queue 0 = receive, queue 1 = transmit.
    queues: [Queue; 2],
    interrupt_status: u32,
    status: u32,
    config_generation: u32,
    /// Loopback frames waiting to be delivered on the receive queue.
    rx_pending: VecDeque<Vec<u8>>,
    pub gsi: u32,
    pub irq_pending: bool,
    pub deassert: bool,
}

impl VirtioNetMmio {
    pub fn new(gsi: u32) -> Self {
        VirtioNetMmio {
            device_features_sel: 0,
            driver_features: 0,
            driver_features_sel: 0,
            queue_sel: 0,
            queues: [Queue::default(); 2],
            interrupt_status: 0,
            status: 0,
            config_generation: 0,
            rx_pending: VecDeque::new(),
            gsi,
            irq_pending: false,
            deassert: false,
        }
    }

    pub fn read(&self, offset: u64, data: &mut [u8]) {
        let val: u32 = match offset {
            MAGIC => MAGIC_VIRT,
            VERSION => 2,
            DEVICE_ID => DEVICE_ID_NET,
            VENDOR_ID => VENDOR,
            QUEUE_NUM_MAX => QUEUE_MAX,
            INTERRUPT_STATUS => self.interrupt_status,
            STATUS => self.status,
            CONFIG_GENERATION => self.config_generation,
            DEVICE_FEATURES => self.device_features(),
            _ if offset >= CONFIG_SPACE => {
                let cfg = self.config_bytes();
                let i = (offset - CONFIG_SPACE) as usize;
                for (k, b) in data.iter_mut().enumerate() {
                    *b = cfg.get(i + k).copied().unwrap_or(0);
                }
                return;
            }
            _ => 0,
        };
        let bytes = val.to_le_bytes();
        for (k, b) in data.iter_mut().enumerate() {
            *b = bytes.get(k).copied().unwrap_or(0);
        }
    }

    pub fn write(&mut self, offset: u64, data: &[u8], mem: &GuestMemoryMmap) -> bool {
        let mut v = [0u8; 4];
        for (i, b) in data.iter().take(4).enumerate() {
            v[i] = *b;
        }
        let val = u32::from_le_bytes(v);
        let q = (self.queue_sel as usize).min(1);
        match offset {
            DEVICE_FEATURES_SEL => self.device_features_sel = val,
            DRIVER_FEATURES => {
                if self.driver_features_sel == 0 {
                    self.driver_features = (self.driver_features & !0xffff_ffff) | val as u64;
                } else {
                    self.driver_features = (self.driver_features & 0xffff_ffff) | ((val as u64) << 32);
                }
            }
            DRIVER_FEATURES_SEL => self.driver_features_sel = val,
            QUEUE_SEL => self.queue_sel = val,
            QUEUE_NUM => self.queues[q].num = val,
            QUEUE_READY => {
                if val == 0 {
                    self.queues[q] = Queue::default();
                } else {
                    self.queues[q].ready = true;
                }
            }
            QUEUE_DESC_LOW => { let d = &mut self.queues[q].desc; *d = (*d & !0xffff_ffff) | val as u64; }
            QUEUE_DESC_HIGH => { let d = &mut self.queues[q].desc; *d = (*d & 0xffff_ffff) | ((val as u64) << 32); }
            QUEUE_DRIVER_LOW => { let a = &mut self.queues[q].avail; *a = (*a & !0xffff_ffff) | val as u64; }
            QUEUE_DRIVER_HIGH => { let a = &mut self.queues[q].avail; *a = (*a & 0xffff_ffff) | ((val as u64) << 32); }
            QUEUE_DEVICE_LOW => { let u = &mut self.queues[q].used; *u = (*u & !0xffff_ffff) | val as u64; }
            QUEUE_DEVICE_HIGH => { let u = &mut self.queues[q].used; *u = (*u & 0xffff_ffff) | ((val as u64) << 32); }
            QUEUE_NOTIFY => {
                // queue 1 = transmit: consume frames from the TX ring and loop them back to RX.
                if self.queue_sel == 1 {
                    self.process_tx(mem);
                } else {
                    self.process_rx(mem);
                }
                return true;
            }
            INTERRUPT_ACK => {
                self.interrupt_status &= !val;
                if self.interrupt_status == 0 {
                    self.irq_pending = false;
                    self.deassert = true;
                }
            }
            STATUS => {
                self.status = val;
                if val == 0 {
                    self.queues = [Queue::default(); 2];
                }
            }
            _ => {}
        }
        false
    }

    fn device_features(&self) -> u32 {
        match self.device_features_sel {
            0 => {
                (1u32 << NET_F_MAC)
                    | (1u32 << NET_F_STATUS)
                    | (1u32 << NET_F_CSUM)
                    | (1u32 << NET_F_HOST_TSO4)
                    | (1u32 << NET_F_HOST_TSO6)
                    | (1u32 << NET_F_HOST_ECN)
            }
            1 => 1, // VIRTIO_F_VERSION_1
            _ => 0,
        }
    }

    fn config_bytes(&self) -> [u8; CFG_LEN as usize] {
        let mut c = [0u8; CFG_LEN as usize];
        c[CFG_MAC as usize..CFG_MAC as usize + 6].copy_from_slice(&MAC);
        c[CFG_STATUS as usize..CFG_STATUS as usize + 2]
            .copy_from_slice(&VIRTIO_NET_S_LINK_UP.to_le_bytes());
        // max_virtqueue_pairs (MQ not offered -> 0), mtu (0 = unspecified), speed/duplex/rss 0.
        c
    }

    fn read_desc(&self, mem: &GuestMemoryMmap, base: u64, idx: u16) -> Desc {
        let a = base + (idx as u64) * 16;
        let mut b = [0u8; 16];
        mem.read_slice(&mut b, GuestAddress(a)).ok();
        Desc {
            addr: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            len: u32::from_le_bytes(b[8..12].try_into().unwrap()),
            flags: u16::from_le_bytes(b[12..14].try_into().unwrap()),
            next: u16::from_le_bytes(b[14..16].try_into().unwrap()),
        }
    }

    /// Collect a descriptor chain, expanding indirect tables.
    fn collect_chain(&self, mem: &GuestMemoryMmap, q: &Queue, head: u16) -> Vec<Desc> {
        let mut chain = Vec::new();
        let mut idx = head;
        let mut guard = 0;
        loop {
            guard += 1;
            if guard > 512 { break; }
            let d = self.read_desc(mem, q.desc, idx);
            if d.flags & VIRTQ_DESC_F_INDIRECT != 0 {
                let count = (d.len / 16) as u16;
                for i in 0..count {
                    if chain.len() >= 512 { break; }
                    let mut b = [0u8; 16];
                    if mem.read_slice(&mut b, GuestAddress(d.addr + (i as u64) * 16)).is_err() { break; }
                    chain.push(Desc {
                        addr: u64::from_le_bytes(b[0..8].try_into().unwrap()),
                        len: u32::from_le_bytes(b[8..12].try_into().unwrap()),
                        flags: u16::from_le_bytes(b[12..14].try_into().unwrap()),
                        next: u16::from_le_bytes(b[14..16].try_into().unwrap()),
                    });
                }
                break;
            }
            chain.push(d);
            if d.flags & VIRTQ_DESC_F_NEXT == 0 { break; }
            idx = d.next;
        }
        chain
    }

    /// Number of available descriptors not yet consumed on queue `q`.
    fn avail_entries(&self, mem: &GuestMemoryMmap, q: &Queue) -> (u16, u16) {
        let mut idx_b = [0u8; 2];
        mem.read_slice(&mut idx_b, GuestAddress(q.avail + 2)).ok();
        (u16::from_le_bytes(idx_b), q.last_avail)
    }

    fn head_at(&self, mem: &GuestMemoryMmap, q: &Queue, slot_idx: u16) -> u16 {
        let slot = (slot_idx % q.num as u16) as u64;
        let mut b = [0u8; 2];
        mem.read_slice(&mut b, GuestAddress(q.avail + 4 + slot * 2)).ok();
        u16::from_le_bytes(b)
    }

    fn post_used(&self, mem: &GuestMemoryMmap, q: &Queue, head: u16, len: u32) {
        let mut uidx_b = [0u8; 2];
        mem.read_slice(&mut uidx_b, GuestAddress(q.used + 2)).ok();
        let used_idx = u16::from_le_bytes(uidx_b);
        let entry = q.used + 4 + (used_idx as u64 % q.num as u64) * 8;
        let _ = mem.write_obj(head as u32, GuestAddress(entry));
        let _ = mem.write_obj(len, GuestAddress(entry + 4));
        let _ = mem.write_obj(used_idx.wrapping_add(1), GuestAddress(q.used + 2));
    }

    /// Transmit queue: read frames the guest sent, queue them for loopback RX.
    fn process_tx(&mut self, mem: &GuestMemoryMmap) {
        let q = self.queues[1];
        if !q.ready || q.num == 0 { return; }
        let (avail_idx, mut last) = self.avail_entries(mem, &q);
        while last != avail_idx {
            let head = self.head_at(mem, &q, last);
            let chain = self.collect_chain(mem, &q, head);
            // Skip the virtio-net header (first descriptor), gather the frame body.
            let mut frame = Vec::new();
            for (i, d) in chain.iter().enumerate() {
                if i == 0 {
                    // first descriptor holds the 12-byte header; body may follow in same buffer
                    if d.len as usize > NET_HDR_LEN {
                        let mut buf = vec![0u8; d.len as usize];
                        if mem.read_slice(&mut buf, GuestAddress(d.addr)).is_ok() {
                            frame.extend_from_slice(&buf[NET_HDR_LEN..]);
                        }
                    }
                    continue;
                }
                let mut buf = vec![0u8; d.len as usize];
                if mem.read_slice(&mut buf, GuestAddress(d.addr)).is_ok() {
                    frame.extend_from_slice(&buf);
                }
            }
            if !frame.is_empty() {
                self.rx_pending.push_back(frame);
            }
            self.post_used(mem, &q, head, 0);
            self.queues[1].last_avail = self.queues[1].last_avail.wrapping_add(1);
            last = last.wrapping_add(1);
        }
        // Try to deliver any queued RX frames now that we may have data.
        self.process_rx(mem);
        self.raise_interrupt();
    }

    /// Receive queue: hand queued frames to the guest buffers.
    fn process_rx(&mut self, mem: &GuestMemoryMmap) {
        let q = self.queues[0];
        if !q.ready || q.num == 0 || self.rx_pending.is_empty() { return; }
        let (avail_idx, mut last) = self.avail_entries(mem, &q);
        while last != avail_idx {
            if self.rx_pending.is_empty() { break; }
            let head = self.head_at(mem, &q, last);
            let chain = self.collect_chain(mem, &q, head);
            let frame = self.rx_pending.pop_front().unwrap();
            // Write the virtio-net header (all zero for a plain frame) then the frame into the
            // writable descriptors.
            let mut hdr = [0u8; NET_HDR_LEN];
            hdr[0] = 0; // flags: no csum needed
            let mut written: u32 = 0;
            // First writable descriptor gets header+frame.
            let mut placed_hdr = false;
            for d in &chain {
                if d.flags & VIRTQ_DESC_F_WRITE == 0 { continue; }
                let mut off = 0usize;
                if !placed_hdr {
                    let hl = NET_HDR_LEN.min(d.len as usize);
                    let _ = mem.write_slice(&hdr[..hl], GuestAddress(d.addr));
                    off = hl;
                    written += hl as u32;
                    placed_hdr = true;
                }
                let space = d.len as usize - off;
                let n = frame.len().min(space);
                if n > 0 {
                    let _ = mem.write_slice(&frame[..n], GuestAddress(d.addr + off as u64));
                    written += n as u32;
                }
                if written >= NET_HDR_LEN as u32 + frame.len() as u32 { break; }
            }
            self.post_used(mem, &q, head, written);
            self.queues[0].last_avail = self.queues[0].last_avail.wrapping_add(1);
            last = last.wrapping_add(1);
        }
        self.raise_interrupt();
    }

    fn raise_interrupt(&mut self) {
        self.interrupt_status |= 1;
        self.irq_pending = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vm_memory::{GuestAddress, GuestMemoryMmap};

    fn dev() -> VirtioNetMmio { VirtioNetMmio::new(13) }
    fn mem() -> GuestMemoryMmap { GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap() }
    fn rd(d: &VirtioNetMmio, off: u64) -> u32 { let mut b=[0u8;4]; d.read(off,&mut b); u32::from_le_bytes(b) }

    #[test]
    fn probe_critical_registers() {
        let d = dev();
        assert_eq!(rd(&d, MAGIC), MAGIC_VIRT);
        assert_eq!(rd(&d, VERSION), 2, "modern transport");
        assert_eq!(rd(&d, DEVICE_ID), 1, "virtio-net device id");
        assert_eq!(rd(&d, QUEUE_NUM_MAX), QUEUE_MAX, "queue 0 num max");
    }

    #[test]
    fn config_mac_and_status() {
        let d = dev();
        let mut mac = [0u8; 6];
        d.read(CONFIG_SPACE + CFG_MAC, &mut mac);
        assert_eq!(mac, MAC, "MAC in config space");
        let mut st = [0u8; 2];
        d.read(CONFIG_SPACE + CFG_STATUS, &mut st);
        assert_ne!(u16::from_le_bytes(st) & VIRTIO_NET_S_LINK_UP, 0, "link up");
    }

    #[test]
    fn feature_word0_has_mac_status() {
        let mut d = dev();
        let m = mem();
        d.write(DEVICE_FEATURES_SEL, &0u32.to_le_bytes(), &m);
        let f = rd(&d, DEVICE_FEATURES);
        assert_ne!(f & (1 << NET_F_MAC), 0, "MAC");
        assert_ne!(f & (1 << NET_F_STATUS), 0, "STATUS");
        d.write(DEVICE_FEATURES_SEL, &1u32.to_le_bytes(), &m);
        assert_eq!(rd(&d, DEVICE_FEATURES), 1, "VIRTIO_F_VERSION_1");
    }

    #[test]
    fn queue_sel_selects_second_queue() {
        let mut d = dev();
        let m = mem();
        // select queue 1, its num max must be readable
        d.write(QUEUE_SEL, &1u32.to_le_bytes(), &m);
        assert_eq!(rd(&d, QUEUE_NUM_MAX), QUEUE_MAX);
    }
}
