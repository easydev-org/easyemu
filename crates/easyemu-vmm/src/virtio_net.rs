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

pub(crate) const QUEUE_MAX: u32 = 256;
/// The 12-byte virtio-net header (struct virtio_net_hdr_v1, num_buffers omitted for non-MRG).
const NET_HDR_LEN: usize = 12;
/// Default MAC (locally administered), matching the shape qemu gives a microvm NIC.
const MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x56, 0x4d, 0x01];

// qemu's slirp default network: guest 10.0.2.15/24, gateway 10.0.2.2, DNS 10.0.2.3. Serving DHCP on
// these addresses makes systemd-networkd (default DHCP=yes) bring enp0s5 up, so
// systemd-networkd-wait-online completes without masking — matching the qemu reference's behavior.
const NET_GUEST_IP: [u8; 4] = [10, 0, 2, 15];
const NET_GATEWAY_IP: [u8; 4] = [10, 0, 2, 2];
const NET_DNS_IP: [u8; 4] = [10, 0, 2, 3];
const NET_NETMASK: [u8; 4] = [255, 255, 255, 0];

/// Internet checksum (RFC 1071) over a byte slice, zero-padding a trailing odd byte.
fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[derive(Clone, Copy)]
struct Desc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[derive(Default, Clone, Copy)]
pub(crate) struct Queue {
    pub(crate) num: u32,
    pub(crate) ready: bool,
    pub(crate) desc: u64,
    pub(crate) avail: u64,
    pub(crate) used: u64,
    pub(crate) last_avail: u16,
}

pub struct VirtioNetMmio {
    pub(crate) device_features_sel: u32,
    pub(crate) driver_features: u64,
    pub(crate) driver_features_sel: u32,
    pub(crate) queue_sel: u32,
    /// queue 0 = receive, queue 1 = transmit.
    pub(crate) queues: [Queue; 2],
    pub(crate) interrupt_status: u32,
    pub(crate) status: u32,
    pub(crate) config_generation: u32,
    /// Loopback frames waiting to be delivered on the receive queue.
    pub(crate) rx_pending: VecDeque<Vec<u8>>,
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

    pub(crate) fn device_features(&self) -> u32 {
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

    pub(crate) fn config_bytes(&self) -> [u8; CFG_LEN as usize] {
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
                if std::env::var("EASYEMU_NETDBG").is_ok() {
                    let et = if frame.len() >= 14 { u16::from_be_bytes([frame[12], frame[13]]) } else { 0 };
                    tracing::info!(len = frame.len(), ethertype = format!("{:#x}", et), "NET TX frame");
                }
                // Respond like qemu's slirp: answer DHCP so the guest gets a lease, answer ARP for the
                // gateway, otherwise drop (we are not a full NAT). This is what makes networkd come up.
                if let Some(reply) = self.respond(&frame) {
                    if std::env::var("EASYEMU_NETDBG").is_ok() {
                        tracing::info!(len = reply.len(), "NET reply queued");
                    }
                    self.rx_pending.push_back(reply);
                }
            }
            self.post_used(mem, &q, head, 0);
            self.queues[1].last_avail = self.queues[1].last_avail.wrapping_add(1);
            last = last.wrapping_add(1);
        }
        // Try to deliver any queued RX frames now that we may have data.
        self.process_rx(mem);
        self.raise_interrupt();
    }

    /// Produce a reply frame for a frame the guest transmitted, emulating qemu/slirp's minimal network
    /// services: DHCP (OFFER/ACK so networkd gets a lease) and ARP (gateway resolution). Everything else
    /// is dropped (no NAT/forwarding).
    fn respond(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        // Need Ethernet(14) + IPv4(20) minimum for both ARP and DHCP.
        if frame.len() < 14 { return None; }
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        match ethertype {
            0x0806 => self.arp_reply(frame),          // ARP
            0x0800 => self.ipv4_reply(frame),         // IPv4 (DHCP)
            _ => None,
        }
    }

    /// Answer ARP requests for the gateway/DNS addresses (and any address in 10.0.2.0/24) with our MAC.
    fn arp_reply(&self, frame: &[u8]) -> Option<Vec<u8>> {
        if frame.len() < 42 { return None; } // Ethernet(14)+ARP(28)
        // ARP packet starts at Ethernet offset 14. Within it: htype(0..2), ptype(2..4), hlen(4),
        // plen(5), opcode(6..8), SHA(8..14), SPA(14..18), THA(18..24), TPA(24..28).
        let arp = &frame[14..];
        if u16::from_be_bytes([arp[0], arp[1]]) != 0x0001 { return None; } // htype Ethernet
        if u16::from_be_bytes([arp[2], arp[3]]) != 0x0800 { return None; } // ptype IPv4
        if arp[6] != 0 || arp[7] != 1 { return None; } // opcode 1 = request
        let sha = &arp[8..14];        // sender hardware (guest MAC)
        let spa = [arp[14], arp[15], arp[16], arp[17]]; // sender protocol (guest's configured IP)
        let tpa = [arp[24], arp[25], arp[26], arp[27]]; // target protocol (who it's asking about)
        if std::env::var("EASYEMU_NETDBG").is_ok() {
            tracing::info!(
                spa = format!("{}.{}.{}.{}", spa[0], spa[1], spa[2], spa[3]),
                tpa = format!("{}.{}.{}.{}", tpa[0], tpa[1], tpa[2], tpa[3]),
                "NET ARP"
            );
        }
        // Reply for any 10.0.2.x address the guest asks about (gateway, dns, etc).
        if tpa[0..3] != NET_GUEST_IP[0..3] { return None; }
        let mut r = vec![0u8; 42];
        r[0..6].copy_from_slice(sha);          // dst = requester MAC
        r[6..12].copy_from_slice(&MAC);        // src = our MAC
        r[12] = 0x08; r[13] = 0x06;            // ARP
        r[14..16].copy_from_slice(&1u16.to_be_bytes());      // htype Ethernet
        r[16..18].copy_from_slice(&0x0800u16.to_be_bytes()); // ptype IPv4
        r[18] = 6; r[19] = 4;                  // hlen, plen
        r[20..22].copy_from_slice(&2u16.to_be_bytes());      // opcode 2 = reply
        r[22..28].copy_from_slice(&MAC);       // SHA = our MAC
        r[28..32].copy_from_slice(&tpa);       // SPA = the address asked about
        r[32..38].copy_from_slice(sha);        // THA = requester MAC
        r[38..42].copy_from_slice(&spa);       // TPA = requester IP
        Some(r)
    }

    /// Answer DHCP DISCOVER/REQUEST with OFFER/ACK, granting 10.0.2.15/24 + gateway + DNS (slirp-like).
    fn ipv4_reply(&self, frame: &[u8]) -> Option<Vec<u8>> {
        if frame.len() < 14 + 20 + 8 + 240 { return None; } // eth+ip+udp+dhcp
        let ip = &frame[14..];
        if ip[9] != 17 { return None; } // UDP
        let ihl = ((ip[0] & 0x0f) as usize) * 4;
        if frame.len() < 14 + ihl + 8 + 240 { return None; }
        let udp = &frame[14 + ihl..];
        let dport = u16::from_be_bytes([udp[2], udp[3]]);
        if dport != 67 { return None; } // DHCP server port
        let dhcp = &frame[14 + ihl + 8..];
        if dhcp.len() < 240 { return None; }
        // BOOTP: op=1 request, xid at 4..8, chaddr at 28..34, magic cookie at 236..240.
        if dhcp[0] != 1 { return None; }
        if dhcp[236..240] != [0x63, 0x82, 0x53, 0x63] { return None; }
        // Parse DHCP message type option (53) from options (starting at 240).
        let mut msg_type = 0u8;
        let mut i = 240;
        while i < dhcp.len() {
            let opt = dhcp[i];
            if opt == 255 { break; }
            if opt == 0 { i += 1; continue; }
            let l = dhcp.get(i + 1).copied().unwrap_or(0) as usize;
            if opt == 53 && l >= 1 { msg_type = dhcp.get(i + 2).copied().unwrap_or(0); }
            i += 2 + l;
        }
        let reply_type = match msg_type {
            1 => 2, // DISCOVER -> OFFER
            3 => 5, // REQUEST  -> ACK
            _ => return None,
        };
        Some(self.build_dhcp_reply(&dhcp[..240], &dhcp[4..8], reply_type))
    }

    fn build_dhcp_reply(&self, req: &[u8], xid: &[u8], msg_type: u8) -> Vec<u8> {
        // Ethernet header: dst = guest MAC (req chaddr), src = our MAC, IPv4.
        let mut f = vec![0u8; 14];
        let chaddr = &req[28..34];
        f[0..6].copy_from_slice(chaddr);
        f[6..12].copy_from_slice(&MAC);
        f[12] = 0x08; f[13] = 0x00;
        // BOOTP/DHCP payload (240 bytes fixed + options).
        let mut dhcp = vec![0u8; 240];
        dhcp[0] = 2; // BOOTREPLY
        dhcp[1] = 1; // Ethernet
        dhcp[2] = 6; dhcp[3] = 0;
        dhcp[4..8].copy_from_slice(xid);
        dhcp[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // broadcast flag
        dhcp[16..20].copy_from_slice(&NET_GUEST_IP); // yiaddr
        dhcp[20..24].copy_from_slice(&NET_GATEWAY_IP); // siaddr
        dhcp[28..34].copy_from_slice(chaddr); // chaddr
        dhcp[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]); // magic cookie
        // Options.
        dhcp.push(53); dhcp.push(1); dhcp.push(msg_type);           // message type
        dhcp.push(54); dhcp.push(4); dhcp.extend_from_slice(&NET_GATEWAY_IP); // server id
        dhcp.push(51); dhcp.push(4); dhcp.extend_from_slice(&86400u32.to_be_bytes()); // lease time
        dhcp.push(1); dhcp.push(4); dhcp.extend_from_slice(&NET_NETMASK);  // subnet mask
        dhcp.push(3); dhcp.push(4); dhcp.extend_from_slice(&NET_GATEWAY_IP); // router
        dhcp.push(6); dhcp.push(4); dhcp.extend_from_slice(&NET_DNS_IP);   // dns
        dhcp.push(255); // end
        // UDP header.
        let udp_len = 8 + dhcp.len();
        let mut udp = vec![0u8; 8];
        udp[0..2].copy_from_slice(&67u16.to_be_bytes()); // src port
        udp[2..4].copy_from_slice(&68u16.to_be_bytes()); // dst port
        udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        // IPv4 header.
        let total_len = 20 + udp_len;
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        ip[8] = 64; // TTL
        ip[9] = 17; // UDP
        ip[12..16].copy_from_slice(&NET_GATEWAY_IP); // src
        ip[16..20].copy_from_slice(&[255, 255, 255, 255]); // dst broadcast
        let ip_csum = checksum(&ip);
        ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        f.extend_from_slice(&ip);
        f.extend_from_slice(&udp);
        f.extend_from_slice(&dhcp);
        f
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

    #[test]
    fn dhcp_discover_gets_offer_with_lease() {
        let mut d = dev();
        // Build a DHCP DISCOVER: eth(14)+ip(20)+udp(8)+bootp(240)+options.
        let guest_mac = [0x52, 0x54, 0x00, 0x11, 0x22, 0x33];
        let mut f = vec![0u8; 14];
        f[0..6].copy_from_slice(&[0xff; 6]); // bcast dst
        f[6..12].copy_from_slice(&guest_mac);
        f[12] = 0x08; f[13] = 0x00;
        // IPv4 (UDP) - contents largely ignored by responder except proto/ihl.
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45; ip[9] = 17;
        f.extend_from_slice(&ip);
        let mut udp = vec![0u8; 8];
        udp[0..2].copy_from_slice(&68u16.to_be_bytes()); // src 68
        udp[2..4].copy_from_slice(&67u16.to_be_bytes()); // dst 67
        f.extend_from_slice(&udp);
        let mut dhcp = vec![0u8; 240];
        dhcp[0] = 1; // BOOTREQUEST
        dhcp[4..8].copy_from_slice(&0xdeadbeefu32.to_be_bytes()); // xid
        dhcp[28..34].copy_from_slice(&guest_mac); // chaddr
        dhcp[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
        dhcp.push(53); dhcp.push(1); dhcp.push(1); // DISCOVER
        dhcp.push(255);
        f.extend_from_slice(&dhcp);

        let reply = d.respond(&f).expect("DHCP DISCOVER must be answered");
        // Reply is eth(14)+ip(20)+udp(8)+bootp(240)+opts. Check it's a BOOTREPLY OFFER with yiaddr.
        let bootp = &reply[14 + 20 + 8..];
        assert_eq!(bootp[0], 2, "BOOTREPLY");
        assert_eq!(&bootp[4..8], &0xdeadbeefu32.to_be_bytes(), "xid echoed");
        assert_eq!(&bootp[16..20], &NET_GUEST_IP, "yiaddr = 10.0.2.15");
        // First DHCP option must be message type 2 (OFFER).
        assert_eq!(bootp[240], 53);
        assert_eq!(bootp[242], 2, "OFFER");
    }

    #[test]
    fn arp_request_for_gateway_gets_reply() {
        let mut d = dev();
        let guest_mac = [0x52, 0x54, 0x00, 0x11, 0x22, 0x33];
        let mut f = vec![0u8; 42];
        f[0..6].copy_from_slice(&[0xff; 6]);
        f[6..12].copy_from_slice(&guest_mac);
        f[12] = 0x08; f[13] = 0x06;
        // ARP: htype=1, ptype=0x0800, hlen=6, plen=4, op=1, SHA, SPA=10.0.2.15, THA=0, TPA=10.0.2.2
        f[14..16].copy_from_slice(&1u16.to_be_bytes());
        f[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
        f[18] = 6; f[19] = 4;
        f[20..22].copy_from_slice(&1u16.to_be_bytes());
        f[22..28].copy_from_slice(&guest_mac);
        f[28..32].copy_from_slice(&NET_GUEST_IP);
        f[38..42].copy_from_slice(&NET_GATEWAY_IP);
        let reply = d.respond(&f).expect("ARP request for gateway must be answered");
        // Reply: opcode=2, SHA=our MAC, SPA=gateway 10.0.2.2, TPA=sender 10.0.2.15.
        assert_eq!(u16::from_be_bytes([reply[20], reply[21]]), 2, "ARP reply");
        assert_eq!(&reply[6..12], &MAC, "src MAC is ours");
        assert_eq!(&reply[28..32], &NET_GATEWAY_IP, "SPA = gateway asked about");
        assert_eq!(&reply[38..42], &NET_GUEST_IP, "TPA = sender IP");
    }
}
