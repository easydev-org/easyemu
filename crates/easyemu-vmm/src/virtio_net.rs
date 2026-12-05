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

use crate::virtio_ring;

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

pub(crate) const QUEUE_MAX: u32 = virtio_ring::QUEUE_MAX as u32;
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

/// One virtqueue, backed by the shared `virtio_ring` adapter (rust-vmm `virtio-queue`).
pub(crate) type Queue = virtio_ring::Ring;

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
    /// Real host TAP backend (qemu `-netdev tap`). When `Some`, TX frames go out the tap and a reader
    /// thread feeds received frames into `rx_inbox`; when `None`, the device is the slirp-like loopback
    /// (DHCP/ARP answered in-process), which is what boots a guest with no host privileges.
    pub(super) tap: Option<super::tap::Tap>,
    /// Frames received from the tap by the reader thread, waiting for `process_rx` to hand them to the
    /// guest. Shared with the reader thread (Arc<Mutex>); when tap is None this stays empty.
    pub(super) rx_inbox: Option<std::sync::Arc<std::sync::Mutex<VecDeque<Vec<u8>>>>>,
    /// The NIC's MAC. Defaults to a fixed locally-administered address, but MUST be overridden per
    /// instance when many VMs share one host/network (otherwise ARP collides). Fed from
    /// `config.net.mac`. Used in the virtio-net config space and as the source MAC of slirp replies.
    mac: [u8; 6],
}

impl VirtioNetMmio {
    pub fn new(gsi: u32) -> Self {
        VirtioNetMmio {
            device_features_sel: 0,
            driver_features: 0,
            driver_features_sel: 0,
            queue_sel: 0,
            queues: [Queue::new(), Queue::new()],
            interrupt_status: 0,
            status: 0,
            config_generation: 0,
            rx_pending: VecDeque::new(),
            gsi,
            irq_pending: false,
            deassert: false,
            tap: None,
            rx_inbox: None,
            mac: MAC,
        }
    }

    /// Override the NIC MAC (from config). Call before the guest runs; harmless if changed later but the
    /// guest only reads it at probe time.
    pub fn set_mac(&mut self, mac: [u8; 6]) {
        self.mac = mac;
    }

    /// Attach a real TAP backend. TX frames are written to `tap`; a background reader thread (spawned
    /// by the caller with `spawn_tap_reader`) delivers received frames into `rx_inbox`. `mac` overrides
    /// the config-space MAC so the guest's NIC has the same address the host bridge/DHCP expects.
    pub fn attach_tap(&mut self, tap: super::tap::Tap) {
        self.tap = Some(tap);
        self.rx_inbox = Some(std::sync::Arc::new(std::sync::Mutex::new(VecDeque::new())));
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
                    self.driver_features =
                        (self.driver_features & 0xffff_ffff) | ((val as u64) << 32);
                }
            }
            DRIVER_FEATURES_SEL => self.driver_features_sel = val,
            QUEUE_SEL => self.queue_sel = val,
            QUEUE_NUM => self.queues[q].set_num(val),
            QUEUE_READY => {
                self.queues[q].set_ready(val != 0);
            }
            QUEUE_DESC_LOW => {
                let d = &mut self.queues[q].desc;
                *d = (*d & !0xffff_ffff) | val as u64;
            }
            QUEUE_DESC_HIGH => {
                let d = &mut self.queues[q].desc;
                *d = (*d & 0xffff_ffff) | ((val as u64) << 32);
            }
            QUEUE_DRIVER_LOW => {
                let a = &mut self.queues[q].avail;
                *a = (*a & !0xffff_ffff) | val as u64;
            }
            QUEUE_DRIVER_HIGH => {
                let a = &mut self.queues[q].avail;
                *a = (*a & 0xffff_ffff) | ((val as u64) << 32);
            }
            QUEUE_DEVICE_LOW => {
                let u = &mut self.queues[q].used;
                *u = (*u & !0xffff_ffff) | val as u64;
            }
            QUEUE_DEVICE_HIGH => {
                let u = &mut self.queues[q].used;
                *u = (*u & 0xffff_ffff) | ((val as u64) << 32);
            }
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
                    self.queues = [Queue::new(), Queue::new()];
                }
            }
            _ => {}
        }
        false
    }

    pub(crate) fn device_features(&self) -> u32 {
        match self.device_features_sel {
            0 => {
                let base = (1u32 << NET_F_MAC) | (1u32 << NET_F_STATUS);
                if self.tap.is_some() {
                    // REAL TAP, no IFF_VNET_HDR: the tap hands/takes plain Ethernet frames, so it cannot
                    // complete checksums/GSO for us. Advertise ONLY MAC+STATUS — the guest computes full
                    // TCP/UDP checksums itself and never sends GSO-sized frames, so the frames we write
                    // to the tap are already correct and the host accepts them. (Advertising CSUM/TSO
                    // here without TUNSETOFFLOAD made every TCP segment arrive with a bad checksum and
                    // be dropped — ARP/IPv6-ND still worked, which masked the cause.)
                    base
                } else {
                    // LOOPBACK (slirp-like): the in-process responder parses raw frames and never needs
                    // real checksums, and the guest with no real link benefits from the same features
                    // qemu's user-mode net advertises.
                    base | (1u32 << NET_F_CSUM)
                        | (1u32 << NET_F_HOST_TSO4)
                        | (1u32 << NET_F_HOST_TSO6)
                        | (1u32 << NET_F_HOST_ECN)
                }
            }
            1 => 1, // VIRTIO_F_VERSION_1
            _ => 0,
        }
    }

    pub(crate) fn config_bytes(&self) -> [u8; CFG_LEN as usize] {
        let mut c = [0u8; CFG_LEN as usize];
        c[CFG_MAC as usize..CFG_MAC as usize + 6].copy_from_slice(&self.mac);
        c[CFG_STATUS as usize..CFG_STATUS as usize + 2]
            .copy_from_slice(&VIRTIO_NET_S_LINK_UP.to_le_bytes());
        // max_virtqueue_pairs (MQ not offered -> 0), mtu (0 = unspecified), speed/duplex/rss 0.
        c
    }

    /// Transmit queue: read frames the guest sent, queue them for loopback RX.
    fn process_tx(&mut self, mem: &GuestMemoryMmap) {
        let mut ring = std::mem::take(&mut self.queues[1]);
        let _ = ring.drain(mem, |_head, chain| {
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
                crate::metrics::global()
                    .net_tx_frames
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if tracing::enabled!(tracing::Level::DEBUG) {
                    let et = if frame.len() >= 14 {
                        u16::from_be_bytes([frame[12], frame[13]])
                    } else {
                        0
                    };
                    tracing::debug!(
                        len = frame.len(),
                        ethertype = format!("{:#x}", et),
                        "NET TX frame"
                    );
                }
                if let Some(tap) = self.tap.as_ref() {
                    // REAL TAP: the host bridge is the wire. Send the frame out; the reader thread
                    // brings replies back. We do NOT synthesise DHCP/ARP here — a real DHCP server
                    // lives on the bridge, and answering in-process would fight it.
                    match tap.write_frame(&frame) {
                        Ok(true) => {}
                        Ok(false) => {
                            if tracing::enabled!(tracing::Level::DEBUG) {
                                tracing::debug!(len = frame.len(), "NET TX dropped (tap EAGAIN)");
                            }
                        }
                        Err(e) => tracing::warn!(err = %e, "NET tap write failed"),
                    }
                } else if let Some(reply) = self.respond(&frame) {
                    // LOOPBACK (no tap): answer DHCP/ARP in-process so a privileges-free guest still
                    // brings its interface up (slirp-like; no real connectivity).
                    if tracing::enabled!(tracing::Level::DEBUG) {
                        tracing::debug!(len = reply.len(), "NET reply queued");
                    }
                    self.rx_pending.push_back(reply);
                }
            }
            Some(0)
        });
        self.queues[1] = ring;
        // Try to deliver any queued RX frames now that we may have data.
        self.process_rx(mem);
        self.raise_interrupt();
    }

    /// Produce a reply frame for a frame the guest transmitted, emulating qemu/slirp's minimal network
    /// services: DHCP (OFFER/ACK so networkd gets a lease) and ARP (gateway resolution). Everything else
    /// is dropped (no NAT/forwarding).
    fn respond(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        // Need Ethernet(14) + IPv4(20) minimum for both ARP and DHCP.
        if frame.len() < 14 {
            return None;
        }
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        match ethertype {
            0x0806 => self.arp_reply(frame),  // ARP
            0x0800 => self.ipv4_reply(frame), // IPv4 (DHCP)
            _ => None,
        }
    }

    /// Answer ARP requests for the gateway/DNS addresses (and any address in 10.0.2.0/24) with our MAC.
    fn arp_reply(&self, frame: &[u8]) -> Option<Vec<u8>> {
        if frame.len() < 42 {
            return None;
        } // Ethernet(14)+ARP(28)
          // ARP packet starts at Ethernet offset 14. Within it: htype(0..2), ptype(2..4), hlen(4),
          // plen(5), opcode(6..8), SHA(8..14), SPA(14..18), THA(18..24), TPA(24..28).
        let arp = &frame[14..];
        if u16::from_be_bytes([arp[0], arp[1]]) != 0x0001 {
            return None;
        } // htype Ethernet
        if u16::from_be_bytes([arp[2], arp[3]]) != 0x0800 {
            return None;
        } // ptype IPv4
        if arp[6] != 0 || arp[7] != 1 {
            return None;
        } // opcode 1 = request
        let sha = &arp[8..14]; // sender hardware (guest MAC)
        let spa = [arp[14], arp[15], arp[16], arp[17]]; // sender protocol (guest's configured IP)
        let tpa = [arp[24], arp[25], arp[26], arp[27]]; // target protocol (who it's asking about)
        if tracing::enabled!(tracing::Level::DEBUG) {
            tracing::debug!(
                spa = format!("{}.{}.{}.{}", spa[0], spa[1], spa[2], spa[3]),
                tpa = format!("{}.{}.{}.{}", tpa[0], tpa[1], tpa[2], tpa[3]),
                "NET ARP"
            );
        }
        // Reply for any 10.0.2.x address the guest asks about (gateway, dns, etc).
        if tpa[0..3] != NET_GUEST_IP[0..3] {
            return None;
        }
        let mut r = vec![0u8; 42];
        r[0..6].copy_from_slice(sha); // dst = requester MAC
        r[6..12].copy_from_slice(&self.mac); // src = our MAC
        r[12] = 0x08;
        r[13] = 0x06; // ARP
        r[14..16].copy_from_slice(&1u16.to_be_bytes()); // htype Ethernet
        r[16..18].copy_from_slice(&0x0800u16.to_be_bytes()); // ptype IPv4
        r[18] = 6;
        r[19] = 4; // hlen, plen
        r[20..22].copy_from_slice(&2u16.to_be_bytes()); // opcode 2 = reply
        r[22..28].copy_from_slice(&self.mac); // SHA = our MAC
        r[28..32].copy_from_slice(&tpa); // SPA = the address asked about
        r[32..38].copy_from_slice(sha); // THA = requester MAC
        r[38..42].copy_from_slice(&spa); // TPA = requester IP
        Some(r)
    }

    /// Answer DHCP DISCOVER/REQUEST with OFFER/ACK, granting 10.0.2.15/24 + gateway + DNS (slirp-like).
    fn ipv4_reply(&self, frame: &[u8]) -> Option<Vec<u8>> {
        if frame.len() < 14 + 20 + 8 + 240 {
            return None;
        } // eth+ip+udp+dhcp
        let ip = &frame[14..];
        if ip[9] != 17 {
            return None;
        } // UDP
        let ihl = ((ip[0] & 0x0f) as usize) * 4;
        if frame.len() < 14 + ihl + 8 + 240 {
            return None;
        }
        let udp = &frame[14 + ihl..];
        let dport = u16::from_be_bytes([udp[2], udp[3]]);
        if dport != 67 {
            return None;
        } // DHCP server port
        let dhcp = &frame[14 + ihl + 8..];
        if dhcp.len() < 240 {
            return None;
        }
        // BOOTP: op=1 request, xid at 4..8, chaddr at 28..34, magic cookie at 236..240.
        if dhcp[0] != 1 {
            return None;
        }
        if dhcp[236..240] != [0x63, 0x82, 0x53, 0x63] {
            return None;
        }
        // Parse DHCP message type option (53) from options (starting at 240).
        let mut msg_type = 0u8;
        let mut i = 240;
        while i < dhcp.len() {
            let opt = dhcp[i];
            if opt == 255 {
                break;
            }
            if opt == 0 {
                i += 1;
                continue;
            }
            let l = dhcp.get(i + 1).copied().unwrap_or(0) as usize;
            if opt == 53 && l >= 1 {
                msg_type = dhcp.get(i + 2).copied().unwrap_or(0);
            }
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
        f[6..12].copy_from_slice(&self.mac);
        f[12] = 0x08;
        f[13] = 0x00;
        // BOOTP/DHCP payload (240 bytes fixed + options).
        let mut dhcp = vec![0u8; 240];
        dhcp[0] = 2; // BOOTREPLY
        dhcp[1] = 1; // Ethernet
        dhcp[2] = 6;
        dhcp[3] = 0;
        dhcp[4..8].copy_from_slice(xid);
        dhcp[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // broadcast flag
        dhcp[16..20].copy_from_slice(&NET_GUEST_IP); // yiaddr
        dhcp[20..24].copy_from_slice(&NET_GATEWAY_IP); // siaddr
        dhcp[28..34].copy_from_slice(chaddr); // chaddr
        dhcp[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]); // magic cookie
                                                                   // Options.
        dhcp.push(53);
        dhcp.push(1);
        dhcp.push(msg_type); // message type
        dhcp.push(54);
        dhcp.push(4);
        dhcp.extend_from_slice(&NET_GATEWAY_IP); // server id
        dhcp.push(51);
        dhcp.push(4);
        dhcp.extend_from_slice(&86400u32.to_be_bytes()); // lease time
        dhcp.push(1);
        dhcp.push(4);
        dhcp.extend_from_slice(&NET_NETMASK); // subnet mask
        dhcp.push(3);
        dhcp.push(4);
        dhcp.extend_from_slice(&NET_GATEWAY_IP); // router
        dhcp.push(6);
        dhcp.push(4);
        dhcp.extend_from_slice(&NET_DNS_IP); // dns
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
        if self.queues[0].num == 0 || self.rx_pending.is_empty() {
            return;
        }
        let mut ring = std::mem::take(&mut self.queues[0]);
        // Serve AT MOST as many buffers as there are frames. Using the unbounded `drain` here consumed
        // every guest-posted RX buffer (up to 256) even when only a couple of frames existed, and then
        // `break`-ed on the extras — silently destroying them so the guest never got them back and RX
        // stalled after the first few packets. `drain_limited` leaves the surplus buffers in the ring.
        let limit = self.rx_pending.len();
        let _ = ring.drain_limited(mem, limit, |_head, chain| {
            let Some(frame) = self.rx_pending.pop_front() else {
                return None;
            };
            crate::metrics::global()
                .net_rx_frames
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // Write the virtio-net header (all zero for a plain frame) then the frame into the
            // writable descriptors.
            let mut hdr = [0u8; NET_HDR_LEN];
            hdr[0] = 0; // flags: no csum needed
            let mut written: u32 = 0;
            // First writable descriptor gets header+frame.
            let mut placed_hdr = false;
            for d in chain {
                if !d.write_only() {
                    continue;
                }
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
                if written >= NET_HDR_LEN as u32 + frame.len() as u32 {
                    break;
                }
            }
            Some(written)
        });
        self.queues[0] = ring;
        self.raise_interrupt();
    }

    /// Pull frames the tap reader thread has received into the guest RX queue and deliver them.
    /// Called from the run loop's `drive_irq_lines` (which also wakes a HLT-parked vCPU). Returns true
    /// if any frame was queued for delivery (so the caller raises the net IRQ line / MSI).
    pub fn pump_tap_rx(&mut self, mem: &GuestMemoryMmap) -> bool {
        let inbox = match self.rx_inbox.as_ref() {
            Some(i) => i.clone(),
            None => return false,
        };
        let frames: Vec<Vec<u8>> = {
            let mut q = inbox.lock().unwrap();
            if q.is_empty() {
                return false;
            }
            q.drain(..).collect()
        };
        for f in frames {
            self.rx_pending.push_back(f);
        }
        self.process_rx(mem);
        true
    }
}

impl VirtioNetMmio {
    fn raise_interrupt(&mut self) {
        self.interrupt_status |= 1;
        self.irq_pending = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vm_memory::{GuestAddress, GuestMemoryMmap};

    fn dev() -> VirtioNetMmio {
        VirtioNetMmio::new(13)
    }
    fn mem() -> GuestMemoryMmap {
        GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap()
    }
    fn rd(d: &VirtioNetMmio, off: u64) -> u32 {
        let mut b = [0u8; 4];
        d.read(off, &mut b);
        u32::from_le_bytes(b)
    }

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
        f[12] = 0x08;
        f[13] = 0x00;
        // IPv4 (UDP) - contents largely ignored by responder except proto/ihl.
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[9] = 17;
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
        dhcp.push(53);
        dhcp.push(1);
        dhcp.push(1); // DISCOVER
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
        f[12] = 0x08;
        f[13] = 0x06;
        // ARP: htype=1, ptype=0x0800, hlen=6, plen=4, op=1, SHA, SPA=10.0.2.15, THA=0, TPA=10.0.2.2
        f[14..16].copy_from_slice(&1u16.to_be_bytes());
        f[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
        f[18] = 6;
        f[19] = 4;
        f[20..22].copy_from_slice(&1u16.to_be_bytes());
        f[22..28].copy_from_slice(&guest_mac);
        f[28..32].copy_from_slice(&NET_GUEST_IP);
        f[38..42].copy_from_slice(&NET_GATEWAY_IP);
        let reply = d
            .respond(&f)
            .expect("ARP request for gateway must be answered");
        // Reply: opcode=2, SHA=our MAC, SPA=gateway 10.0.2.2, TPA=sender 10.0.2.15.
        assert_eq!(u16::from_be_bytes([reply[20], reply[21]]), 2, "ARP reply");
        assert_eq!(&reply[6..12], &MAC, "src MAC is ours");
        assert_eq!(&reply[28..32], &NET_GATEWAY_IP, "SPA = gateway asked about");
        assert_eq!(&reply[38..42], &NET_GUEST_IP, "TPA = sender IP");
    }

    #[test]
    fn tap_rx_frame_is_delivered_into_guest_buffer() {
        // Set up queue 0 (RX) with one writable descriptor the size of hdr+frame, then push a frame
        // through the inbox (as the tap reader would) and pump. The guest buffer must contain the
        // 12-byte virtio-net header followed by the frame, and a used entry must be posted.
        let mem = mem();
        let mut d = dev();
        d.attach_tap(super::super::tap::Tap::dummy_for_test()); // sets rx_inbox
                                                                // program RX queue 0: num 8, addr table, one avail buffer
        const DESC: u64 = 0x2000;
        const AVAIL: u64 = 0x3000;
        const USED: u64 = 0x4000;
        const BUF: u64 = 0x5000;
        d.queues[0].set_num(8);
        d.queues[0].desc = DESC;
        d.queues[0].avail = AVAIL;
        d.queues[0].used = USED;
        d.queues[0].set_ready(true);
        let buflen: u32 = 12 + 60;
        let mut desc = [0u8; 16];
        desc[0..8].copy_from_slice(&BUF.to_le_bytes());
        desc[8..12].copy_from_slice(&buflen.to_le_bytes());
        desc[12..14].copy_from_slice(&0x2u16.to_le_bytes()); // WRITE
        mem.write_slice(&desc, GuestAddress(DESC)).unwrap();
        // avail idx = 1, ring[0]=head 0 ; used idx = 0
        mem.write_slice(&1u16.to_le_bytes(), GuestAddress(AVAIL + 2u64))
            .unwrap();
        mem.write_slice(&0u16.to_le_bytes(), GuestAddress(AVAIL + 4))
            .unwrap();
        mem.write_slice(&0u16.to_le_bytes(), GuestAddress(USED + 2))
            .unwrap();
        // push a frame into the inbox
        let frame = vec![0xABu8; 60];
        d.rx_inbox
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .push_back(frame.clone());
        assert!(d.pump_tap_rx(&mem), "pump should report a delivered frame");
        // verify header (12 zero bytes) + frame in the guest buffer
        let mut got = vec![0u8; buflen as usize + 4];
        mem.read_slice(&mut got, GuestAddress(BUF)).unwrap();
        assert_eq!(&got[0..12], &[0u8; 12], "virtio-net header");
        assert_eq!(&got[12..12 + 60], &frame[..], "frame body delivered");
        // used idx advanced to 1
        let mut u = [0u8; 2];
        mem.read_slice(&mut u, GuestAddress(USED + 2)).unwrap();
        assert_eq!(u16::from_le_bytes(u), 1, "one used entry posted");
    }
}
