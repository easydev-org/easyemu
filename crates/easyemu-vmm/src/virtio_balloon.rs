//! virtio-balloon over virtio-mmio (device id 5), following qemu `hw/virtio/virtio-balloon.c`.
//!
//! THE MODEL: the guest runs a `virtio_balloon` driver with three virtqueues — inflate (0), deflate
//! (1), stats (2). The host writes `num_pages` in config space: "give me N pages back". The guest's
//! driver then, for each page it frees, appends the page's PFN (a u32) to a chain on the INFLATE queue.
//! The device, on that PFN, returns the *host physical page* to the kernel with `madvise(MADV_DONTNEED)`
//! — the page's contents are discarded and the RSS drops; if the guest later touches it, it faults a
//! fresh zero page. DEFLATE is the reverse: the guest hands PFNs back and the device re-faults them.
//! `actual` in config space reports how many pages are currently ballooned.
//!
//! WHAT WE ADVERTISE: only the base feature set (no MUST_TELL_HOST, no STATS/FREE_PAGE_HINT/REPORTING).
//! That is enough for the Linux driver to inflate/deflate on demand; the optional queues are not
//! modelled and are not offered, so the driver never posts to them. This mirrors "the device surface a
//! guest sees is a closed, declared model" — we offer exactly what we service.
//!
//! SAFETY of madvise: the guest gave us a PFN that it has already released; the VMM owns the whole RAM
//! mmap, so `MADV_DONTNEED` on a page-aligned address inside that mapping is sound and simply drops the
//! backing page. We bounds-check the PFN against the RAM size first.

use std::sync::Arc;

use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

use crate::virtio_ring;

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
const DEVICE_ID_BALLOON: u32 = 5;
const VENDOR: u32 = 0x4541_5359; // "EASY"

// virtio_balloon_config (linux/virtio_balloon.h): num_pages u32, actual u32, [cmd u32, poison u32].
const CFG_NUM_PAGES: u64 = 0;
const CFG_ACTUAL: u64 = 4;
const CFG_LEN: u64 = 16;

const PAGE_SIZE: u64 = 4096;
const VIRTIO_BALLOON_PFN_SHIFT: u32 = 12;

/// One virtqueue backed by the shared adapter.
type Queue = virtio_ring::Ring;

pub struct VirtioBalloonMmio {
    pub(crate) device_features_sel: u32,
    driver_features: u64,
    driver_features_sel: u32,
    queue_sel: u32,
    /// inflate = queue 0, deflate = queue 1.
    pub(crate) queues: [Queue; 2],
    pub(crate) interrupt_status: u32,
    status: u32,
    config_generation: u32,
    /// Pages the host is asking the guest to give back (config `num_pages`).
    num_pages: u32,
    /// Pages the guest has handed back (credited). Reported as `actual`.
    actual: u32,
    /// Page-aligned host base address of guest RAM (for madvise) and its length.
    ram_host: usize,
    ram_len: u64,
    /// Also keep an Arc to keep the mapping alive while this device holds the pointer.
    _mem: Option<Arc<GuestMemoryMmap>>,
    /// The host physical mapping's base offset: guest phys 0 maps to `ram_host`.
    pub gsi: u32,
    pub irq_pending: bool,
    pub deassert: bool,
}

impl VirtioBalloonMmio {
    /// `ram_host`/`ram_len` describe the contiguous guest-RAM mapping (phys 0 .. ram_len).
    pub fn new(gsi: u32, ram_host: usize, ram_len: u64) -> Self {
        VirtioBalloonMmio {
            device_features_sel: 0,
            driver_features: 0,
            driver_features_sel: 0,
            queue_sel: 0,
            queues: [Queue::new(), Queue::new()],
            interrupt_status: 0,
            status: 0,
            config_generation: 0,
            num_pages: 0,
            actual: 0,
            ram_host,
            ram_len,
            _mem: None,
            gsi,
            irq_pending: false,
            deassert: false,
        }
    }

    /// Ask the guest to give back `pages` pages (host writes config `num_pages`). The guest driver sees
    /// the change via the config generation bump + a config interrupt; the actual reclaim happens when
    /// it posts PFNs to the inflate queue.
    pub fn request_inflate(&mut self, pages: u32) {
        self.num_pages = pages;
        self.config_generation = self.config_generation.wrapping_add(1);
        self.interrupt_status |= 1;
        self.irq_pending = true;
    }

    /// Number of pages currently ballooned (returned to the host).
    pub fn actual_pages(&self) -> u32 {
        self.actual
    }

    fn device_features(&self) -> u32 {
        match self.device_features_sel {
            // No MUST_TELL_HOST, no STATS/FREE_PAGE_HINT/REPORTING: base balloon only.
            0 => 0,
            1 => 1, // VIRTIO_F_VERSION_1 (modern device)
            _ => 0,
        }
    }

    fn config_bytes(&self) -> [u8; CFG_LEN as usize] {
        let mut c = [0u8; CFG_LEN as usize];
        c[CFG_NUM_PAGES as usize..CFG_NUM_PAGES as usize + 4]
            .copy_from_slice(&self.num_pages.to_le_bytes());
        c[CFG_ACTUAL as usize..CFG_ACTUAL as usize + 4].copy_from_slice(&self.actual.to_le_bytes());
        c
    }

    pub fn read(&self, offset: u64, data: &mut [u8]) {
        let val: u32 = match offset {
            MAGIC => MAGIC_VIRT,
            VERSION => 2,
            DEVICE_ID => DEVICE_ID_BALLOON,
            VENDOR_ID => VENDOR,
            QUEUE_NUM_MAX => virtio_ring::QUEUE_MAX as u32,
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
            QUEUE_READY => self.queues[q].set_ready(val != 0),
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
                // The written value is the queue index being notified.
                if val == 0 {
                    self.process_queue(mem, 0);
                } else if val == 1 {
                    self.process_queue(mem, 1);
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
                    self.actual = 0;
                }
            }
            _ => {}
        }
        false
    }

    /// Serve one balloon queue: each chain carries a list of u32 PFNs. Queue 0 = inflate (return the
    /// host page, MADV_DONTNEED), queue 1 = deflate (re-fault the page). Used length is 0 (no data out).
    fn process_queue(&mut self, mem: &GuestMemoryMmap, q: usize) {
        if !self.queues[q].ready || self.queues[q].num == 0 {
            return;
        }
        let inflate = q == 0;
        let mut ring = std::mem::take(&mut self.queues[q]);
        let ram_host = self.ram_host;
        let ram_len = self.ram_len;
        let mut delta: i64 = 0;
        let drained = ring.drain(mem, |_head, chain| {
            for d in chain {
                let n = (d.len / 4) as usize;
                for i in 0..n {
                    let mut b = [0u8; 4];
                    if mem
                        .read_slice(&mut b, GuestAddress(d.addr + (i as u64) * 4))
                        .is_err()
                    {
                        continue;
                    }
                    let pfn = u32::from_le_bytes(b);
                    let pa = (pfn as u64) << VIRTIO_BALLOON_PFN_SHIFT;
                    if pa + PAGE_SIZE > ram_len {
                        continue;
                    } // out of RAM: ignore, never fault
                    let addr = ram_host.wrapping_add(pa as usize);
                    if inflate {
                        if return_page_to_host(addr) {
                            delta -= 1;
                        } // page reclaimed
                    } else if refault_page(mem, pa) {
                        delta += 1; // page given back
                    }
                }
            }
            Some(0)
        });
        self.queues[q] = ring;
        if drained.any_used {
            self.irq_pending = true;
        }
        if delta != 0 {
            self.actual = (self.actual as i64 + delta).max(0) as u32;
            self.config_generation = self.config_generation.wrapping_add(1);
            self.irq_pending = true;
        }
    }
}

/// Return a single host page to the kernel (drop its contents + backing). Returns false if the address
/// is not page-aligned or madvise fails. Unsafe is localized: the caller guaranteed `addr` is a
/// page-aligned address inside the live guest-RAM mmap.
fn return_page_to_host(addr: usize) -> bool {
    if addr % PAGE_SIZE as usize != 0 {
        return false;
    }
    // SAFETY: `addr` points inside the VMM's own guest-RAM mapping (bounds-checked by the caller) and is
    // page-aligned; MADV_DONTNEED only drops the backing page, it does not touch adjacent memory.
    let rc = unsafe {
        libc::madvise(
            addr as *mut libc::c_void,
            PAGE_SIZE as usize,
            libc::MADV_DONTNEED,
        )
    };
    rc == 0
}

/// Re-fault a page the guest gave back: write one zero byte so the mapping is populated again.
fn refault_page(mem: &GuestMemoryMmap, pa: u64) -> bool {
    mem.write_obj(0u8, GuestAddress(pa)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rd(d: &VirtioBalloonMmio, off: u64) -> u32 {
        let mut b = [0u8; 4];
        d.read(off, &mut b);
        u32::from_le_bytes(b)
    }

    #[test]
    fn probe_registers_and_config() {
        let d = VirtioBalloonMmio::new(27, 0, 0);
        assert_eq!(rd(&d, MAGIC), MAGIC_VIRT);
        assert_eq!(rd(&d, DEVICE_ID), 5); // VIRTIO_ID_BALLOON
        assert_eq!(rd(&d, QUEUE_NUM_MAX), virtio_ring::QUEUE_MAX as u32);
        // num_pages/actual start at 0
        let mut cfg = [0u8; 8];
        d.read(CONFIG_SPACE, &mut cfg);
        assert_eq!(&cfg[0..4], &0u32.to_le_bytes());
        assert_eq!(&cfg[4..8], &0u32.to_le_bytes());
    }

    #[test]
    fn config_reflects_requested_pages() {
        let mut d = VirtioBalloonMmio::new(27, 0, 0);
        d.request_inflate(128);
        let mut cfg = [0u8; 4];
        d.read(CONFIG_SPACE + CFG_NUM_PAGES, &mut cfg);
        assert_eq!(u32::from_le_bytes(cfg), 128);
        assert_eq!(d.config_generation, 1);
    }

    #[test]
    fn out_of_range_pfn_is_ignored() {
        // ram_len 0 => every PFN is out of range; process must not touch memory or panic.
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap();
        let mut d = VirtioBalloonMmio::new(27, 0, 0);
        d.process_queue(&mem, 0);
        assert_eq!(d.actual, 0);
    }
}
