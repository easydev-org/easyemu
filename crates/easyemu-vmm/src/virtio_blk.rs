//! A modern virtio-mmio transport carrying one virtio-blk device.
//!
//! WHY MMIO: on `-machine microvm` there is no PCIe, and the shared kernel has
//! `CONFIG_VIRTIO_MMIO=y` (VERIFIED). The guest finds this device through ACPI's DSDT (`LNRO0005`,
//! see `acpi.rs`) because the kernel has no `VIRTIO_MMIO_CMDLINE_DEVICES`.
//!
//! SCOPE (M1.x): a synchronous, single-queue (queue 0) virtio-blk over a raw disk file, enough to let
//! the guest mount its root filesystem read/write. Multi-queue, flush barriers, and discard come later.
//!
//! THE MMIO REGISTER MAP (virtio spec 1.2, "MMIO Device Register Layout"), 0x200 bytes:
//!   0x000 MagicValue 0x74726976 ("virt")   0x004 Version 0x2
//!   0x008 DeviceID  0x02 (block)           0x00c VendorID
//!   0x010 DeviceFeatures                   0x014 DeviceFeaturesSel
//!   0x020 DriverFeatures                   0x024 DriverFeaturesSel
//!   0x030 QueueSel                         0x034 QueueNumMax
//!   0x038 QueueNum                         0x044 QueueReady
//!   0x050 QueueNotify                      0x060 InterruptStatus
//!   0x064 InterruptACK                     0x070 Status
//!   0x080 QueueDescLow/High  0x090 DriverLow/High  0x0a0 DeviceLow/High  0x0b0 ConfigGeneration
//!   0x100+ device config (virtio-blk: capacity in 512-byte sectors, u64)
//!
//! DESCRIPTOR/QUEUE MEMORY lives in guest RAM; this transport copies what the driver wrote via the
//! dart-style `GuestMemory` accessors and writes avail/used ring entries back.

use std::fs::File;
use std::os::unix::fs::FileExt;
use std::sync::Arc;

use vm_memory::{Bytes, GuestAddress, GuestMemoryBackend, GuestMemoryMmap};

use crate::virtio_ring;

// virtio-mmio register offsets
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
const DEVICE_ID_BLOCK: u32 = 2;
const VENDOR: u32 = 0x4541_5359; // "EASY"

// virtio-blk request types
const VIRTIO_BLK_T_IN: u32 = 0;
const VIRTIO_BLK_T_OUT: u32 = 1;
const VIRTIO_BLK_T_FLUSH: u32 = 4;
const VIRTIO_BLK_T_DISCARD: u32 = 11;
const VIRTIO_BLK_T_GET_ID: u32 = 8;
const SECTOR: u64 = 512;

// virtio-blk feature bits (linux/virtio_blk.h). We advertise the SAME set qemu's virtio-blk offers
// for a modern (VIRTIO_F_VERSION_1) device: SEG_MAX, GEOMETRY, BLK_SIZE, FLUSH, TOPOLOGY. MEASURED:
// under qemu NetBSD reports `features: 0x10002e54<...,FLUSH,BLK_SIZE,GEOMETRY,SEG_MAX>` and
// `max 254 segs`; our old minimal device reported only `0x100000000<V1>` and `max 1 segs`. Aligning
// means a guest negotiates the same capabilities it would on the reference.
const BLK_F_SEG_MAX: u32 = 2;
const BLK_F_GEOMETRY: u32 = 4;
const BLK_F_BLK_SIZE: u32 = 6;
const BLK_F_FLUSH: u32 = 9;
const BLK_F_TOPOLOGY: u32 = 10;
const BLK_F_DISCARD: u32 = 13;
const BLK_F_CONFIG_WCE: u32 = 11;
// Generic (transport) feature: indirect descriptors. qemu's virtio advertises it; supporting it means
// a driver may hand us a single "head" descriptor that points at a table of descriptors. We implement
// that (see collect_chain), so we advertise it too.
const VIRTIO_F_INDIRECT_DESC: u32 = 28;

// Geometry / topology values. qemu defaults: logical block size 512, no physical-block exponent,
// alignment 0, min_io 1 logical block, opt_io 1 logical block, and seg_max = 128 - 2 = 126.
const LOGICAL_BLOCK_SIZE: u32 = 512;
const SEG_MAX: u32 = 126;
// DISCARD limits (qemu virtio-blk defaults): max sectors per discard, one segment per request, and
// the sector alignment (= logical block size >> 9).
const MAX_DISCARD_SECTORS: u32 = 32768;
const MAX_DISCARD_SEG: u32 = 1;
const DISCARD_SECTOR_ALIGNMENT: u32 = LOGICAL_BLOCK_SIZE / 512;
const PHYSICAL_BLOCK_EXP: u8 = 0;
const ALIGNMENT_OFFSET: u8 = 0;
const MIN_IO_SIZE: u16 = 1; // in logical blocks
const OPT_IO_SIZE: u32 = 1; // in logical blocks

/// virtio-blk config-space byte offsets (struct virtio_blk_config, little-endian).
const CFG_CAPACITY: u64 = 0; // u64 (in 512-byte sectors)
const CFG_SIZE_MAX: u64 = 8; // u32
const CFG_SEG_MAX: u64 = 12; // u32
const CFG_GEOMETRY: u64 = 16; // u16 cyls, u8 heads, u8 sectors
const CFG_BLK_SIZE: u64 = 20; // u32
const CFG_PHYSICAL_BLOCK_EXP: u64 = 24; // u8
const CFG_ALIGNMENT_OFFSET: u64 = 25; // u8
const CFG_MIN_IO_SIZE: u64 = 26; // u16
const CFG_OPT_IO_SIZE: u64 = 28; // u32
const CFG_WCE: u64 = 32; // u8 (guarded by CONFIG_WCE) - writable via set_config
const CFG_NUM_QUEUES: u64 = 34; // u16 (guarded by MQ; we leave 0)
const CFG_MAX_DISCARD_SECTORS: u64 = 36; // u32 (guarded by DISCARD)
const CFG_MAX_DISCARD_SEG: u64 = 40; // u32
const CFG_DISCARD_SECTOR_ALIGNMENT: u64 = 44; // u32
const CFG_LEN: u64 = 48;

const VIRTQ_DESC_F_WRITE: u16 = 2;
const VIRTQ_DESC_F_INDIRECT: u16 = 4; // descriptor points at a table of descriptors (test only)
const VIRTQ_DESC_F_NEXT2: u16 = 1; // VIRTQ_DESC_F_NEXT (test helper: chain within a table)

const QUEUE_MAX: u32 = virtio_ring::QUEUE_MAX as u32;

/// State of the one queue this transport exposes: the shared ring (desc/avail/used + ready) built
/// on the rust-vmm `virtio-queue` crate.
type Queue = virtio_ring::Ring;

/// A virtio-blk device behind a virtio-mmio transport at one guest-physical region.
pub struct VirtioBlkMmio {
    disk: Box<dyn crate::disk::Disk>,
    capacity_sectors: u64,
    device_features_sel: u32,
    driver_features: u64,
    driver_features_sel: u32,
    queue_sel: u32,
    queue: Queue,
    interrupt_status: u32,
    status: u32,
    config_generation: u32,
    /// Writeback cache enable, writable by the driver through config space (VIRTIO_BLK_F_CONFIG_WCE).
    /// qemu defaults it to the block backend's `enable_write_cache` (true for a raw file), so we do too.
    wce: bool,
    /// IRQ line the device raises (set by the machine; the run loop injects it).
    pub gsi: u32,
    /// Set when the device has a completion pending and the machine must inject `gsi`.
    pub irq_pending: bool,
    /// Set when the guest acknowledged (INTERRUPT_ACK) and the level line should be lowered.
    pub deassert: bool,
    /// ASYNC I/O: for a raw disk we drive reads/writes through io_uring so requests OVERLAP instead of
    /// running serially on the vCPU thread. Completion is deferred: QUEUE_NOTIFY submits and returns
    /// (the guest keeps running and posts more requests -> real queue depth), and `poll()` reaps ready
    /// completions each run-loop iteration, posting used entries + raising the IRQ. CH/FC do exactly
    /// this; serial pread made qd>=16 6x slower than CH because depth never materialised.
    uring: Option<Box<io_uring::IoUring>>,
    /// An eventfd registered with io_uring (fires on every CQE). The VM's epoll thread watches it and
    /// kicks the vCPU out of KVM_RUN so `poll()` can post the completion + IRQ. This is what lets an
    /// I/O-bound guest parked in HLT wake exactly when its read finishes (no timer-latency stall).
    pod: Option<vmm_sys_util::eventfd::EventFd>,
    /// In-flight requests, keyed by descriptor head (matched from the CQE's user_data). io_uring does
    /// not guarantee completion order equals submission order, so we match on the head explicitly.
    inflight: Vec<InflightReq>,
    pub worker: Option<crate::virtio_blk_worker::BlkWorker>,
}

/// One outstanding io_uring request awaiting completion, in submission order.
struct InflightReq {
    head: u16,
    status_addr: u64,
    status_writable: bool,
    used_len: u32,
}

impl VirtioBlkMmio {
    pub fn new(disk: Box<dyn crate::disk::Disk>, gsi: u32) -> std::io::Result<Self> {
        let len = disk.len();
        Ok(VirtioBlkMmio {
            disk,
            capacity_sectors: len / SECTOR,
            device_features_sel: 0,
            driver_features: 0,
            driver_features_sel: 0,
            queue_sel: 0,
            queue: Queue::default(),
            interrupt_status: 0,
            status: 0,
            config_generation: 0,
            wce: true,
            gsi,
            irq_pending: false,
            deassert: false,
            uring: None,
            inflight: Vec::new(),
            pod: None,
            worker: None,
        })
    }

    pub fn worker_fds(&self) -> Option<(std::os::unix::io::RawFd, Option<std::os::unix::io::RawFd>)> {
        self.disk.raw_fd().map(|fd| (fd, self.disk.raw_fd_direct()))
    }
    pub fn install_worker(&mut self, w: crate::virtio_blk_worker::BlkWorker) {
        self.set_geometry_to(&w);
        self.worker = Some(w);
    }
    pub fn take_worker_irq(&mut self) -> bool {
        let pending = match self.worker.as_ref() {
            Some(w) => w.shared.irq_req.swap(false, std::sync::atomic::Ordering::SeqCst),
            None => false,
        };
        if pending { self.interrupt_status |= 1; }
        pending
    }
    fn set_geometry_to(&self, w: &crate::virtio_blk_worker::BlkWorker) {
        w.set_geometry(self.queue.num as u16, self.queue.desc, self.queue.avail, self.queue.used, self.queue.ready);
    }
    fn publish_geom(&self) {
        if let Some(w) = self.worker.as_ref() { self.set_geometry_to(w); }
    }

    /// Read an MMIO register (or device config) at `offset`.
    pub fn read(&self, offset: u64, data: &mut [u8]) {
        let val: u32 = match offset {
            MAGIC => MAGIC_VIRT,
            VERSION => 2,
            DEVICE_ID => DEVICE_ID_BLOCK,
            VENDOR_ID => VENDOR,
            QUEUE_NUM_MAX => QUEUE_MAX,
            INTERRUPT_STATUS => self.interrupt_status,
            STATUS => self.status,
            CONFIG_GENERATION => self.config_generation,
            DEVICE_FEATURES => self.device_features(),
            _ if offset >= CONFIG_SPACE => {
                // virtio-blk config space (struct virtio_blk_config), little-endian, laid out exactly
                // as linux/virtio_blk.h and qemu hw/block/virtio-blk.c virtio_blk_update_config().
                let cfg = self.config_bytes();
                let i = (offset - CONFIG_SPACE) as usize;
                for (k, b) in data.iter_mut().enumerate() {
                    *b = cfg.get(i + k).copied().unwrap_or(0);
                }
                return;
            }
            _ => 0,
        };
        // little-endian 32-bit for a 4-byte access; fuse for smaller.
        let bytes = val.to_le_bytes();
        for (k, b) in data.iter_mut().enumerate() {
            *b = bytes.get(k).copied().unwrap_or(0);
        }
    }

    /// Write an MMIO register. Returns true when the driver kicked the queue (QUEUE_NOTIFY), so the
    /// caller can process it and schedule an IRQ.
    pub fn write(&mut self, offset: u64, data: &[u8], mem: &GuestMemoryMmap) -> bool {
        let mut v = [0u8; 4];
        for (i, b) in data.iter().take(4).enumerate() {
            v[i] = *b;
        }
        let val = u32::from_le_bytes(v);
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
            QUEUE_NUM => { self.queue.set_num(val); self.publish_geom(); }
            QUEUE_READY => {
                // virtio 1.2 4.2.3.4: writing 0 to QueueReady RESETS the queue (addresses and
                // state), so a driver that re-programs a queue (e.g. on reset/rebind) starts clean.
                // Ring::set_ready handles both: 1 arms it, 0 resets to a fresh state.
                self.queue.set_ready(val != 0);
                self.publish_geom();
            }
            QUEUE_DESC_LOW => { self.queue.desc = (self.queue.desc & !0xffff_ffff) | val as u64; self.publish_geom(); }
            QUEUE_DESC_HIGH => {
                self.queue.desc = (self.queue.desc & 0xffff_ffff) | ((val as u64) << 32); self.publish_geom();
            }
            QUEUE_DRIVER_LOW => { self.queue.avail = (self.queue.avail & !0xffff_ffff) | val as u64; self.publish_geom(); }
            QUEUE_DRIVER_HIGH => {
                self.queue.avail = (self.queue.avail & 0xffff_ffff) | ((val as u64) << 32); self.publish_geom();
            }
            QUEUE_DEVICE_LOW => { self.queue.used = (self.queue.used & !0xffff_ffff) | val as u64; self.publish_geom(); }
            QUEUE_DEVICE_HIGH => {
                self.queue.used = (self.queue.used & 0xffff_ffff) | ((val as u64) << 32); self.publish_geom();
            }
            QUEUE_NOTIFY => {
                if self.worker.is_some() { self.publish_geom(); } else { self.process(mem); }
                return true;
            }
            INTERRUPT_ACK => {
                self.interrupt_status &= !val;
                // LEVEL semantics: once the guest acknowledges, the line may drop. The machine reads
                // `irq_pending` each loop; we set it false here so the caller deasserts.
                if self.interrupt_status == 0 {
                    self.irq_pending = false;
                    self.deassert = true;
                }
            }
            STATUS => {
                self.status = val;
                if val == 0 {
                    // device reset: reinit the queue bookkeeping
                    self.queue = Queue::default();
                }
            }
            _ if offset >= CONFIG_SPACE => {
                // Device configuration writes (virtio 1.2 2.4.4 write_config / 5.2.4). Only the wce
                // byte is writable here (VIRTIO_BLK_F_CONFIG_WCE); everything else is read-only.
                let coff = offset - CONFIG_SPACE;
                if coff == CFG_WCE {
                    if let Some(&b) = data.first() {
                        self.wce = b & 1 != 0;
                    }
                }
            }
            _ => {}
        }
        false
    }

    fn device_features(&self) -> u32 {
        match self.device_features_sel {
            // Word 0: the qemu virtio-blk modern set (SEG_MAX|GEOMETRY|BLK_SIZE|FLUSH|TOPOLOGY).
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
            // Word 1 bit 0 = VIRTIO_F_VERSION_1 (feature bit 32). A version-2 (modern) mmio transport
            // MUST offer it; MEASURED: without it the kernel refuses the device with
            // `must provide VIRTIO_F_VERSION_1 feature`.
            1 => 1,
            _ => 0,
        }
    }

    /// The virtio-blk config space (struct virtio_blk_config), matching qemu virtio_blk_update_config.
    fn config_bytes(&self) -> [u8; CFG_LEN as usize] {
        let mut c = [0u8; CFG_LEN as usize];
        // capacity (512-byte sectors), u64 LE.
        c[CFG_CAPACITY as usize..CFG_CAPACITY as usize + 8]
            .copy_from_slice(&self.capacity_sectors.to_le_bytes());
        // size_max is only meaningful when VIRTIO_BLK_F_SIZE_MAX is offered; we do not offer it.
        c[CFG_SIZE_MAX as usize..CFG_SIZE_MAX as usize + 4].copy_from_slice(&0u32.to_le_bytes());
        // seg_max (guarded by SEG_MAX, which we offer).
        c[CFG_SEG_MAX as usize..CFG_SEG_MAX as usize + 4].copy_from_slice(&SEG_MAX.to_le_bytes());
        // geometry (guarded by GEOMETRY): qemu writes cyls/heads/secs from blk_get_geometry. For a
        // plain raw image qemu reports 0/0/0 (no CHS geometry), so we present 0s.
        // blk_size (guarded by BLK_SIZE): logical block size.
        c[CFG_BLK_SIZE as usize..CFG_BLK_SIZE as usize + 4]
            .copy_from_slice(&LOGICAL_BLOCK_SIZE.to_le_bytes());
        // topology (guarded by TOPOLOGY).
        c[CFG_PHYSICAL_BLOCK_EXP as usize] = PHYSICAL_BLOCK_EXP;
        c[CFG_ALIGNMENT_OFFSET as usize] = ALIGNMENT_OFFSET;
        c[CFG_MIN_IO_SIZE as usize..CFG_MIN_IO_SIZE as usize + 2]
            .copy_from_slice(&MIN_IO_SIZE.to_le_bytes());
        c[CFG_OPT_IO_SIZE as usize..CFG_OPT_IO_SIZE as usize + 4]
            .copy_from_slice(&OPT_IO_SIZE.to_le_bytes());
        // wce (guarded by CONFIG_WCE, offered): 1 = writeback cache enabled.
        c[CFG_WCE as usize] = if self.wce { 1 } else { 0 };
        // num_queues (guarded by MQ, not offered) stays 0.
        // discard config (guarded by DISCARD, offered).
        c[CFG_MAX_DISCARD_SECTORS as usize..CFG_MAX_DISCARD_SECTORS as usize + 4]
            .copy_from_slice(&MAX_DISCARD_SECTORS.to_le_bytes());
        c[CFG_MAX_DISCARD_SEG as usize..CFG_MAX_DISCARD_SEG as usize + 4]
            .copy_from_slice(&MAX_DISCARD_SEG.to_le_bytes());
        c[CFG_DISCARD_SECTOR_ALIGNMENT as usize..CFG_DISCARD_SECTOR_ALIGNMENT as usize + 4]
            .copy_from_slice(&DISCARD_SECTOR_ALIGNMENT.to_le_bytes());
        c
    }

    #[allow(dead_code)]
    fn driver_ok(&self) -> bool {
        self.status & 0x4 != 0 // DRIVER_OK bit
    }

    /// Walk a descriptor chain from `head`, expanding indirect tables — delegated to the shared
    /// `virtio_ring` adapter (which uses the rust-vmm `virtio-queue` crate's `DescriptorChain`).
    fn collect_chain(&mut self, mem: &GuestMemoryMmap, head: u16) -> Vec<virtio_ring::Desc> {
        self.queue.collect_chain(mem, head)
    }

    /// Process every available descriptor chain in the queue, then mark used + raise IRQ.
    /// Best-effort DISCARD: punch a hole in the backing file for [off, off+len). Discard is advisory,
    /// so any failure (unsupported fs, unaligned range) is ignored - the sectors simply keep their old
    /// contents, which is always a legal outcome. This mirrors a trim on a real device.
    fn discard(&mut self, off: u64, len: u64) -> std::io::Result<()> {
        self.disk.discard(off, len)
    }

    fn process(&mut self, mem: &GuestMemoryMmap) {
        if !self.queue.ready || self.queue.num == 0 {
            return;
        }
        if self.worker.is_some() { return; }
        // ASYNC: submit whatever the guest made available, WITHOUT blocking for completion. The vCPU
        // thread returns to the guest, which posts the next request; `poll()` reaps completions each run
        // iteration. That is what lets queue depth actually form (serial pread made qd>=16 6x slower
        // than CH). If io_uring is unavailable (qcow2, or ring create failed), we fall back to the
        // synchronous drain, which is still correct — just not overlapped.
        if self.uring.is_none() {
            self.ensure_uring();
        }
        if self.uring.is_some() {
            self.submit_async(mem);
        } else {
            self.process_sync(mem);
        }
    }

    /// Lazily create the io_uring if the disk is a raw file. qcow2 (raw_fd()==None) stays synchronous.
    fn ensure_uring(&mut self) {
        if self.uring.is_some() {
            return;
        }
        if self.disk.raw_fd().is_some() {
            if let Ok(r) = io_uring::IoUring::new(QUEUE_MAX as u32) {
                // Register a completion eventfd so the epoll thread can wake the vCPU the instant I/O
                // finishes (otherwise an HLT-parked I/O-bound guest waits for its timer tick).
                if let Ok(efd) = vmm_sys_util::eventfd::EventFd::new(libc::EFD_NONBLOCK) {
                    use std::os::unix::io::AsRawFd;
                    if r.submitter().register_eventfd(efd.as_raw_fd()).is_ok() {
                        self.pod = Some(efd);
                    }
                }
                self.uring = Some(Box::new(r));
            }
        }
    }

    /// The io_uring completion eventfd, if async I/O is active. The VM's epoll thread watches it so a
    /// completion kicks the vCPU out of KVM_RUN. `None` on the synchronous (qcow2/no-uring) path.
    pub fn wake_fd(&self) -> Option<std::os::unix::io::RawFd> {
        use std::os::unix::io::AsRawFd;
        self.pod.as_ref().map(|e| e.as_raw_fd())
    }

    /// Create the io_uring + completion eventfd now (called once at VM start, before the epoll thread is
    /// set up, so the device's eventfd can be registered with it). No-op if already created or qcow2.
    pub fn init_async(&mut self) {
        self.ensure_uring();
    }

    /// Synchronous drain (the pre-async path): serve every available chain inline, then mark used+IRQ.
    fn process_sync(&mut self, mem: &GuestMemoryMmap) {
        let mut ring = std::mem::take(&mut self.queue);
        let drained = ring.drain(mem, |_head, chain| Some(self.handle_chain(mem, chain)));
        self.queue = ring;
        if drained.any_used {
            self.interrupt_status |= 1;
            self.irq_pending = true;
        }
    }

    /// Reap io_uring completions (non-blocking), post used entries + IRQ, and if the ring has room,
    /// submit any chains the guest posted while we were in KVM_RUN. Called each run-loop iteration.
    /// Returns true if it did any work (useful to skip a pointless KVM_RUN).
    pub fn poll(&mut self, mem: &GuestMemoryMmap) -> bool {
        if self.worker.is_some() { return false; }
        let Some(ring) = self.uring.as_mut() else {
            return false;
        };
        if !self.queue.ready {
            return false;
        }
        let mut did = false;
        // 1) Reap every ready completion; match each CQE to its request by user_data (= head).
        let mut completed: Vec<(u16, u32, u64, bool, bool)> = Vec::new();
        {
            let mut cq = ring.completion();
            cq.sync();
            while let Some(cqe) = cq.next() {
                let r = cqe.result();
                let ok = r >= 0;
                let head = cqe.user_data() as u16;
                if let Some(pos) = self.inflight.iter().position(|q| q.head == head) {
                    let req = self.inflight.swap_remove(pos);
                    completed.push((req.head, req.used_len, req.status_addr, req.status_writable, ok));
                }
            }
        }
        if !completed.is_empty() {
            let mut rq = std::mem::take(&mut self.queue);
            for (head, used, status_addr, status_writable, ok) in completed {
                if status_writable {
                    let _ = mem.write_obj(if ok { 0u8 } else { 1u8 }, GuestAddress(status_addr));
                }
                let _ = crate::virtio_ring::virtio_ring_add_used(&mut rq, mem, head, used);
            }
            self.queue = rq;
            self.interrupt_status |= 1;
            self.irq_pending = true;
            did = true;
        }
        // 2) Submit newly-available chains ONLY (do NOT resubmit merely because requests are still in
        // flight — that looped 2M times with an empty SQ and achieved nothing while burning the vCPU).
        if self.queue_has_avail(mem) {
            self.submit_async(mem);
            did = true;
        }
        did
    }

    /// True if the guest has posted new avail entries we have not yet consumed.
    fn queue_has_avail(&self, mem: &GuestMemoryMmap) -> bool {
        let mut rq = self.queue.clone();
        rq.has_avail(mem)
    }

    /// Submit all currently-available IN/OUT chains to io_uring without waiting. Anything we cannot do
    /// as a single overlapped pread/pwrite (multi-desc, fragmented, flush/discard/get-id) is served
    /// synchronously and completed immediately.
    fn submit_async(&mut self, mem: &GuestMemoryMmap) {
        // Collect the avail chains first (with a head list), then push SQEs.
        let mut chains: Vec<(u16, Vec<virtio_ring::Desc>)> = Vec::new();
        {
            let mut rq = std::mem::take(&mut self.queue);
            rq.collect_avail(mem, &mut chains);
            self.queue = rq;
        }
        let fd = self.disk.raw_fd();
        for (head, chain) in chains {
            if chain.len() < 2 {
                self.complete_inline(mem, head, 0);
                continue;
            }
            let mut hdr = [0u8; 16];
            mem.read_slice(&mut hdr, GuestAddress(chain[0].addr)).ok();
            let req_type = virtio_ring::le_u32(&hdr, 0).unwrap_or(u32::MAX);
            let sector = virtio_ring::le_u64(&hdr, 8).unwrap_or(0);
            let status_desc = *chain.last().unwrap();
            let data_descs = &chain[1..chain.len() - 1];

            let overlappable = matches!(req_type, VIRTIO_BLK_T_IN | VIRTIO_BLK_T_OUT)
                && data_descs.len() == 1
                && fd.is_some()
                // Only route LARGE requests through io_uring. Small (e.g. 4 KiB) requests win from the
                // inline pread: their completion latency dominates, and the async eventfd+poll round
                // trip made qd1 4k random ~2x slower while giving no batching benefit. Large requests
                // (bulk sequential: boot, streaming, big reads/writes) are where overlapping N of them
                // in one submit beats serial pread — measured 3.5 -> 6.7 GiB/s at qd16 seqread.
                && data_descs[0].len >= 16 * 1024;
            if overlappable {
                let d = data_descs[0];
                // One contiguous guest slice spanning the whole descriptor.
                let mut slices = mem.get_slices(GuestAddress(d.addr), d.len as usize);
                let first = slices.next();
                let single = matches!((&first, slices.next()), (Some(Ok(_)), None));
                if single {
                    if let Some(Ok(vs)) = first {
                        let (ptr, glen) = if req_type == VIRTIO_BLK_T_OUT {
                            let g = vs.ptr_guard();
                            (g.as_ptr() as *mut u8, g.len())
                        } else {
                            let g = vs.ptr_guard_mut();
                            (g.as_ptr(), g.len())
                        };
                        if glen >= d.len as usize {
                            let used = if req_type == VIRTIO_BLK_T_IN { d.len + 1 } else { 1 };
                            // Prefer the O_DIRECT fd when EVERYTHING is 4 KiB aligned (buffer, length,
                            // file offset) — O_DIRECT then bypasses the page cache and the batch runs
                            // in parallel (14.9 vs 5.6 GiB/s at qd32 on this host). Otherwise fall back
                            // to the buffered fd for correctness.
                            let aligned = d.addr % 4096 == 0
                                && (d.len as u64) % 4096 == 0
                                && (sector * SECTOR) % 4096 == 0;
                            let use_fd = if aligned {
                                self.disk.raw_fd_direct().or(fd)
                            } else {
                                fd
                            };
                            let pushed = self.push_sqe(
                                use_fd.unwrap(),
                                ptr,
                                d.len,
                                sector * SECTOR,
                                req_type == VIRTIO_BLK_T_OUT,
                                head,
                            );
                            if pushed {
                                self.inflight.push(InflightReq {
                                    head,
                                    status_addr: status_desc.addr,
                                    status_writable: status_desc.flags & VIRTQ_DESC_F_WRITE != 0,
                                    used_len: used,
                                });
                                continue;
                            }
                        }
                    }
                }
            }
            // Non-overlappable: serve inline (correct, not overlapped).
            let used = self.handle_chain(mem, &chain);
            self.complete_inline(mem, head, used);
        }
        self.flush();
    }

    /// Push one pread/pwrite SQE. Returns false if the submission queue is full. `user_data` is set to
    /// the descriptor head so the completion can be matched to its request exactly (io_uring does not
    /// guarantee completion order equals submission order).
    fn push_sqe(&mut self, fd: std::os::unix::io::RawFd, ptr: *mut u8, len: u32, off: u64, write: bool, head: u16) -> bool {
        let Some(ring) = self.uring.as_mut() else {
            return false;
        };
        let f = io_uring::types::Fd(fd);
        let base = if write {
            io_uring::opcode::Write::new(f, ptr as *const u8, len).offset(off).build()
        } else {
            io_uring::opcode::Read::new(f, ptr, len).offset(off).build()
        };
        let entry = base.user_data(head as u64);
        // SAFETY: the SQE references a guest buffer that is a stable mmap for the VM's lifetime and is
        // not freed before the completion is reaped (we track it in `inflight`).
        let r = unsafe { ring.submission().push(&entry) };
        r.is_ok()
    }

    /// Submit all queued SQEs to the kernel.
    fn flush(&mut self) {
        if let Some(ring) = self.uring.as_mut() {
            let _ = ring.submit();
        }
    }

    /// Post a used entry immediately (for chains served synchronously inside submit_async/poll).
    fn complete_inline(&mut self, mem: &GuestMemoryMmap, head: u16, used: u32) {
        let mut rq = std::mem::take(&mut self.queue);
        let _ = crate::virtio_ring::virtio_ring_add_used(&mut rq, mem, head, used);
        self.queue = rq;
        self.interrupt_status |= 1;
        self.irq_pending = true;
    }

    /// Original synchronous drain (kept for the qcow2 / no-io_uring path).
    fn _unused_old_process(&mut self, mem: &GuestMemoryMmap) {
        let mut ring = std::mem::take(&mut self.queue);
        let drained = ring.drain(mem, |_head, chain| Some(self.handle_chain(mem, chain)));
        self.queue = ring;
        if drained.any_used {
            self.interrupt_status |= 1;
            self.irq_pending = true;
        }
    }

    /// Serve one descriptor chain: header / data / status, per the virtio-blk request layout.
    fn handle_chain(&mut self, mem: &GuestMemoryMmap, chain: &[virtio_ring::Desc]) -> u32 {
        crate::metrics::global()
            .blk_requests
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if chain.len() < 2 {
            return 0;
        }
        // header: {type u32, reserved u32, sector u64}
        let mut hdr = [0u8; 16];
        mem.read_slice(&mut hdr, GuestAddress(chain[0].addr)).ok();
        let Some(req_type) = virtio_ring::le_u32(&hdr, 0) else {
            return 0;
        };
        let Some(sector) = virtio_ring::le_u64(&hdr, 8) else {
            return 0;
        };
        // the last descriptor is the status byte (chain.len() >= 2 checked above; use split_last so
        // there is no unwrap to trust).
        let Some((status_desc, data_descs)) = chain.split_last() else {
            return 0;
        };
        let status_desc = *status_desc;
        // between header (index 0) and status (last) are the data descriptors.
        let data_descs = &data_descs[1..];

        let mut status: u8 = 0; // OK
        match req_type {
            VIRTIO_BLK_T_IN => {
                let mut off = sector * SECTOR;
                'outer_in: for d in data_descs {
                    // ZERO-COPY: read straight into the guest memory pages backing this descriptor
                    // (usually one contiguous slice; fragmented only across region borders). This
                    // removes the per-request heap `vec![]` and the second copy that dominated the
                    // virtio-blk hot path (CH/FC read into guest memory directly).
                    let dlen = d.len as usize;
                    let mut done = 0usize;
                    for vs in mem.get_slices(GuestAddress(d.addr), dlen) {
                        let Ok(vs) = vs else { status = 1; break 'outer_in; };
                        let guard = vs.ptr_guard_mut();
                        let glen = guard.len();
                        // SAFETY: `guard` keeps the guest mapping alive for the duration of this
                        // block; as_ptr()/glen describe exactly this contiguous guest region.
                        let host: &mut [u8] = unsafe {
                            std::slice::from_raw_parts_mut(guard.as_ptr(), glen)
                        };
                        if self.disk.read_into(host, off + done as u64).is_err() {
                            status = 1;
                            break 'outer_in;
                        }
                        done += glen;
                    }
                    off += d.len as u64;
                }
            }
            VIRTIO_BLK_T_OUT => {
                let mut off = sector * SECTOR;
                'outer_out: for d in data_descs {
                    let dlen = d.len as usize;
                    let mut done = 0usize;
                    for vs in mem.get_slices(GuestAddress(d.addr), dlen) {
                        let Ok(vs) = vs else { status = 1; break 'outer_out; };
                        let guard = vs.ptr_guard();
                        let glen = guard.len();
                        // SAFETY: `guard` keeps the guest mapping alive; as_ptr()/glen describe the
                        // contiguous guest region for this descriptor chunk.
                        let host: &[u8] = unsafe {
                            std::slice::from_raw_parts(guard.as_ptr(), glen)
                        };
                        if self.disk.write_from(host, off + done as u64).is_err() {
                            status = 1;
                            break 'outer_out;
                        }
                        done += glen;
                    }
                    off += d.len as u64;
                }
            }
            VIRTIO_BLK_T_FLUSH => {
                let _ = self.disk.sync();
            }
            VIRTIO_BLK_T_DISCARD => {
                // Discard ranges: each data descriptor may carry one or more
                // virtio_blk_discard_write_zeroes records. We honour them best-effort with a hole
                // punch; a failure is not an error (discard is advisory). Matches qemu advertising
                // DISCARD and servicing it as a trim.
                for d in data_descs {
                    let n = (d.len / 16) as usize;
                    for i in 0..n {
                        let base = d.addr + (i as u64) * 16;
                        let mut rec = [0u8; 16];
                        if mem.read_slice(&mut rec, GuestAddress(base)).is_err() {
                            break;
                        }
                        let Some(sec) = virtio_ring::le_u64(&rec, 0) else {
                            break;
                        };
                        let Some(num) = virtio_ring::le_u32(&rec, 8) else {
                            break;
                        };
                        let _ = self.discard(sec * SECTOR, num as u64 * SECTOR);
                    }
                }
            }
            VIRTIO_BLK_T_GET_ID => {
                if let Some(d) = data_descs.first() {
                    let id = b"easyemu-blk\0";
                    let n = id.len().min(d.len as usize);
                    let _ = mem.write_slice(&id[..n], GuestAddress(d.addr));
                }
            }
            _ => status = 2, // UNSUPP
        }
        if tracing::enabled!(tracing::Level::DEBUG) {
            let ndesc = data_descs.len();
            let first_len = data_descs.first().map(|d| d.len).unwrap_or(0);
            tracing::debug!(
                req_type,
                sector = format!("{:#x}", sector),
                ndesc,
                first_len,
                status,
                "BLK REQ"
            );
        }
        if status_desc.flags & VIRTQ_DESC_F_WRITE != 0 {
            let _ = mem.write_obj(status, GuestAddress(status_desc.addr));
        }
        // used length: for an IN request, the data bytes written; else the status byte.
        let used = if req_type == VIRTIO_BLK_T_IN {
            data_descs.iter().map(|d| d.len).sum::<u32>() + 1
        } else {
            1
        };
        0.max(used)
    }
}

/// Convenience: the whole device wrapped for shared access by the MMIO exit path.
pub type SharedBlk = Arc<std::sync::Mutex<VirtioBlkMmio>>;

#[cfg(test)]
mod tests {
    use super::*;
    use vm_memory::{GuestAddress, GuestMemoryMmap};

    fn dev() -> VirtioBlkMmio {
        // An empty temp file used as the backing disk; capacity is irrelevant to register semantics.
        let f = std::fs::File::create(
            std::env::temp_dir().join(format!("easyemu-vblk-test-{}.img", std::process::id())),
        )
        .unwrap();
        VirtioBlkMmio::new(Box::new(crate::disk::RawDisk::new(f).unwrap()), 12).unwrap()
    }

    fn mem() -> GuestMemoryMmap {
        GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10_0000)]).unwrap()
    }

    fn wr(d: &mut VirtioBlkMmio, off: u64, v: u32, m: &GuestMemoryMmap) {
        d.write(off, &v.to_le_bytes(), m);
    }
    fn rd(d: &VirtioBlkMmio, off: u64) -> u32 {
        let mut b = [0u8; 4];
        d.read(off, &mut b);
        u32::from_le_bytes(b)
    }

    #[test]
    fn magic_version_device_id() {
        let d = dev();
        assert_eq!(rd(&d, MAGIC), MAGIC_VIRT);
        assert_eq!(rd(&d, VERSION), 2); // modern (spec 1.2) transport
        assert_eq!(rd(&d, DEVICE_ID), DEVICE_ID_BLOCK);
    }

    #[test]
    fn version_1_feature_offered_in_word1() {
        let mut d = dev();
        let m = mem();
        wr(&mut d, DEVICE_FEATURES_SEL, 1, &m);
        assert_eq!(
            rd(&d, DEVICE_FEATURES) & 1,
            1,
            "VIRTIO_F_VERSION_1 (bit 32) offered"
        );
    }

    #[test]
    fn queue_ready_zero_resets_queue_state() {
        let mut d = dev();
        let m = mem();
        // Program a queue fully.
        wr(&mut d, QUEUE_DESC_LOW, 0x1000, &m);
        wr(&mut d, QUEUE_DESC_HIGH, 0, &m);
        wr(&mut d, QUEUE_DRIVER_LOW, 0x2000, &m);
        wr(&mut d, QUEUE_DEVICE_LOW, 0x3000, &m);
        wr(&mut d, QUEUE_NUM, 16, &m);
        wr(&mut d, QUEUE_READY, 1, &m);
        assert!(d.queue.ready);
        assert_eq!(d.queue.desc, 0x1000);
        // Writing 0 to QueueReady must reset addresses and ready state (spec 4.2.3.4).
        wr(&mut d, QUEUE_READY, 0, &m);
        assert!(!d.queue.ready, "ready cleared");
        assert_eq!(d.queue.desc, 0, "desc address reset");
        assert_eq!(d.queue.avail, 0, "avail address reset");
        assert_eq!(d.queue.used, 0, "used address reset");
        assert_eq!(d.queue.num, 0, "queue size reset");
    }

    #[test]
    fn status_zero_resets_device() {
        let mut d = dev();
        let m = mem();
        wr(&mut d, QUEUE_DESC_LOW, 0x1000, &m);
        wr(&mut d, QUEUE_READY, 1, &m);
        wr(&mut d, STATUS, 0x0f, &m); // ACK|DRIVER|DRIVER_OK|FEATURES_OK
        assert_eq!(rd(&d, STATUS), 0x0f, "status reads back");
        wr(&mut d, STATUS, 0, &m); // reset
        assert_eq!(rd(&d, STATUS), 0, "status cleared");
        assert!(!d.queue.ready, "queue reset on device reset");
    }

    #[test]
    fn feature_word0_matches_qemu_modern_set() {
        let mut d = dev();
        let m = mem();
        wr(&mut d, DEVICE_FEATURES_SEL, 0, &m);
        let f = rd(&d, DEVICE_FEATURES);
        for bit in [
            BLK_F_SEG_MAX,
            BLK_F_GEOMETRY,
            BLK_F_BLK_SIZE,
            BLK_F_FLUSH,
            BLK_F_TOPOLOGY,
        ] {
            assert_ne!(f & (1 << bit), 0, "feature bit {bit} offered");
        }
        // Exactly those bits (no RO/MQ/DISCARD/WRITE_ZEROES/SCSI on this minimal device).
        assert_ne!(
            f & (1 << VIRTIO_F_INDIRECT_DESC),
            0,
            "INDIRECT_DESC offered"
        );
        assert_ne!(f & (1 << BLK_F_DISCARD), 0, "DISCARD offered");
        assert_ne!(f & (1 << BLK_F_CONFIG_WCE), 0, "CONFIG_WCE offered");
        let expect = (1u32 << BLK_F_SEG_MAX)
            | (1u32 << BLK_F_GEOMETRY)
            | (1u32 << BLK_F_BLK_SIZE)
            | (1u32 << BLK_F_FLUSH)
            | (1u32 << BLK_F_TOPOLOGY)
            | (1u32 << VIRTIO_F_INDIRECT_DESC)
            | (1u32 << BLK_F_DISCARD)
            | (1u32 << BLK_F_CONFIG_WCE);
        assert_eq!(f, expect, "exact feature word 0");
    }

    #[test]
    fn config_space_matches_qemu_layout() {
        // Backing file sized to a known number of 512-byte sectors.
        let path =
            std::env::temp_dir().join(format!("easyemu-vblk-cfg-{}.img", std::process::id()));
        let f = std::fs::File::create(&path).unwrap();
        f.set_len(4096).unwrap(); // 8 sectors
        let d = VirtioBlkMmio::new(Box::new(crate::disk::RawDisk::new(f).unwrap()), 12).unwrap();
        let cfg = d.config_bytes();
        // capacity at offset 0 = 8 sectors.
        assert_eq!(u64::from_le_bytes(cfg[0..8].try_into().unwrap()), 8);
        // size_max at 8 = 0 (not offered).
        assert_eq!(u32::from_le_bytes(cfg[8..12].try_into().unwrap()), 0);
        // seg_max at 12 = 126 (qemu 128-2).
        assert_eq!(u32::from_le_bytes(cfg[12..16].try_into().unwrap()), SEG_MAX);
        // blk_size at 20 = 512.
        assert_eq!(u32::from_le_bytes(cfg[20..24].try_into().unwrap()), 512);
        // physical_block_exp at 24, alignment_offset at 25, min_io at 26, opt_io at 28.
        assert_eq!(cfg[24], PHYSICAL_BLOCK_EXP);
        assert_eq!(cfg[25], ALIGNMENT_OFFSET);
        assert_eq!(
            u16::from_le_bytes(cfg[26..28].try_into().unwrap()),
            MIN_IO_SIZE
        );
        assert_eq!(
            u32::from_le_bytes(cfg[28..32].try_into().unwrap()),
            OPT_IO_SIZE
        );
        // discard config (guarded by DISCARD): @36 max sectors, @40 max seg, @44 alignment.
        assert_eq!(
            u32::from_le_bytes(cfg[36..40].try_into().unwrap()),
            MAX_DISCARD_SECTORS
        );
        assert_eq!(
            u32::from_le_bytes(cfg[40..44].try_into().unwrap()),
            MAX_DISCARD_SEG
        );
        assert_eq!(
            u32::from_le_bytes(cfg[44..48].try_into().unwrap()),
            DISCARD_SECTOR_ALIGNMENT
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn config_wce_is_writable() {
        let mut d = dev();
        let m = mem();
        // Default writeback on (matches a raw block backend).
        let mut b = [0u8; 1];
        d.read(CONFIG_SPACE + CFG_WCE, &mut b);
        assert_eq!(b[0], 1, "wce default 1");
        // Driver disables writeback by writing 0 to the wce byte in config space.
        d.write(CONFIG_SPACE + CFG_WCE, &[0u8], &m);
        d.read(CONFIG_SPACE + CFG_WCE, &mut b);
        assert_eq!(b[0], 0, "wce writable to 0");
        // Re-enable.
        d.write(CONFIG_SPACE + CFG_WCE, &[1u8], &m);
        d.read(CONFIG_SPACE + CFG_WCE, &mut b);
        assert_eq!(b[0], 1, "wce writable to 1");
    }

    #[test]
    fn interrupt_ack_clears_status() {
        let mut d = dev();
        let m = mem();
        d.interrupt_status = 1;
        wr(&mut d, INTERRUPT_ACK, 1, &m);
        assert_eq!(rd(&d, INTERRUPT_STATUS), 0);
    }

    #[test]
    fn indirect_descriptor_chain_reads_disk() {
        use vm_memory::Bytes;
        // Backing disk with a known 512-byte sector at LBA 1.
        let path = std::env::temp_dir().join(format!("easyemu-ind-{}.img", std::process::id()));
        {
            let mut f = std::fs::File::create(&path).unwrap();
            use std::io::Write;
            f.write_all(&[0u8; 512]).unwrap(); // sector 0
            f.write_all(&[0xAB; 512]).unwrap(); // sector 1 (the one we read)
        }
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let mut d =
            VirtioBlkMmio::new(Box::new(crate::disk::RawDisk::new(f).unwrap()), 12).unwrap();
        let m = mem();

        // Layout in guest memory:
        //  0x1000: the indirect descriptor table (3 entries: header, data, status)
        //  0x2000: header (type=IN, sector=1)
        //  0x3000: data buffer (512 bytes, guest writable)
        //  0x4000: status byte
        //  0x5000: the real queue: 1 head descriptor that is INDIRECT -> table at 0x1000
        //  desc ring at 0x6000, avail at 0x7000, used at 0x8000
        let ind = 0x1000u64;
        let write_desc = |base: u64, addr: u64, len: u32, flags: u16, next: u16| {
            let mut b = [0u8; 16];
            b[0..8].copy_from_slice(&addr.to_le_bytes());
            b[8..12].copy_from_slice(&len.to_le_bytes());
            b[12..14].copy_from_slice(&flags.to_le_bytes());
            b[14..16].copy_from_slice(&next.to_le_bytes());
            m.write_slice(&b, GuestAddress(base)).unwrap();
        };
        // Indirect table entries: [0]=header(read,NEXT), [1]=data(write,NEXT), [2]=status(write).
        // Per virtio 1.2 2.7.5.3 the table's descriptors form a chain via the NEXT flag (the crate
        // honours this; a flat table without NEXT would be a single-descriptor chain).
        write_desc(ind + 0, 0x2000, 16, VIRTQ_DESC_F_NEXT2, 1);
        write_desc(
            ind + 16,
            0x3000,
            512,
            VIRTQ_DESC_F_WRITE | VIRTQ_DESC_F_NEXT2,
            2,
        );
        write_desc(ind + 32, 0x4000, 1, VIRTQ_DESC_F_WRITE, 0);
        // header: type=VIRTIO_BLK_T_IN(0), reserved, sector=1
        let mut hdr = [0u8; 16];
        hdr[0..4].copy_from_slice(&VIRTIO_BLK_T_IN.to_le_bytes());
        hdr[8..16].copy_from_slice(&1u64.to_le_bytes());
        m.write_slice(&hdr, GuestAddress(0x2000)).unwrap();
        // status init to 0xff
        m.write_obj(0xffu8, GuestAddress(0x4000)).unwrap();
        // The real descriptor ring: desc[0] = INDIRECT pointing at table (len 48 = 3*16)
        let desc_ring = 0x6000u64;
        write_desc(desc_ring + 0, ind, 48, VIRTQ_DESC_F_INDIRECT, 0);
        let avail = 0x7000u64;
        let used = 0x8000u64;
        // avail: flags=0, idx=1, ring[0]=0
        m.write_obj(0u16, GuestAddress(avail)).unwrap();
        m.write_obj(1u16, GuestAddress(avail + 2)).unwrap();
        m.write_obj(0u16, GuestAddress(avail + 4)).unwrap();
        // used: flags=0, idx=0
        m.write_obj(0u16, GuestAddress(used)).unwrap();
        m.write_obj(0u16, GuestAddress(used + 2)).unwrap();

        // Program the queue.
        let mm = mem();
        wr(&mut d, QUEUE_DESC_LOW, desc_ring as u32, &mm);
        wr(&mut d, QUEUE_DRIVER_LOW, avail as u32, &mm);
        wr(&mut d, QUEUE_DEVICE_LOW, used as u32, &mm);
        wr(&mut d, QUEUE_NUM, 16, &mm);
        wr(&mut d, QUEUE_READY, 1, &mm);
        // notify
        d.write(QUEUE_NOTIFY, &0u32.to_le_bytes(), &m);
        // The device serves asynchronously; drive completion (reap + drain) before checking.
        for _ in 0..1000 {
            if d.poll(&m) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        // Verify: data buffer contains 0xAB bytes, status==0, used idx advanced.
        let mut data = [0u8; 512];
        m.read_slice(&mut data, GuestAddress(0x3000)).unwrap();
        assert!(
            data.iter().all(|&b| b == 0xAB),
            "indirect data read from sector 1"
        );
        let status: u8 = m.read_obj(GuestAddress(0x4000)).unwrap();
        assert_eq!(status, 0, "status OK");
        let used_idx: u16 = m.read_obj(GuestAddress(used + 2)).unwrap();
        assert_eq!(used_idx, 1, "used ring advanced");
        let _ = std::fs::remove_file(&path);
    }
}
