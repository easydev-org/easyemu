//! The KVM-backed machine — M1: memory, vCPU, and a bootable `-kernel` (bzImage) guest.
//!
//! WHAT M1 PROVES: a microvm is created on `/dev/kvm`, its memory is mapped and registered, a bzImage
//! is loaded at the Linux boot protocol's address, the zero page (`boot_params`) is built with the
//! setup header and an e820 map, the vCPU is placed in long mode with identity page tables and a boot
//! GDT, and the guest's serial output is captured as it boots. virtio-blk (the root disk) and the
//! console/framebuffer are the next slice; this file is the spine.
//!
//! THE BOOT RECIPE (from Documentation/arch/x86/boot.html and Cloud Hypervisor / Firecracker):
//!   1. `linux_loader::loader::BzImage::load` copies the protected-mode kernel to its load address
//!      and returns the parsed `setup_header`.
//!   2. Build a 4 KiB `boot_params` at 0x7000: copy the setup header, set `type_of_loader`,
//!      `cmd_line_ptr`, and the e820 table describing the guest's RAM.
//!   3. Write the NUL-terminated command line at 0x20000.
//!   4. Build identity page tables (first 1 GiB, 2 MiB pages) and a boot GDT; set CR0/CR3/CR4/EFER and
//!      the segments for 64-bit long mode.
//!   5. RIP = kernel_load + 0x200 (the 64-bit entry point), RSI = 0x7000 (boot_params), RFLAGS.IF=0.
pub mod acpi;
pub mod acpi_pm;
pub mod ahci;
pub mod cmos;
pub mod dma;
pub mod firmware;
pub mod fw_cfg;
pub mod ged;
pub mod ioapic;
pub mod mptable;
pub mod nvme;
pub mod pci;
pub mod pit_pic;
pub mod smbios;
pub mod virtio_pci_blk;
pub mod virtio_pci_gpu;
pub mod virtio_pci_net;
/// The guest memory type used throughout the device models.
pub type GuestMem = GuestMemoryMmap;

pub mod agent_reverse;
pub mod bus;
pub mod disk;
pub mod guest_agent;
pub mod metrics;
pub mod multiboot;
pub mod share;
pub mod snapshot;
pub mod tap;
pub mod tpm_tis;
pub mod uart8250;
pub mod virtio_balloon;
pub mod virtio_blk;
pub mod virtio_gpu;
pub mod virtio_input;
pub mod virtio_net;
pub mod virtio_ring;
pub mod vnc;

use std::io::Write;
use std::sync::Arc;

use kvm_ioctls::{Kvm, VcpuExit};
use vm_memory::{Bytes, GuestAddress, GuestMemoryBackend, GuestMemoryMmap};

use easyemu_config::{MachineConfig, MachineKind};
use virtio_blk::VirtioBlkMmio;
use virtio_gpu::VirtioGpuMmio;
use virtio_net::VirtioNetMmio;

// Linux boot protocol memory layout (the addresses Cloud Hypervisor and Firecracker use).
const KERNEL_LOAD_ADDR: u64 = 0x10_0000; // 1 MiB
const CMDLINE_ADDR: u64 = 0x2_0000;
const ZERO_PAGE_START: u64 = 0x7000;
const BOOT_GDT_OFFSET: u64 = 0x500;
const BOOT_IDT_OFFSET: u64 = 0x520;
const PML4_START: u64 = 0x9000;
const PDPTE_START: u64 = 0xA000;
const PDE_START: u64 = 0xB000;
const BOOT_STACK_POINTER: u64 = 0x8FF0;

// = PVH (x86/HVM direct boot ABI) layout for ELF kernels (NetBSD/FreeBSD, and Linux vmlinux) =========
// The guest is entered in 32-bit protected mode with %ebx -> hvm_start_info; see
// include/hw/xen/start_info.h and qemu's pvh_main.c. Nothing is loaded at physical 0, so these low
// addresses are free: we place the start_info, its memmap table and the kernel command line below
// 1 MiB (where the CPU's first fetch and the 16-bit->32-bit path can reach them).
const PVH_START_INFO_ADDR: u64 = 0x6000; // hvm_start_info struct
const PVH_MEMMAP_ADDR: u64 = 0x7000; // hvm_memmap_table_entry array
const PVH_CMDLINE_ADDR: u64 = 0x2_0000; // zero-terminated command line (same slot as bzImage's)
const XEN_HVM_START_MAGIC_VALUE: u32 = 0x336e_c578;
const E820_RAM: u32 = 1;
const E820_RESERVED: u32 = 2;

// virtio-mmio transport region and its IRQ. Aligned to qemu's microvm reference
// (hw/i386/microvm.c + include/hw/i386/microvm.h): VIRTIO_MMIO_BASE = 0xfeb00000, one transport per
// `base + i*512` slot. qemu's DEFAULT microvm enables a second IOAPIC (ioapic2) and puts virtio IRQs on
// GSIs 24..47 (virtio_irq_base = IO_APIC_SECONDARY_IRQBASE = 24). KVM's in-kernel irqchip only models
// IOAPIC0, so we emulate IOAPIC2 in userspace (module ioapic) at 0xfed00000 and inject its vectors via
// KVM_SIGNAL_MSI — giving the guest the same topology as qemu (two IOAPICs, virtio on 24+).
const VIRTIO_MMIO_BASE: u64 = 0xFEB0_0000;
const VIRTIO_MMIO_LEN: u64 = 0x200;
const VIRTIO_IRQ_BASE: u32 = 24;
// Slot 0: virtio-blk.
const VIRTIO_MMIO_ADDR: u64 = VIRTIO_MMIO_BASE;
const VIRTIO_GSI: u32 = VIRTIO_IRQ_BASE + 0;
// Slot 1: virtio-net.
const VIRTIO_NET_ADDR: u64 = VIRTIO_MMIO_BASE + 1 * VIRTIO_MMIO_LEN;
const VIRTIO_NET_GSI: u32 = VIRTIO_IRQ_BASE + 1;
// Slot 2: virtio-gpu.
const VIRTIO_GPU_ADDR: u64 = VIRTIO_MMIO_BASE + 2 * VIRTIO_MMIO_LEN;
// Slots 3/4: virtio-input keyboard + tablet (only when EASYEMU_INPUT + display).
const VIRTIO_INPUT_KBD_ADDR: u64 = VIRTIO_MMIO_BASE + 3 * VIRTIO_MMIO_LEN;
const VIRTIO_INPUT_TAB_ADDR: u64 = VIRTIO_MMIO_BASE + 4 * VIRTIO_MMIO_LEN;
// Slot 5: virtio-balloon (only when machine.balloon).
const VIRTIO_BALLOON_ADDR: u64 = VIRTIO_MMIO_BASE + 5 * VIRTIO_MMIO_LEN;
/// TPM 2.0 TIS over MMIO (only when machine.tpm). The TCG TIS MMIO region lives at 0xFED40000 on x86
/// (qemu's tpm-tis default), 4 KiB per locality; we expose locality 0 at this base.
const TPM_TIS_ADDR: u64 = 0xFED4_0000;
const TPM_TIS_LEN: u64 = 0x1000;
const TPM_TIS_GSI: u32 = 8;
// Slot 6: spare slot for a HOT-ADDED virtio-blk (machine.hotplug pre-declares it in the DSDT).
const VIRTIO_HOTPLUG_ADDR: u64 = VIRTIO_MMIO_BASE + 6 * VIRTIO_MMIO_LEN;
const VIRTIO_GPU_GSI: u32 = VIRTIO_IRQ_BASE + 2;
// PCI ECAM window (MCFG). 256MB covers bus 0; a microvm/q35 bus needs far less but ECAM size for one
// bus is 1MB; we reserve 16MB at 0xB0000000 (below the 4GiB MMIO hole, above RAM at 512MiB).
const PCI_ECAM_ADDR: u64 = 0xB000_0000;
const PCI_ECAM_SIZE: u64 = 0x1000_0000; // 256 MiB = 256 buses * 1MiB (ECAM covers bus 0..0xff)
const PCI_BLK_GSI: u32 = 15;
/// IRQ line for the pc machine's virtio-gpu (PCI function) so the firmware/OS sees its completion.
const PCI_GPU_GSI: u32 = 16;
/// Legacy INTx GSI advertised in _PRT for the NVMe controller (it additionally uses MSI).
const PCI_NVME_GSI: u32 = 17;
/// Legacy INTx GSI for the pc machine's virtio-net NIC (present so the guest has a link, matching the
/// qemu q35 reference which always offers a virtio-net NIC).
const PCI_NET_GSI: u32 = 18;
/// Legacy INTx GSI for the optional NoCloud cloud-init seed disk (virtio-blk @dev6).
const PCI_SEED_GSI: u32 = 19;
const IOAPIC_GSI_BASE: u32 = 0;

// control-register / EFER bits for long mode.
const X86_CR0_PE: u64 = 1 << 0;
const X86_CR0_PG: u64 = 1 << 31;
const X86_CR4_PAE: u64 = 1 << 5;
const EFER_LME: u64 = 1 << 8;
const EFER_LMA: u64 = 1 << 10;

#[derive(Debug, thiserror::Error)]
pub enum VmmError {
    #[error("KVM is not available: {0}")]
    Kvm(String),
    #[error(
        "only the microvm machine boots via the Linux boot protocol; {0:?} is a UEFI/pc machine"
    )]
    NotMicrovm(MachineKind),
    #[error("kernel load failed: {0}")]
    Load(String),
    #[error("memory: {0}")]
    Memory(String),
    #[error(transparent)]
    KvmIo(#[from] kvm_ioctls::Error),
}

/// A booted-or-bootable microvm.
static TSC_DEADLINE_OK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static BSP_TID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// The guest's current LAPIC-timer vector (from LAPIC reg 0x320), published by the run loop for the
/// host timer thread to inject. 0 = not yet programmed.
static BSP_TIMER_VEC: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
/// vCPU thread ids for the stall watchdog (diagnostic).
static AP_TIDS: std::sync::Mutex<Vec<u64>> = std::sync::Mutex::new(Vec::new());
/// Millisecond timestamp of the last vCPU exit, for the stall watchdog (diagnostic).
static LAST_EXIT_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Set by the BSP just before it first enters the guest (KVM_RUN). AP threads wait for it so they do
/// not hammer KVM_RUN during the BSP's guest setup, which was one source of an early-boot race.
static BSP_ENTERED_GUEST: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Result of servicing one vCPU exit.
#[derive(PartialEq, Eq, Clone, Copy)]
enum ExitAction {
    Continue,
    Stop,
}

fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Set by the SIGTERM/SIGINT handler. The run loop checks it each iteration and exits cleanly so the
/// MicroVm's destructors run (fds close, the disk overlay flushes) — this is what lets an external
/// supervisor stop a VM without a dirty overlay or a half-serviced virtio queue.
static SHUTDOWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Set by `request_vm_stop()`: stops the CURRENT VM only, WITHOUT marking the whole process as shutting
/// down. The daemon uses this for its `stop` command (tear down the guest, keep serving); SIGTERM uses
/// `SHUTDOWN` instead, which also ends `easyemu serve`'s loop.
static VM_STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Set by `pause_vm()`; the run loop stops entering KVM_RUN and spin-holds (sleeping) until cleared.
/// Snapshot, and the daemon's pause, use this: the vCPU must be OUTSIDE KVM_RUN so its full state can be
/// read/restored consistently.
static PAUSED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A pending hotplug request, serviced by the run loop (which holds `&mut MicroVm`). `Some(path)` = add,
/// `Some("")` = remove. The daemon sets it; the loop applies it in `drive_irq_lines` and clears it.
static HOTPLUG_REQ: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Event-driven wake: an eventfd that any producer thread (VNC input, tap RX, serial RX) writes to.
/// A single epoll thread waits on it (blocking, no polling sleep) and kicks the BSP out of KVM_RUN so
/// the run loop drains the queues. This replaces the old `sleep(5ms)` watcher loops.
static WAKE_FD: std::sync::OnceLock<std::os::unix::io::RawFd> = std::sync::OnceLock::new();

/// Notify the VMM that an input/net/serial event is pending. Cheap: one 8-byte write to the eventfd.
pub fn notify_wake() {
    if let Some(&fd) = WAKE_FD.get() {
        let one = 1u64.to_ne_bytes();
        // SAFETY: fd is a valid eventfd owned by the process; write of 8 bytes is the eventfd protocol.
        unsafe {
            libc::write(fd, one.as_ptr() as *const _, 8);
        }
    }
}

/// Dispatch to notify_wake (used by the input queue from VNC etc.).
pub fn wake() {
    notify_wake();
}

/// Ask the run loop to hot-add a disk at the spare slot (empty path = hot-remove).
pub fn request_hotplug(path: &str) {
    *HOTPLUG_REQ.lock().unwrap_or_else(|e| e.into_inner()) = Some(path.to_string());
}

/// Parse a `xx:xx:xx:xx:xx:xx` MAC string. Returns None on bad shape/non-hex.
fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(out)
}

/// Derive a stable, locally-administered MAC from a tap name (FNV-1a hash). Deterministic, so the same
/// instance gets the same MAC across restarts, but distinct tap names get distinct MACs. The high byte
/// is forced to 0x52 (locally administered, unicast) to stay in the same space as qemu's defaults.
fn derive_mac(tap: &str) -> [u8; 6] {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in tap.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let mut m = [0x52u8, 0x54, 0x00, 0, 0, 0];
    m[3] = (h >> 16) as u8;
    m[4] = (h >> 8) as u8;
    m[5] = h as u8;
    m
}

fn format_mac(m: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        m[0], m[1], m[2], m[3], m[4], m[5]
    )
}

/// Wake the BSP vCPU out of KVM_RUN (so the run loop re-enters and drains device queues). Used by the
/// tap reader thread and the input watcher. A no-op before the run loop has published its thread id.
fn wake_bsp() {
    // Route through the event-driven wake (tap reader uses this): the epoll thread kicks the BSP.
    notify_wake();
}
#[cfg(unix)]
extern "C" fn sigusr1_noop(_sig: libc::c_int) {}

/// SIGTERM/SIGINT handler: mark shutdown and kick the BSP out of KVM_RUN (same SIGUSR1 wake the
/// input watcher uses) so a HLT-parked vCPU notices promptly. Async-signal-safe: only an atomic store
/// and pthread_kill.
#[cfg(unix)]
extern "C" fn sigterm_handler(_sig: libc::c_int) {
    SHUTDOWN.store(true, std::sync::atomic::Ordering::SeqCst);
    let t = BSP_TID.load(std::sync::atomic::Ordering::Relaxed);
    if t != 0 {
        // SAFETY: `t` is a pthread_t the run loop stored from its own pthread_self(); pthread_kill only
        // sends a signal to that thread and takes no user pointer.
        unsafe {
            libc::pthread_kill(t as libc::pthread_t, libc::SIGUSR1);
        }
    }
}

/// Walk the guest 4-level page table from `cr3` and read up to 40 qwords of the kernel stack at `rsp`.
fn dump_kernel_stack_mem(mem: &GuestMemoryMmap, cr3: u64, rsp: u64, _rip: u64) -> Option<String> {
    let read8 = |pa: u64| -> Option<u64> {
        let mut b = [0u8; 8];
        mem.read_slice(&mut b, GuestAddress(pa)).ok()?;
        Some(u64::from_le_bytes(b))
    };
    let v2p = |va: u64| -> Option<u64> {
        let cr3 = cr3 & !0xfff;
        let e1 = read8(cr3 + (((va >> 39) & 0x1ff) * 8))?;
        if e1 & 1 == 0 {
            return None;
        }
        let e2 = read8((e1 & 0x000f_ffff_ffff_f000) + (((va >> 30) & 0x1ff) * 8))?;
        if e2 & 1 == 0 {
            return None;
        }
        if e2 & 0x80 != 0 {
            return Some((e2 & 0x000f_ffff_c000_0000) + (va & 0x3fff_ffff));
        }
        let e3 = read8((e2 & 0x000f_ffff_ffff_f000) + (((va >> 21) & 0x1ff) * 8))?;
        if e3 & 1 == 0 {
            return None;
        }
        if e3 & 0x80 != 0 {
            return Some((e3 & 0x000f_ffff_ffe0_0000) + (va & 0x1f_ffff));
        }
        let e4 = read8((e3 & 0x000f_ffff_ffff_f000) + (((va >> 12) & 0x1ff) * 8))?;
        if e4 & 1 == 0 {
            return None;
        }
        Some((e4 & 0x000f_ffff_ffff_f000) + (va & 0xfff))
    };
    let mut words = Vec::new();
    for i in 0..40u64 {
        let va = rsp.wrapping_add(i * 8);
        if let Some(pa) = v2p(va) {
            if let Some(w) = read8(pa) {
                words.push(format!("{:x}", w));
            }
        }
    }
    Some(words.join(" "))
}

/// How the guest kernel is entered: the Linux bzImage boot protocol (64-bit entry, %rsi=zero page)
/// or the PVH x86/HVM direct boot ABI (32-bit protected mode, %ebx=hvm_start_info).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KernelFormat {
    BzImage,
    Pvh,
    /// Multiboot v1 (Unikraft etc.): 32-bit protected mode, %eax=0x2BADB002, %ebx=&multiboot_info.
    Multiboot,
    /// UEFI: the vCPU is entered at the x86 reset vector and runs OVMF (the `pc` machine). No kernel
    /// is loaded by easyemu - the firmware finds and boots the disk.
    Uefi,
}

/// The set of emulated devices plus their transient state. Everything an MMIO/PIO exit can touch
/// lives here, behind the `MicroVm::devices` mutex, so ALL vCPUs (BSP and APs) service their own exits
/// against the same instance — Cloud Hypervisor's shared-`Bus` model, without cross-vCPU forwarding.
pub struct Devices {
    /// QEMU fw_cfg (firmware config) for the pc/UEFI machine; None for microvm.
    fw_cfg: Option<fw_cfg::FwCfg>,
    /// CMOS/RTC at 0x70/0x71 (memory-size regs that UEFI/SeaBIOS read at boot).
    cmos: cmos::Cmos,
    /// ISA DMA controller (8237 master+slave) at 0x00-0x0F / 0xC0-0xDF / page regs.
    dma: dma::Dma8237,
    /// ACPI fixed-hardware PM block (PM1a_EVT 0x600, PM1a_CNT 0x604); pc machine's ACPI init uses it.
    acpi_pm: acpi_pm::AcpiPm,
    /// ACPI Generic Event Device (microvm): poweroff/reset via the hw-reduced ACPI path.
    ged: ged::Ged,
    /// Second IOAPIC (microvm): userspace-emulated at 0xfed00000; its RTEs deliver GSI 24+ as MSI.
    ioapic2: ioapic::IoApic2,
    /// Userspace IOAPIC0 at 0xfec00000 for split-irqchip (KVM drops the in-kernel one). Serviced via
    /// MMIO below; drives GSI 0-23 (PIT timer GSI2, GED GSI9, ...). Always present but only read/written
    /// when split is enabled (otherwise KVM's in-kernel IOAPIC handles it).
    ioapic0: ioapic::IoApic2,
    /// Last time we injected a split-mode GSI2 (8254) tick via IOAPIC0's RTE.
    split_last_tick: std::time::Instant,
    /// Userspace i8254 PIT + i8259 PIC for split-irqchip mode (KVM's are not in the kernel under
    /// split). The run loop advances it and injects its IRQ0 to the in-kernel LAPIC.
    pit_pic: pit_pic::PitPic,
    /// Per-virtio-device MSI edge latches (blk, net, gpu): a level assert injects one MSI; cleared when
    /// the guest acks (device deasserts).
    virtio_msi_latch: [bool; 7],
    serial: Option<uart8250::SharedSink>,
    /// The virtio-blk device behind the mmio transport, if a disk was given.
    blk: Option<VirtioBlkMmio>,
    /// virtio-net over a second virtio-mmio transport, if config.net is set.
    net: Option<VirtioNetMmio>,
    /// virtio-gpu over a third virtio-mmio transport, if config.display is set.
    gpu: Option<VirtioGpuMmio>,
    /// Optional virtio-input devices (keyboard + tablet) over extra virtio-mmio slots, fed from VNC.
    /// Gated behind EASYEMU_INPUT because the guest kernel must have CONFIG_VIRTIO_INPUT to bind them.
    input_kbd: Option<virtio_input::VirtioInput>,
    input_tab: Option<virtio_input::VirtioInput>,
    /// virtio-balloon, when machine.balloon. Holds the RAM host base for madvise.
    balloon: Option<virtio_balloon::VirtioBalloonMmio>,
    /// TPM 2.0 TIS over MMIO, when machine.tpm. Relays TPM commands to an external swtpm socket.
    tpm: Option<tpm_tis::TpmTis>,
    /// A block device hot-added at runtime on slot 6 (machine.hotplug reserves the ACPI slot).
    hot_blk: Option<VirtioBlkMmio>,
    /// Shared queue of VNC input events (key/pointer) drained into the input devices each loop.
    input_events:
        std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<virtio_input::InputEvent>>>,
    /// Shared framebuffer of the display device (mmio or pci), for the built-in VNC backend.
    display_fb: Option<virtio_gpu::SharedFb>,
    /// PCI host bridge (q35 prerequisite), with legacy config ports + ECAM. Present when EASYEMU_PCI.
    pci: Option<pci::PciBridge>,
    /// The eventfd registered on the virtio GSI; writing it raises the virtio IRQ (KVM_IRQFD).
    blk_irqfd: Option<vmm_sys_util::eventfd::EventFd>,
    net_irqfd: Option<vmm_sys_util::eventfd::EventFd>,
    gpu_irqfd: Option<vmm_sys_util::eventfd::EventFd>,
    pci_irqfd: Option<vmm_sys_util::eventfd::EventFd>,
    /// Bytes typed into COM1 (a fifo/file read by a background thread). Guest reads RBR (0x3F8) from it.
    serial_rx: Arc<std::sync::Mutex<std::collections::VecDeque<u8>>>,
    /// The 16550A model behind COM1 (full register set, so probing guests see a sane chip).
    uart: std::sync::Arc<std::sync::Mutex<uart8250::Uart8250>>,
}

/// Immutable context a device-manager method needs. Cheap to `Clone` (two `Arc` bumps) so an AP
/// thread can own its own copy.
#[derive(Clone)]
pub struct DevCtx {
    pub vm: std::sync::Arc<kvm_ioctls::VmFd>,
    pub memory: std::sync::Arc<GuestMemoryMmap>,
    pub split_irqchip: bool,
    pub virtio_irq_base: u32,
    pub ecam_base: u64,
    pub serial_path_for_tick: Option<String>,
}

impl Devices {
    /// Deliver any MSI a PCI device raised (e.g. NVMe completing a command) by injecting it into the
    /// guest via KVM's signal_msi. This models the device's MSI interrupt without needing ACPI _PRT or
    /// a level-triggered GSI wire: the driver programmed the MSI address (LAPIC) + data (vector) into
    /// the device's MSI capability, and we reproduce exactly that message.
    fn drain_pci_msi(&mut self, ctx: &DevCtx) {
        let mut msgs: Vec<(u64, u32)> = Vec::new();
        if let Some(br) = self.pci.as_mut() {
            for slot in br.slots.iter_mut() {
                if let Some((addr, data)) = slot.dev_obj.take_pending_msi() {
                    msgs.push((addr, data));
                }
            }
        }
        for (addr, data) in msgs {
            let msi = kvm_bindings::kvm_msi {
                address_lo: (addr & 0xffff_ffff) as u32,
                address_hi: (addr >> 32) as u32,
                data,
                flags: 0,
                devid: 0,
                pad: [0; 12],
            };
            match ctx.vm.signal_msi(msi) {
                Ok(_) => {}
                Err(e) => tracing::warn!(err = %e, "signal_msi failed"),
            }
        }
    }

    /// Shared framebuffer of the display device (if a display is configured), for a VNC backend.
    pub fn display_fb(&self) -> Option<virtio_gpu::SharedFb> {
        self.display_fb.clone()
    }

    /// Ask the guest to give back `pages` pages via virtio-balloon (no-op if balloon is disabled).
    /// This writes config `num_pages` and raises a config interrupt; the guest's balloon driver then
    /// inflates on its own. Drive it from a host loop / metrics threshold for memory overcommit.
    pub fn request_balloon(&mut self, pages: u32) {
        if let Some(b) = self.balloon.as_mut() {
            b.request_inflate(pages);
        }
    }

    /// Pages the guest has currently ballooned (returned to the host).
    pub fn balloon_actual(&self) -> u32 {
        self.balloon.as_ref().map(|b| b.actual_pages()).unwrap_or(0)
    }

    /// HOT-ADD a block device at the spare slot 6 (requires `machine.hotplug` so the ACPI node exists).
    /// The guest's virtio-mmio driver discovers the new device on its next bus scan / GED event. Returns
    /// an error if hotplug wasn't reserved at boot or a device is already attached.
    pub fn hotplug_disk(
        &mut self,
        ctx: &DevCtx,
        path: &str,
        work_dir: &str,
    ) -> Result<(), VmmError> {
        if self.hot_blk.is_some() {
            return Err(VmmError::Load("hotplug slot 6 already occupied".into()));
        }
        let file = open_disk(path, false, work_dir)
            .map_err(|e| VmmError::Load(format!("hotplug open {path}: {e}")))?;
        let dev = VirtioBlkMmio::new(file, ctx.virtio_irq_base + 6)
            .map_err(|e| VmmError::Load(format!("hotplug blk: {e}")))?;
        self.hot_blk = Some(dev);
        // Nudge the guest to rescan the virtio-mmio bus: raise a GED device-hotplug event (bit 2) and
        // IRQ9, matching qemu's ACPI hotplug notify. The guest's acpi_ged handler reads it.
        self.ged.set_event(1 << 2);
        let _ = ctx.vm.set_irq_line(9, true);
        tracing::info!(path = %path, "hotplug: virtio-blk attached at slot 6");
        Ok(())
    }

    /// HOT-REMOVE the slot-6 block device (the guest should unmount first; we detach the device and the
    /// next MMIO access to the slot returns all-ones as an absent device would).
    pub fn hotunplug_disk(&mut self, ctx: &DevCtx) -> bool {
        if self.hot_blk.take().is_some() {
            self.ged.set_event(1 << 2);
            let _ = ctx.vm.set_irq_line(9, true);
            tracing::info!("hotplug: virtio-blk at slot 6 removed");
            true
        } else {
            false
        }
    }

    /// Shared queue that the VNC backend pushes keyboard/pointer events into; the run loop drains it
    /// into the virtio-input devices. Returned even when input is disabled (pushes are then ignored).
    pub fn input_queue(
        &self,
    ) -> std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<virtio_input::InputEvent>>>
    {
        self.input_events.clone()
    }

    /// Service one vCPU exit against the devices. Called with `&mut self` (the shared machine) from
    /// the vCPU thread that took the exit — the Firecracker/Cloud Hypervisor model: every vCPU thread
    /// services its OWN MMIO/PIO exits against the same devices, no forwarding to another thread.
    fn handle_exit(&mut self, ex: VcpuExit, ctx: &DevCtx) -> ExitAction {
        match ex {
            VcpuExit::IoOut(_a, _d) if tracing::enabled!(tracing::Level::DEBUG) => {
                static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                if N.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 200 {
                    tracing::info!(port = format!("{:#x}", _a), val = ?_d, "IO OUT");
                }
            }
            VcpuExit::IoOut(addr, data) => {
                // = isa-debugcon (0x402): OVMF writes DEBUG()/assert output here ======
                if addr == 0x402 {
                    if let Some(arc) = self.serial.as_ref() {
                        if let Ok(mut f) = arc.lock() {
                            let _ = f.write_all(data);
                            let _ = f.flush();
                        }
                    }
                    return ExitAction::Continue;
                }
                if tracing::enabled!(tracing::Level::DEBUG) && (0x600..=0x60f).contains(&addr) {
                    tracing::info!(port = format!("{:#x}", addr), val = ?data, "PM OUT");
                }
                // = ACPI fixed-hardware PM block (PM1a_EVT 0x600, PM1a_CNT 0x604) =======
                if acpi_pm::AcpiPm::owns(addr) {
                    if data.len() >= 2 && (addr == 0x600 || addr == 0x602 || addr == 0x604) {
                        // 16-bit write at the register base.
                        let v = u16::from_le_bytes([data[0], data[1]]);
                        match addr {
                            0x600 => {
                                self.acpi_pm.write(0x600, v as u8);
                                self.acpi_pm.write(0x601, (v >> 8) as u8);
                            }
                            0x602 => {
                                self.acpi_pm.write(0x602, v as u8);
                                self.acpi_pm.write(0x603, (v >> 8) as u8);
                            }
                            0x604 => self.acpi_pm.write_cnt(v),
                            _ => {}
                        }
                    } else {
                        for (i, &b) in data.iter().enumerate() {
                            self.acpi_pm.write(addr + i as u16, b);
                        }
                    }
                    if self.acpi_pm.power_off {
                        tracing::info!("guest requested ACPI S5 poweroff");
                        return ExitAction::Stop;
                    }
                    return ExitAction::Continue;
                }
                // = ACPI SMI command port (0xB2): ACPI_ENABLE/ACPI_DISABLE =================
                if addr == 0xB2 {
                    if let Some(&b) = data.first() {
                        self.acpi_pm.smi_command(b);
                    }
                    if tracing::enabled!(tracing::Level::DEBUG) {
                        tracing::info!(val = ?data, "SMI_CMD 0xB2");
                    }
                    return ExitAction::Continue;
                }
                // = Port 0x92 (A20 / fast reset): accept silently ======================
                if addr == 0x92 {
                    return ExitAction::Continue;
                }
                // = ISA DMA controller (8237) ==========================================
                if dma::Dma8237::owns(addr) {
                    for &b in data {
                        self.dma.write(addr, b);
                    }
                    return ExitAction::Continue;
                }
                // = CMOS/RTC index (0x70) / data (0x71) =================================
                if addr == 0x70 {
                    if let Some(&b) = data.first() {
                        self.cmos.write_index(b);
                    }
                    return ExitAction::Continue;
                }
                if addr == 0x71 {
                    if let Some(&b) = data.first() {
                        self.cmos.write_data(b);
                    }
                    return ExitAction::Continue;
                }
                // = fw_cfg selector port (0x510): the guest `outw`s the key, so the bytes arrive
                // little-endian (LSB first). Parse LE, not BE. ==========================
                if addr == fw_cfg::SELECTOR_PORT && self.fw_cfg.is_some() {
                    let mut v = 0u16;
                    for (i, &b) in data.iter().take(2).enumerate() {
                        v |= (b as u16) << (8 * i);
                    }
                    self.fw_cfg.as_mut().unwrap().write_selector(v);
                    if tracing::enabled!(tracing::Level::DEBUG) {
                        tracing::info!(key = format!("{:#x}", v), "fw_cfg SELECT");
                    }
                    return ExitAction::Continue;
                }
                // = fw_cfg DMA address register (0x514..0x51b) =========================
                // Firmware writes the HIGH dword to 0x514, then the LOW dword to 0x518, which
                // triggers the transfer. Support the split (two 4-byte) and single 8-byte forms.
                if self.fw_cfg.is_some() && (fw_cfg::DMA_PORT..fw_cfg::DMA_PORT + 8).contains(&addr)
                {
                    if tracing::enabled!(tracing::Level::DEBUG) {
                        tracing::info!(
                            addr = format!("{:#x}", addr),
                            len = data.len(),
                            "fw_cfg DMA WR"
                        );
                    }
                    if data.len() >= 8 && addr == fw_cfg::DMA_PORT {
                        let mut v = 0u64;
                        for (i, &b) in data.iter().take(8).enumerate() {
                            v |= (b as u64) << (8 * i);
                        }
                        let fa = self.fw_cfg.as_mut().unwrap();
                        fa.write_dma(v);
                        fa.dma_transfer(&ctx.memory);
                    } else if data.len() == 4 && addr == fw_cfg::DMA_PORT {
                        let v = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                        if tracing::enabled!(tracing::Level::DEBUG) {
                            tracing::info!(val = format!("{:#x}", v), "DMA HIGH(0x514)");
                        }
                        self.fw_cfg.as_mut().unwrap().set_dma_high(v);
                    } else if data.len() == 4 && addr == fw_cfg::DMA_PORT + 4 {
                        let v = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                        if tracing::enabled!(tracing::Level::DEBUG) {
                            tracing::info!(val = format!("{:#x}", v), "DMA LOW(0x518)");
                        }
                        let fa = self.fw_cfg.as_mut().unwrap();
                        fa.set_dma_low(v);
                        fa.dma_transfer(&ctx.memory);
                    }
                    return ExitAction::Continue;
                }
                // = PCI legacy config mechanism (0xCF8 address latch, 0xCFC data) ==========
                if let Some(br) = self.pci.as_mut() {
                    if addr == pci::CONFIG_ADDRESS && data.len() == 4 {
                        br.addr_latch = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                        if tracing::enabled!(tracing::Level::DEBUG) {
                            tracing::info!(addr = format!("{:#x}", br.addr_latch), "CF8 WR");
                        }
                        return ExitAction::Continue;
                    }
                    if (pci::CONFIG_DATA..pci::CONFIG_DATA + 4).contains(&addr) {
                        let (en, bus, dev, func, reg) = pci::PciBridge::decode_addr(br.addr_latch);
                        if en {
                            // Fold the byte lane (0xCFC..0xCFF) into the config offset and shift
                            // the written value into place, so `outw 0xCFE` targets DeviceID etc.
                            let lane = (addr - pci::CONFIG_DATA) as u8;
                            let coff = reg.wrapping_add(lane);
                            let raw = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                            let val = raw << (8 * lane.min(3) as u32);
                            br.write_config(bus, dev, func, coff, data.len(), val);
                        }
                        return ExitAction::Continue;
                    }
                }
                // = i8254 PIT + i8259 PIC (userspace, split-irqchip) ====================
                if pit_pic::PitPic::owns(addr) {
                    self.pit_pic.write(addr, data.first().copied().unwrap_or(0));
                    return ExitAction::Continue;
                }
                // Route COM1 (0x3F8..0x3FF) through the vm-superio 16550A model. A THR write (offset
                // 0, not DLAB) is forwarded by the crate to the shared serial-log sink; every other
                // register (IER/FCR/LCR/MCR/SCR/DLL/DLM) is latched so a driver that reads it back
                // sees a consistent chip.
                if let Some(off) = uart8250::port_offset(addr) {
                    if tracing::enabled!(tracing::Level::DEBUG) {
                        // Polled 16550A: THR (offset 0) -> serial file; all else ignored. Forces a
                        // driver that would use IRQs onto pure polling (IER always reads 0).
                        if off == 0 {
                            if let Some(arc) = self.serial.as_ref() {
                                if let Ok(mut f) = arc.lock() {
                                    use std::io::Write;
                                    let _ = f.write_all(&data);
                                    let _ = f.flush();
                                }
                            }
                        }
                    } else {
                        for &b in data {
                            self.uart
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .write(off, b);
                        }
                    }
                } else {
                    // Unmodeled port write. These are absorbed (in-kernel PIT/PIC swallow the
                    // legacy ones); we only warn, throttled, so a silent model gap is visible.
                    warn_unmodeled_io("out", addr);
                }
            }
            VcpuExit::IoIn(addr, data) if tracing::enabled!(tracing::Level::DEBUG) => {
                static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                if N.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 200 {
                    tracing::info!(port = format!("{:#x}", addr), len = data.len(), "IO IN");
                }
                let v = match addr {
                    0x3f8 => self
                        .serial_rx
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .pop_front()
                        .unwrap_or(0),
                    0x3fd => {
                        let dr = if self
                            .serial_rx
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .is_empty()
                        {
                            0u8
                        } else {
                            1
                        };
                        0x60 | dr
                    }
                    0x3f8..=0x3ff => 0x60,
                    _ => 0xff,
                };
                for b in data.iter_mut() {
                    *b = v;
                }
            }
            VcpuExit::IoIn(addr, data) => {
                if tracing::enabled!(tracing::Level::DEBUG) {
                    static C: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                    let n = C.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if n % 400000 == 0 {
                        tracing::info!(n, port = format!("{:#x}", addr), "HOT IO IN (sampled)");
                    }
                }
                // = ACPI PM block (0x600-0x60f) debug =================================
                if tracing::enabled!(tracing::Level::DEBUG) && (0x600..=0x60f).contains(&addr) {
                    tracing::info!(port = format!("{:#x}", addr), len = data.len(), "PM IN");
                }
                // = ACPI fixed-hardware PM block reads (PM1a_EVT 0x600, PM1a_CNT 0x604) ==
                if acpi_pm::AcpiPm::owns(addr) {
                    // PM timer overflow flag: the timer is 24-bit; bit 23 was set on the last tick.
                    let overflow = {
                        use std::sync::OnceLock;
                        static START: OnceLock<std::time::Instant> = OnceLock::new();
                        let t0 = START.get_or_init(std::time::Instant::now);
                        let ns = t0.elapsed().as_nanos() as u64;
                        let ticks = (ns * 3_579_545 / 1_000_000_000) as u32;
                        ticks & (1 << 23) != 0
                    };
                    for (i, b) in data.iter_mut().enumerate() {
                        *b = self.acpi_pm.read(addr + i as u16, overflow);
                    }
                    return ExitAction::Continue;
                }
                // = ACPI PM timer (0x608): free-running 3.579545 MHz counter =============
                if addr == 0x608 {
                    use std::sync::OnceLock;
                    static START: OnceLock<std::time::Instant> = OnceLock::new();
                    let t0 = START.get_or_init(std::time::Instant::now);
                    let ns = t0.elapsed().as_nanos() as u64;
                    // PM timer counts at 3.579545 MHz = 3579545 ticks/s. It is a 24-bit
                    // register (qemu acpi_pm_tmr_get(): `return d & 0xffffff`); returning the
                    // full 32-bit counter makes OVMF's MicroSecondDelay arithmetic see a wrapped
                    // value above bit 23 and never terminate its delay loop (measured).
                    let ticks = ((ns * 3_579_545 / 1_000_000_000) as u32) & 0x00FF_FFFF;

                    let bytes = ticks.to_le_bytes();
                    for (i, b) in data.iter_mut().enumerate() {
                        *b = bytes.get(i).copied().unwrap_or(0);
                    }
                    return ExitAction::Continue;
                }
                // = ISA DMA controller (8237) read =====================================
                if dma::Dma8237::owns(addr) {
                    // Port 0x0 (DMA chan0 address) is used by OVMF's early delay loop: it reads the
                    // port twice and needs the two reads to differ. Return a free-running counter
                    // byte for 0x0 so a two-read diff advances; other DMA ports use the device.
                    if addr == 0x0 && tracing::enabled!(tracing::Level::DEBUG) {
                        static CTR: std::sync::atomic::AtomicU8 =
                            std::sync::atomic::AtomicU8::new(0);
                        let v = CTR.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        for b in data.iter_mut() {
                            *b = v;
                        }
                        return ExitAction::Continue;
                    }
                    let v = self.dma.read(addr);
                    for b in data.iter_mut() {
                        *b = v;
                    }
                    return ExitAction::Continue;
                }
                // = CMOS/RTC data read (0x71) ==========================================
                if addr == 0x71 {
                    let v = self.cmos.read_data();
                    for b in data.iter_mut() {
                        *b = v;
                    }
                    return ExitAction::Continue;
                }
                // = fw_cfg data port (0x511): next byte of the selected item ============
                if addr == fw_cfg::DATA_PORT && self.fw_cfg.is_some() {
                    for b in data.iter_mut() {
                        *b = self.fw_cfg.as_mut().unwrap().read_data_keyed();
                    }
                    if tracing::enabled!(tracing::Level::DEBUG) {
                        let (k, off) = {
                            let f = self.fw_cfg.as_ref().unwrap();
                            (f.cur_key(), f.cur_offset())
                        };
                        tracing::info!(
                            key = format!("{:#x}", k),
                            off,
                            len = data.len(),
                            "fw_cfg data RD"
                        );
                    }
                    return ExitAction::Continue;
                }
                // = fw_cfg DMA signature read (0x514..0x51b): "QEMU CFG" ================
                if self.fw_cfg.is_some() && (fw_cfg::DMA_PORT..fw_cfg::DMA_PORT + 8).contains(&addr)
                {
                    let rel = (addr - fw_cfg::DMA_PORT) as usize;
                    let sig = fw_cfg::DMA_SIGNATURE.to_be_bytes(); // bytes as laid out in memory
                    for (k, b) in data.iter_mut().enumerate() {
                        *b = sig.get(rel + k).copied().unwrap_or(0);
                    }
                    return ExitAction::Continue;
                }
                // = PCI legacy config data read (0xCFC..0xCFF) ==========================
                if let Some(br) = self.pci.as_mut() {
                    if (pci::CONFIG_DATA..pci::CONFIG_DATA + 4).contains(&addr) {
                        let (en, bus, dev, func, reg) = pci::PciBridge::decode_addr(br.addr_latch);
                        // The port address within 0xCFC..0xCFF selects the byte lane inside the
                        // 32-bit config DWORD. OVMF reads the DeviceID with `inw 0xCFE` (lane 2);
                        // ignoring the lane returned the VendorID instead (measured: it looped
                        // reading 0x8086 as the device id). Fold the lane into the config offset.
                        let lane = (addr - pci::CONFIG_DATA) as u8;
                        let coff = reg.wrapping_add(lane);
                        let v = if en {
                            br.read_config(bus, dev, func, coff, data.len())
                        } else {
                            0xFFFF_FFFF
                        };
                        if tracing::enabled!(tracing::Level::DEBUG) {
                            tracing::info!(
                                b = bus,
                                d = dev,
                                f = func,
                                off = format!("{:#x}", coff),
                                val = format!("{:#x}", v),
                                "CFC RD"
                            );
                        }
                        for (i, b) in data.iter_mut().enumerate() {
                            *b = (v >> (8 * i)) as u8;
                        }
                        return ExitAction::Continue;
                    }
                }
                // A GUEST THAT READS AN UNMAPPED PORT LOOPS FOREVER (the decompressor once polled
                // 0x1021 two million times). COM1 is answered by the 16550A model; every other port
                // returns 0xFF ("nothing there") - the honest value of an absent device - and we
                // warn (throttled) so a model gap is observable instead of a silent stall.
                // i8254 PIT + i8259 PIC reads (userspace, split-irqchip): service via the model.
                if pit_pic::PitPic::owns(addr) {
                    let v = self.pit_pic.read(addr);
                    for b in data.iter_mut() {
                        *b = v;
                    }
                    return ExitAction::Continue;
                }
                if let Some(off) = uart8250::port_offset(addr) {
                    if tracing::enabled!(tracing::Level::DEBUG) {
                        // Polled: LSR(5)=THRE|TEMT (+DR if rx pending); IER(1)=0; RBR(0)=rx byte;
                        // IIR(2)=no-int; else 0.
                        let rxbyte = self
                            .serial_rx
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .pop_front();
                        let v = match off {
                            0 => rxbyte.unwrap_or(0),
                            1 => 0,
                            2 => 0x01,
                            5 => {
                                if rxbyte.is_some() {
                                    0x61
                                } else {
                                    0x60
                                }
                            }
                            _ => 0,
                        };
                        for b in data.iter_mut() {
                            *b = v;
                        }
                        return ExitAction::Continue;
                    }
                    // Move any pending typed input from the serial_rx queue into the UART's RX FIFO
                    // (the crate owns the FIFO, LSR.DR and RBR pop semantics), then read the bank.
                    let incoming: Vec<u8> = {
                        let mut q = self.serial_rx.lock().unwrap_or_else(|e| e.into_inner());
                        if q.is_empty() {
                            Vec::new()
                        } else {
                            q.drain(..).collect()
                        }
                    };
                    let mut u = self.uart.lock().unwrap_or_else(|e| e.into_inner());
                    if !incoming.is_empty() {
                        u.enqueue_input(&incoming);
                    }
                    let v = u.read(off);
                    // Reading IIR (offset 2) acks the serial interrupt: drop the pending IRQ line
                    // so the level-triggered GSI4 can be re-raised on the next event.
                    if off == 2 {
                        u.irq.store(false, std::sync::atomic::Ordering::SeqCst);
                    }
                    for b in data.iter_mut() {
                        *b = v;
                    }
                } else {
                    warn_unmodeled_io("in", addr);
                    for b in data.iter_mut() {
                        *b = 0xff;
                    }
                }
            }
            VcpuExit::MmioRead(addr, data) => {
                // = PCI ECAM window (MCFG): addr encodes bus/dev/fn/reg ==================
                if addr >= ctx.ecam_base && addr < ctx.ecam_base + PCI_ECAM_SIZE {
                    if let Some(br) = self.pci.as_mut() {
                        let o = addr - ctx.ecam_base;
                        let bus = ((o >> 20) & 0xff) as u8;
                        let dev = ((o >> 15) & 0x1f) as u8;
                        let func = ((o >> 12) & 0x7) as u8;
                        // The config-space byte offset is the low 12 bits. Do NOT mask to 0xFC:
                        // firmware reads the 3-byte ClassCode at offset 0x09 (NvmExpressDxe's
                        // Supported()), and a 3-byte read at 0x09 must return pi/sub/cls. Masking
                        // to 0xFC turned 0x09 into 0x08 and returned rev/pi/sub, making the NVMe
                        // class code wrong -> the driver returned UNSUPPORTED and never bound.
                        let reg = (o & 0xfff) as u8;
                        let v = br.read_config(bus, dev, func, reg, data.len());
                        if tracing::enabled!(tracing::Level::DEBUG) {
                            tracing::info!(
                                b = bus,
                                d = dev,
                                f = func,
                                off = format!("{:#x}", reg),
                                val = format!("{:#x}", v),
                                "ECAM RD"
                            );
                        }
                        for (i, b) in data.iter_mut().enumerate() {
                            *b = (v >> (8 * i)) as u8;
                        }
                    } else {
                        for b in data.iter_mut() {
                            *b = 0xff;
                        }
                    }
                    return ExitAction::Continue;
                }
                if tracing::enabled!(tracing::Level::DEBUG) {
                    tracing::info!(
                        addr = format!("{:#x}", addr),
                        len = data.len(),
                        "MMIO READ (all)"
                    );
                }
                // = PCI MMIO BAR read =================================================
                let mmio_hit = self.pci.as_ref().and_then(|br| br.find_mmio(addr));
                if let Some((si, bar, off)) = mmio_hit {
                    if let Some(pb) = self.pci.as_mut() {
                        pb.slots[si].dev_obj.mmio_read(bar, off, &mut data[..]);
                    }
                    if tracing::enabled!(tracing::Level::DEBUG) {
                        tracing::info!(
                            bar,
                            off = format!("{:#x}", off),
                            len = data.len(),
                            "BAR RD"
                        );
                    }
                    return ExitAction::Continue;
                }
                // = ACPI GED (microvm) MMIO: EVT selector + sleep/reset regs ==========
                if ged::Ged::owns(addr) {
                    self.ged.read(addr, &mut data[..]);
                    return ExitAction::Continue;
                }
                // = IOAPIC2 (microvm) userspace model at 0xfed00000 ======================
                if ioapic::IoApic2::owns(addr) {
                    self.ioapic2.read(addr, &mut data[..]);
                    return ExitAction::Continue;
                }
                // = IOAPIC0 (split-irqchip) userspace model at 0xfec00000 ================
                // KVM's split irqchip has no in-kernel IOAPIC0, so the guest's IOAPIC0 MMIO would
                // otherwise read all-ones and be skipped (no route for GSI 0-23, incl. the PIT
                // timer on GSI2). Service the RTE/IOREGSEL window here like qemu does.
                if ctx.split_irqchip && self.ioapic0.owns_addr(addr) {
                    self.ioapic0.read(addr, &mut data[..]);
                    return ExitAction::Continue;
                }
                // = TPM 2.0 TIS MMIO (0xFED40000) ==================================
                let tpm_off = addr.wrapping_sub(TPM_TIS_ADDR);
                if tpm_off < TPM_TIS_LEN && self.tpm.is_some() {
                    if let Some(t) = self.tpm.as_mut() {
                        t.read(tpm_off, data);
                    }
                    return ExitAction::Continue;
                }
                let gpu_off = addr.wrapping_sub(VIRTIO_GPU_ADDR);
                let net_off = addr.wrapping_sub(VIRTIO_NET_ADDR);
                let blk_off = addr.wrapping_sub(VIRTIO_MMIO_ADDR);
                let kbd_off = addr.wrapping_sub(VIRTIO_INPUT_KBD_ADDR);
                let tab_off = addr.wrapping_sub(VIRTIO_INPUT_TAB_ADDR);
                let balloon_off = addr.wrapping_sub(VIRTIO_BALLOON_ADDR);
                let hot_off = addr.wrapping_sub(VIRTIO_HOTPLUG_ADDR);
                if gpu_off < VIRTIO_MMIO_LEN && self.gpu.is_some() {
                    if let Some(g) = self.gpu.as_ref() {
                        g.read(gpu_off, data);
                    }
                } else if kbd_off < VIRTIO_MMIO_LEN && self.input_kbd.is_some() {
                    if let Some(k) = self.input_kbd.as_ref() {
                        k.read(kbd_off, data);
                    }
                } else if tab_off < VIRTIO_MMIO_LEN && self.input_tab.is_some() {
                    if let Some(t) = self.input_tab.as_ref() {
                        t.read(tab_off, data);
                    }
                } else if balloon_off < VIRTIO_MMIO_LEN && self.balloon.is_some() {
                    if let Some(b) = self.balloon.as_ref() {
                        b.read(balloon_off, data);
                    }
                } else if hot_off < VIRTIO_MMIO_LEN && self.hot_blk.is_some() {
                    if let Some(b) = self.hot_blk.as_ref() {
                        b.read(hot_off, data);
                    }
                } else if net_off < VIRTIO_MMIO_LEN && self.net.is_some() {
                    if let Some(n) = self.net.as_ref() {
                        n.read(net_off, data);
                    }
                    if tracing::enabled!(tracing::Level::DEBUG) {
                        tracing::info!(
                            off = format!("{:#x}", net_off),
                            val = format!(
                                "{:#x}",
                                data.iter().rev().fold(0u32, |a, &b| (a << 8) | b as u32)
                            ),
                            "NET RD"
                        );
                    }
                } else if blk_off < VIRTIO_MMIO_LEN {
                    if let Some(blk) = self.blk.as_ref() {
                        blk.read(blk_off, data);
                    } else {
                        for b in data.iter_mut() {
                            *b = 0;
                        }
                    }
                } else {
                    for b in data.iter_mut() {
                        *b = 0xff;
                    }
                }
            }
            VcpuExit::MmioWrite(addr, data) => {
                // = PCI ECAM window write =============================================
                if addr >= ctx.ecam_base && addr < ctx.ecam_base + PCI_ECAM_SIZE {
                    if let Some(br) = self.pci.as_mut() {
                        let o = addr - ctx.ecam_base;
                        let bus = ((o >> 20) & 0xff) as u8;
                        let dev = ((o >> 15) & 0x1f) as u8;
                        let func = ((o >> 12) & 0x7) as u8;
                        // Keep the exact byte offset (see the read path); masking to 0xFC broke
                        // 3-byte ClassCode accesses (NvmExpressDxe Supported()).
                        let reg = (o & 0xfff) as u8;
                        let mut v = [0u8; 4];
                        for (i, b) in data.iter().take(4).enumerate() {
                            v[i] = *b;
                        }
                        if tracing::enabled!(tracing::Level::DEBUG) {
                            tracing::info!(
                                d = dev,
                                off = format!("{:#x}", reg),
                                val = format!("{:#x}", u32::from_le_bytes(v)),
                                "ECAM WR"
                            );
                        }
                        br.write_config(bus, dev, func, reg, data.len(), u32::from_le_bytes(v));
                    }
                    return ExitAction::Continue;
                }
                // = PCI MMIO BAR access (device registers) =============================
                let mmio_hit = self.pci.as_ref().and_then(|br| br.find_mmio(addr));
                if let Some((si, bar, off)) = mmio_hit {
                    if let Some(pb) = self.pci.as_mut() {
                        pb.slots[si].dev_obj.mmio_write(bar, off, data, &ctx.memory);
                    }
                    if tracing::enabled!(tracing::Level::DEBUG) {
                        tracing::info!(bar, off = format!("{:#x}", off), "BAR WR");
                    }
                    // A BAR write can complete a device command and raise an MSI (e.g. NVMe
                    // doorbell -> command done). Inject it now.
                    self.drain_pci_msi(ctx);
                    return ExitAction::Continue;
                }
                // = ACPI GED (microvm) MMIO: EVT selector + sleep/reset regs ==========
                if ged::Ged::owns(addr) {
                    self.ged.write(addr, data);
                    if self.ged.power_off {
                        tracing::info!("guest requested poweroff via ACPI GED");
                        return ExitAction::Stop;
                    }
                    if self.ged.reset {
                        tracing::info!("guest requested reset via ACPI GED (unsupported)");
                        self.ged.reset = false;
                    }
                    return ExitAction::Continue;
                }
                // = IOAPIC2 (microvm) userspace model at 0xfed00000 ======================
                if ioapic::IoApic2::owns(addr) {
                    self.ioapic2.write(addr, data);
                    return ExitAction::Continue;
                }
                // = IOAPIC0 (split-irqchip) userspace model at 0xfec00000 ================
                if ctx.split_irqchip && self.ioapic0.owns_addr(addr) {
                    self.ioapic0.write(addr, data);
                    if tracing::enabled!(tracing::Level::DEBUG) {
                        let v = data
                            .iter()
                            .take(4)
                            .enumerate()
                            .fold(0u32, |a, (i, b)| a | ((*b as u32) << (8 * i)));
                        tracing::info!(
                            addr = format!("{:#x}", addr),
                            val = format!("{:#x}", v),
                            sel = self.ioapic0.sel(),
                            "IOAPIC0 WR"
                        );
                    }
                    return ExitAction::Continue;
                }
                // = TPM 2.0 TIS MMIO (0xFED40000) ==================================
                let tpm_off = addr.wrapping_sub(TPM_TIS_ADDR);
                if tpm_off < TPM_TIS_LEN && self.tpm.is_some() {
                    if let Some(t) = self.tpm.as_mut() {
                        t.write(tpm_off, data);
                    }
                    return ExitAction::Continue;
                }
                let gpu_off = addr.wrapping_sub(VIRTIO_GPU_ADDR);
                let net_off = addr.wrapping_sub(VIRTIO_NET_ADDR);
                let blk_off = addr.wrapping_sub(VIRTIO_MMIO_ADDR);
                let kbd_off = addr.wrapping_sub(VIRTIO_INPUT_KBD_ADDR);
                let tab_off = addr.wrapping_sub(VIRTIO_INPUT_TAB_ADDR);
                let balloon_off = addr.wrapping_sub(VIRTIO_BALLOON_ADDR);
                let hot_off = addr.wrapping_sub(VIRTIO_HOTPLUG_ADDR);
                if gpu_off < VIRTIO_MMIO_LEN && self.gpu.is_some() {
                    if tracing::enabled!(tracing::Level::DEBUG) {
                        let v = if data.len() >= 4 {
                            u32::from_le_bytes([data[0], data[1], data[2], data[3]])
                        } else {
                            data[0] as u32
                        };
                        tracing::info!(
                            off = format!("{:#x}", gpu_off),
                            val = format!("{:#x}", v),
                            "GPU WR"
                        );
                    }
                    if let Some(g) = self.gpu.as_mut() {
                        g.write(gpu_off, data, &ctx.memory);
                    }
                } else if kbd_off < VIRTIO_MMIO_LEN && self.input_kbd.is_some() {
                    if let Some(k) = self.input_kbd.as_mut() {
                        k.write(kbd_off, data, &ctx.memory);
                    }
                } else if tab_off < VIRTIO_MMIO_LEN && self.input_tab.is_some() {
                    if let Some(t) = self.input_tab.as_mut() {
                        t.write(tab_off, data, &ctx.memory);
                    }
                } else if balloon_off < VIRTIO_MMIO_LEN && self.balloon.is_some() {
                    if let Some(b) = self.balloon.as_mut() {
                        b.write(balloon_off, data, &ctx.memory);
                    }
                } else if hot_off < VIRTIO_MMIO_LEN && self.hot_blk.is_some() {
                    if let Some(b) = self.hot_blk.as_mut() {
                        b.write(hot_off, data, &ctx.memory);
                    }
                } else if net_off < VIRTIO_MMIO_LEN && self.net.is_some() {
                    if let Some(n) = self.net.as_mut() {
                        n.write(net_off, data, &ctx.memory);
                    }
                } else if blk_off < VIRTIO_MMIO_LEN {
                    if let Some(b) = self.blk.as_mut() {
                        b.write(blk_off, data, &ctx.memory);
                    }
                }
            }
            VcpuExit::Shutdown => {
                tracing::warn!("guest shutdown (triple fault)");
                return ExitAction::Stop;
            }
            VcpuExit::Hlt => {
                // KVM normally blocks a HLT-ed vCPU in-kernel (kvm_vcpu_block) and wakes it on the next
                // interrupt; a userspace HLT exit is the rare case where it returned instead. Cloud
                // Hypervisor treats this as "KVM should handle it" and does NOT stop the guest. We must
                // NOT stop either: re-enter KVM_RUN so the interrupt (timer/IPI) that is due can be
                // delivered and the guest resumes. Stopping here froze any guest that HLT-ed at "clk:".
                tracing::debug!("guest HLT exit; re-entering KVM_RUN");
            }
            VcpuExit::Debug(_) => {
                // No guest-debug (single-step/HW breakpoints) is armed in normal operation, so
                // this exit should not occur; if it does, just continue.
            }
            VcpuExit::IrqWindowOpen => {
                tracing::debug!("irq window open");
            }
            VcpuExit::Intr => {
                tracing::debug!("guest interrupt window");
            }
            other => {
                let _ = &other;
            }
        }
        ExitAction::Continue
    }

    /// Apply pending assert/deassert actions for every interrupt-capable device to the KVM irq lines.
    /// Called both at the top of the run loop (so an ack/deassert from the previous exit is applied
    /// before KVM_RUN) and at the bottom (so newly raised interrupts are asserted promptly).
    fn drive_irq_lines(&mut self, ctx: &DevCtx) {
        // TPM 2.0 TIS interrupt: on GSI 8 (in-kernel IOAPIC0, both ACPI-on and acpi=off). Driven before
        // the virtio-mmio block below, which may `return` early on the ioapic2 layout.
        if let Some(t) = self.tpm.as_mut() {
            if std::mem::take(&mut t.deassert) {
                let _ = ctx.vm.set_irq_line(TPM_TIS_GSI, false);
            } else if t.irq_pending {
                let _ = ctx.vm.set_irq_line(TPM_TIS_GSI, true);
            }
        }
        // Service a pending hotplug request (the daemon can't touch `&mut MicroVm`; the run loop can).
        if let Some(path) = HOTPLUG_REQ.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let wd = ctx
                .serial_path_for_tick
                .clone()
                .and_then(|p| {
                    std::path::Path::new(&p)
                        .parent()
                        .map(|d| d.to_string_lossy().into_owned())
                })
                .unwrap_or_else(|| "/tmp".into());
            if path.is_empty() {
                self.hotunplug_disk(ctx);
            } else if let Err(e) = self.hotplug_disk(ctx, &path, &wd) {
                tracing::warn!(err = %e, "hotplug failed");
            }
        }
        // Pump frames the TAP reader thread received into the guest RX queue. This must run before the
        // net IRQ delivery below so a freshly-queued frame asserts the line in the same pass. When
        // there is no tap backend this is a cheap no-op.
        if self.net.is_some() {
            let mem = ctx.memory.clone();
            if let Some(n) = self.net.as_mut() {
                if n.pump_tap_rx(&mem) {
                    n.irq_pending = true;
                }
            }
        }
        // Drain VNC input events into the virtio-input devices and deliver them to the guest.
        if self.input_kbd.is_some() || self.input_tab.is_some() {
            let evs: Vec<virtio_input::InputEvent> = {
                let mut q = self.input_events.lock().unwrap_or_else(|e| e.into_inner());
                q.drain(..).collect()
            };
            for ev in evs {
                // Pointer/ABS events go to the tablet; key events to the keyboard.
                if ev.type_ == 0x03 /* EV_ABS */ || ev.type_ == 0x02
                /* EV_REL */
                {
                    if let Some(t) = self.input_tab.as_mut() {
                        t.pending.push_back(ev);
                    }
                    if let Some(k) = self.input_kbd.as_mut() {
                        k.pending.push_back(ev);
                    }
                } else {
                    if let Some(k) = self.input_kbd.as_mut() {
                        k.pending.push_back(ev);
                    }
                    if let Some(t) = self.input_tab.as_mut() {
                        t.pending.push_back(ev);
                    }
                }
            }
            let mem = ctx.memory.clone();
            let mut kbd_irq = false;
            let mut tab_irq = false;
            if let Some(k) = self.input_kbd.as_mut() {
                kbd_irq = k.flush_events(&mem);
            }
            if let Some(t) = self.input_tab.as_mut() {
                tab_irq = t.flush_events(&mem);
            }
            // Deliver a level interrupt on the input GSIs. GSI<24 (acpi=off, in-kernel IOAPIC0) uses
            // KVM_IRQ_LINE; GSI>=24 (ACPI-on, our ioapic2) must be injected as an MSI through the
            // guest-programmed IOAPIC2 redirection entry, exactly like blk/net/gpu — KVM's in-kernel
            // irqchip has no route for those. The latch avoids re-injecting while the level is high.
            let kbd_gsi = ctx.virtio_irq_base + 3;
            let tab_gsi = ctx.virtio_irq_base + 4;
            if kbd_irq {
                if kbd_gsi >= 24 {
                    if let Some((addr, data)) = self.ioapic2.msi_for_gsi(kbd_gsi, true) {
                        let msi = kvm_bindings::kvm_msi {
                            address_lo: (addr & 0xffff_ffff) as u32,
                            address_hi: (addr >> 32) as u32,
                            data,
                            flags: 0,
                            devid: 0,
                            pad: [0; 12],
                        };
                        if ctx.vm.signal_msi(msi).is_ok() {
                            self.virtio_msi_latch[3] = true;
                        }
                    }
                } else {
                    let _ = ctx.vm.set_irq_line(kbd_gsi, true);
                }
            }
            if tab_irq {
                if tab_gsi >= 24 {
                    if let Some((addr, data)) = self.ioapic2.msi_for_gsi(tab_gsi, true) {
                        let msi = kvm_bindings::kvm_msi {
                            address_lo: (addr & 0xffff_ffff) as u32,
                            address_hi: (addr >> 32) as u32,
                            data,
                            flags: 0,
                            devid: 0,
                            pad: [0; 12],
                        };
                        if ctx.vm.signal_msi(msi).is_ok() {
                            self.virtio_msi_latch[4] = true;
                        }
                    }
                } else {
                    let _ = ctx.vm.set_irq_line(tab_gsi, true);
                }
            }
            if self.input_kbd.as_ref().map(|k| k.deassert).unwrap_or(false) {
                if kbd_gsi >= 24 {
                    self.virtio_msi_latch[3] = false;
                } else {
                    let _ = ctx.vm.set_irq_line(kbd_gsi, false);
                }
                if let Some(k) = self.input_kbd.as_mut() {
                    k.deassert = false;
                }
            }
            if self.input_tab.as_ref().map(|t| t.deassert).unwrap_or(false) {
                if tab_gsi >= 24 {
                    self.virtio_msi_latch[4] = false;
                } else {
                    let _ = ctx.vm.set_irq_line(tab_gsi, false);
                }
                if let Some(t) = self.input_tab.as_mut() {
                    t.deassert = false;
                }
                if let Some(t) = self.input_tab.as_mut() {
                    t.deassert = false;
                }
            }
        }
        // COM1 serial IRQ (GSI4): the guest's serial driver uses TX-empty/RX interrupts (qemu drives
        // IRQ4 ~21k times per boot). vm-superio's Trigger sets `uart.irq`; drive the level line here
        // and it is lowered when the guest reads IIR. Without this the console write blocks the guest.
        {
            static SER_IRQ: std::sync::atomic::AtomicBool =
                std::sync::atomic::AtomicBool::new(false);
            let want = self
                .uart
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .irq
                .load(std::sync::atomic::Ordering::SeqCst);
            let had = SER_IRQ.swap(want, std::sync::atomic::Ordering::SeqCst);
            if want != had {
                if ctx.split_irqchip {
                    // No in-kernel IOAPIC0 under split, so KVM_IRQ_LINE(4) is a no-op. Route the serial
                    // IRQ through the guest-programmed userspace IOAPIC0 RTE + KVM_SIGNAL_MSI (edge on
                    // assert). Without this, userspace console I/O (systemd/agetty) blocks — the kernel
                    // console is polled and kept working, but userspace tty I/O needs IRQ4.
                    if want {
                        if let Some((addr, data)) = self.ioapic0.msi_for_gsi(4, true) {
                            let msi = kvm_bindings::kvm_msi {
                                address_lo: (addr & 0xffff_ffff) as u32,
                                address_hi: (addr >> 32) as u32,
                                data,
                                flags: 0,
                                devid: 0,
                                pad: [0; 12],
                            };
                            let _ = ctx.vm.signal_msi(msi);
                        }
                    }
                } else {
                    let _ = ctx.vm.set_irq_line(4, want);
                }
            }
        }

        // (The userspace i8254 PIT / i8259 PIC tick is serviced in the run loop, not here, so it can
        // inject a real IRQ0 via signal_msi and wake an idle vCPU — see the PIT block before vcpu.run().)

        // microvm + ioapic2 (ACPI-on): virtio-mmio devices are on GSIs 24+ (IOAPIC2). KVM's in-kernel
        // irqchip can't route those, so translate the device's level assert into an MSI via the
        // guest-programmed IOAPIC2 RTE and inject with KVM_SIGNAL_MSI.
        if ctx.virtio_irq_base >= 24 {
            // Enter whenever ANY virtio-mmio device is present — NOT only when blk is. A diskless boot
            // (initrd-only, or a net-only guest) still has virtio-net/virtio-gpu IRQs to deliver, and
            // gating this on blk made net RX unreachable on the ioapic2 layout.
            if self.blk.is_some()
                || self.net.is_some()
                || self.gpu.is_some()
                || self.balloon.is_some()
                || self.hot_blk.is_some()
            {
                let balloon_gsi = ctx.virtio_irq_base + 5;
                let hot_gsi = ctx.virtio_irq_base + 6;
                let devs: [(usize, u32, bool, bool); 5] = [
                    (
                        0,
                        VIRTIO_GSI,
                        self.blk.as_ref().map(|b| b.irq_pending).unwrap_or(false),
                        self.blk.as_ref().map(|b| b.deassert).unwrap_or(false),
                    ),
                    (
                        1,
                        VIRTIO_NET_GSI,
                        self.net.as_ref().map(|n| n.irq_pending).unwrap_or(false),
                        self.net.as_ref().map(|n| n.deassert).unwrap_or(false),
                    ),
                    (
                        2,
                        VIRTIO_GPU_GSI,
                        self.gpu
                            .as_ref()
                            .map(|g| g.core.irq_pending)
                            .unwrap_or(false),
                        self.gpu.as_ref().map(|g| g.core.deassert).unwrap_or(false),
                    ),
                    (
                        3,
                        balloon_gsi,
                        self.balloon
                            .as_ref()
                            .map(|b| b.irq_pending)
                            .unwrap_or(false),
                        self.balloon.as_ref().map(|b| b.deassert).unwrap_or(false),
                    ),
                    (
                        4,
                        hot_gsi,
                        self.hot_blk
                            .as_ref()
                            .map(|b| b.irq_pending)
                            .unwrap_or(false),
                        self.hot_blk.as_ref().map(|b| b.deassert).unwrap_or(false),
                    ),
                ];
                if let Some(b) = self.blk.as_mut() {
                    std::mem::take(&mut b.deassert);
                }
                if let Some(n) = self.net.as_mut() {
                    std::mem::take(&mut n.deassert);
                }
                if let Some(g) = self.gpu.as_mut() {
                    std::mem::take(&mut g.core.deassert);
                }
                if let Some(b) = self.balloon.as_mut() {
                    std::mem::take(&mut b.deassert);
                }
                if let Some(b) = self.hot_blk.as_mut() {
                    std::mem::take(&mut b.deassert);
                }
                for (i, gsi, pending, deassert) in devs {
                    if deassert {
                        self.virtio_msi_latch[i] = false;
                    }
                    if pending && !deassert && !self.virtio_msi_latch[i] {
                        if let Some((addr, data)) = self.ioapic2.msi_for_gsi(gsi, true) {
                            let msi = kvm_bindings::kvm_msi {
                                address_lo: (addr & 0xffff_ffff) as u32,
                                address_hi: (addr >> 32) as u32,
                                data,
                                flags: 0,
                                devid: 0,
                                pad: [0; 12],
                            };
                            let _ = ctx.vm.signal_msi(msi);
                            self.virtio_msi_latch[i] = true;
                        }
                    }
                }
                return;
            }
        } else if ctx.split_irqchip {
            // SPLIT-IRQCHIP + virtio on GSI 5..7: there is NO in-kernel IOAPIC0, so neither the irqfd
            // nor KVM_IRQ_LINE reaches the guest (the completion is silently dropped — the guest then
            // hangs on its first virtio-blk read, right after "clk:", waiting to mount root). Deliver
            // the completion through the USERSPACE IOAPIC0 the guest programs: read its RTE for this GSI
            // and KVM_SIGNAL_MSI the vector. Edge-latched so a level assert injects once per completion.
            if self.blk.is_some()
                || self.net.is_some()
                || self.gpu.is_some()
                || self.balloon.is_some()
                || self.hot_blk.is_some()
            {
                let base = ctx.virtio_irq_base;
                let devs: [(usize, u32, bool, bool); 5] = [
                    (
                        0,
                        base,
                        self.blk.as_ref().map(|b| b.irq_pending).unwrap_or(false),
                        self.blk.as_ref().map(|b| b.deassert).unwrap_or(false),
                    ),
                    (
                        1,
                        base + 1,
                        self.net.as_ref().map(|n| n.irq_pending).unwrap_or(false),
                        self.net.as_ref().map(|n| n.deassert).unwrap_or(false),
                    ),
                    (
                        2,
                        base + 2,
                        self.gpu
                            .as_ref()
                            .map(|g| g.core.irq_pending)
                            .unwrap_or(false),
                        self.gpu.as_ref().map(|g| g.core.deassert).unwrap_or(false),
                    ),
                    (
                        3,
                        base + 5,
                        self.balloon
                            .as_ref()
                            .map(|b| b.irq_pending)
                            .unwrap_or(false),
                        self.balloon.as_ref().map(|b| b.deassert).unwrap_or(false),
                    ),
                    (
                        4,
                        base + 6,
                        self.hot_blk
                            .as_ref()
                            .map(|b| b.irq_pending)
                            .unwrap_or(false),
                        self.hot_blk.as_ref().map(|b| b.deassert).unwrap_or(false),
                    ),
                ];
                if let Some(b) = self.blk.as_mut() {
                    std::mem::take(&mut b.deassert);
                }
                if let Some(n) = self.net.as_mut() {
                    std::mem::take(&mut n.deassert);
                }
                if let Some(g) = self.gpu.as_mut() {
                    std::mem::take(&mut g.core.deassert);
                }
                if let Some(b) = self.balloon.as_mut() {
                    std::mem::take(&mut b.deassert);
                }
                if let Some(b) = self.hot_blk.as_mut() {
                    std::mem::take(&mut b.deassert);
                }
                for (i, gsi, pending, deassert) in devs {
                    if deassert {
                        self.virtio_msi_latch[i] = false;
                    }
                    if pending && !deassert && !self.virtio_msi_latch[i] {
                        if let Some((addr, data)) = self.ioapic0.msi_for_gsi(gsi, true) {
                            let msi = kvm_bindings::kvm_msi {
                                address_lo: (addr & 0xffff_ffff) as u32,
                                address_hi: (addr >> 32) as u32,
                                data,
                                flags: 0,
                                devid: 0,
                                pad: [0; 12],
                            };
                            let _ = ctx.vm.signal_msi(msi);
                            self.virtio_msi_latch[i] = true;
                        }
                    }
                }
                return;
            }
        } else {
            // virtio on GSI 5..7 (in-kernel IOAPIC0): drive the level lines via KVM_IRQ_LINE as a
            // belt-and-suspenders alongside the irqfd completion signals (both target the same GSI; the
            // kernel coalesces). balloon/hotplug have no irqfd and rely on this path alone.
            if let Some(b) = self.blk.as_mut() {
                if std::mem::take(&mut b.deassert) {
                    let _ = ctx.vm.set_irq_line(ctx.virtio_irq_base, false);
                } else if b.irq_pending {
                    let _ = ctx.vm.set_irq_line(ctx.virtio_irq_base, true);
                }
            }
            if let Some(net) = self.net.as_mut() {
                if std::mem::take(&mut net.deassert) {
                    let _ = ctx.vm.set_irq_line(ctx.virtio_irq_base + 1, false);
                } else if net.irq_pending {
                    let _ = ctx.vm.set_irq_line(ctx.virtio_irq_base + 1, true);
                }
            }
            if let Some(gpu) = self.gpu.as_mut() {
                if std::mem::take(&mut gpu.core.deassert) {
                    let _ = ctx.vm.set_irq_line(ctx.virtio_irq_base + 2, false);
                } else if gpu.core.irq_pending {
                    let _ = ctx.vm.set_irq_line(ctx.virtio_irq_base + 2, true);
                }
            }
            if let Some(balloon) = self.balloon.as_mut() {
                if std::mem::take(&mut balloon.deassert) {
                    let _ = ctx.vm.set_irq_line(ctx.virtio_irq_base + 5, false);
                } else if balloon.irq_pending {
                    let _ = ctx.vm.set_irq_line(ctx.virtio_irq_base + 5, true);
                }
            }
            if let Some(h) = self.hot_blk.as_mut() {
                if std::mem::take(&mut h.deassert) {
                    let _ = ctx.vm.set_irq_line(ctx.virtio_irq_base + 6, false);
                } else if h.irq_pending {
                    let _ = ctx.vm.set_irq_line(ctx.virtio_irq_base + 6, true);
                }
            }
            if self.blk.is_some() {
                return;
            }
        }
        if let Some(net) = self.net.as_mut() {
            if std::mem::take(&mut net.deassert) {
                let _ = ctx.vm.set_irq_line(VIRTIO_NET_GSI, false);
            } else if net.irq_pending {
                let _ = ctx.vm.set_irq_line(VIRTIO_NET_GSI, true);
            }
        }
        if let Some(gpu) = self.gpu.as_mut() {
            if std::mem::take(&mut gpu.core.deassert) {
                let _ = ctx.vm.set_irq_line(VIRTIO_GPU_GSI, false);
            } else if gpu.core.irq_pending {
                let _ = ctx.vm.set_irq_line(VIRTIO_GPU_GSI, true);
            }
        }
        if let Some(br) = self.pci.as_mut() {
            for slot in br.slots.iter_mut() {
                let (assert, deassert) = slot.dev_obj.irq_actions();
                let gsi = slot.dev_obj.gsi().unwrap_or(PCI_BLK_GSI);
                if deassert {
                    let _ = ctx.vm.set_irq_line(gsi, false);
                } else if assert {
                    let _ = ctx.vm.set_irq_line(gsi, true);
                }
            }
        }
    }
}

pub struct MicroVm {
    _kvm: Kvm,
    vm: std::sync::Arc<kvm_ioctls::VmFd>,
    memory: Arc<GuestMemoryMmap>,
    /// Backing store for the OVMF firmware region (slot 1), kept alive for the VM's lifetime.
    _fw_memory: Option<Arc<GuestMemoryMmap>>,
    split_irqchip: bool,
    /// Base GSI of the virtio-mmio transports: 24 (ioapic2, ACPI-on) or 5 (acpi=off). Run() uses it to
    /// decide irqfd (GSI<24, in-kernel IOAPIC0) vs KVM_SIGNAL_MSI (GSI>=24, userspace IOAPIC2).
    virtio_irq_base: u32,
    /// The ECAM (MMCONFIG) base address the machine advertises in MCFG, so the MMIO handler decodes
    /// the same window the guest was told about (microvm: 0xB0000000, pc: 0xE0000000).
    ecam_base: u64,
    /// The console log path, so the paced-PIT thread can wait until systemd is up before pulsing.
    serial_path_for_tick: Option<String>,
    /// Which boot protocol the loaded kernel uses; the run loop picks the entry point accordingly.
    kernel_format: KernelFormat,
    /// The RIP the vCPU must start at (bzImage 64-bit entry, or the PVH 32-bit entry).
    entry_rip: u64,
    /// Number of vCPUs to run (BSP + APs). APs are spawned as bare KVM_RUN threads.
    vcpus: u8,
    /// Bring up secondary vCPUs (APIC INIT/SIPI). From `machine.smp`.
    smp: bool,
    /// The devices and their shared state (CH-style DeviceManager): every vCPU services its own
    /// MMIO/PIO exits against this set under a short lock, so an AP never forwards to the BSP.
    devices: std::sync::Arc<std::sync::Mutex<Devices>>,
    /// Immutable context the device manager needs (vm fd, memory, IRQ layout).
    ctx: DevCtx,
}

fn kvm_segment_from_gdt(entry: u64, table_index: u8) -> kvm_bindings::kvm_segment {
    let get = |v: u64, shift: u64, mask: u64| ((v & mask) >> shift) as u32;
    let base: u64 = ((entry & 0xFF00_0000_0000_0000) >> 32)
        | ((entry & 0x0000_00FF_0000_0000) >> 16)
        | ((entry & 0x0000_0000_FFFF_0000) >> 16);
    let mut limit = (((entry & 0x000F_0000_0000_0000) >> 32) | (entry & 0xFFFF)) as u32;
    let g = ((entry >> 55) & 1) as u8;
    if g == 1 {
        limit = (limit << 12) | 0xFFF;
    }
    let p = ((entry >> 47) & 1) as u8;
    kvm_bindings::kvm_segment {
        base,
        limit,
        selector: (table_index as u16) * 8,
        type_: ((entry >> 40) & 0xF) as u8,
        present: p,
        dpl: ((entry >> 45) & 0x3) as u8,
        db: ((entry >> 54) & 1) as u8,
        s: ((entry >> 44) & 1) as u8,
        l: ((entry >> 53) & 1) as u8,
        g,
        avl: ((entry >> 52) & 1) as u8,
        padding: 0,
        unusable: if p == 0 { 1 } else { 0 },
    }
}

fn gdt_entry(flags: u16, base: u32, limit: u32) -> u64 {
    ((u64::from(base) & 0xff00_0000) << (56 - 24))
        | ((u64::from(flags) & 0x0000_f0ff) << 40)
        | ((u64::from(limit) & 0x000f_0000) << (48 - 16))
        | ((u64::from(base) & 0x00ff_ffff) << 16)
        | (u64::from(limit) & 0x0000_ffff)
}

/// Set up the in-kernel irqchip, x2APIC caps, PIT and GSI routing. Shared by the microvm and pc
/// constructors. MEASURED: the PIT is required (the kernel calibrates TSC against it) and GSI routing
/// is required (without it IRQFD/IRQ_LINE go nowhere).
fn setup_irqchip(
    vm: &kvm_ioctls::VmFd,
    max_vcpu_id: u64,
    cfg: &MachineConfig,
) -> Result<(), VmmError> {
    let use_split = cfg.irqchip == easyemu_config::Irqchip::Split;
    // in-kernel irqchip + IOAPIC + PIT. THE PIT IS NOT OPTIONAL: MEASURED, without it the kernel
    // stalls at `tsc: Unable to calibrate against PIT` / `No reference (HPET/PMTIMER) available`
    // and never reaches userspace - it needs a timer to calibrate the TSC.
    if true {
        // KVM_CAP_SPLIT_IRQCHIP (userspace PIC/IOAPIC + in-kernel LAPIC) is an ALTERNATIVE to
        // KVM_CREATE_IRQCHIP — enabling it after create_irq_chip returns EEXIST. qemu microvm uses this by
        // default (default_kernel_irqchip_split=true), and in this pod it is what lets -smp 2 boot to login
        // (our in-kernel-irqchip path freezes at kernel_init_freeable). Selected by `machine.irqchip`.
        if use_split {
            // ORDER MATTERS (Cloud Hypervisor create_hypervisor_vm does identity-map -> tss -> split in that
            // order): set the identity-map and real-mode TSS addresses BEFORE enabling split-irqchip. With
            // split-irqchip KVM keeps the realmode/BIOS INT emulation, which needs the TSS page; setting
            // them after the split cap (as we did) could leave that path unconfigured. Same constants as
            // qemu/CH (KVM_IDENTITY_MAP_START=0xfffbc000, KVM_TSS_START=0xfffbd000).
            let identity: u64 = 0xfffbc000;
            let tss: u64 = 0xfffbd000;
            let _ = vm.set_identity_map_address(identity);
            let _ = vm.set_tss_address(tss as usize);
            // Enable before any vCPU. args[0] = number of GSI lines routed to the userspace IOAPIC.
            let mut caps: kvm_bindings::kvm_enable_cap = Default::default();
            caps.cap = kvm_bindings::KVM_CAP_SPLIT_IRQCHIP;
            caps.args[0] = 24;
            vm.enable_cap(&caps)
                .map_err(|e| VmmError::Kvm(format!("SPLIT_IRQCHIP: {e}")))?;
            tracing::info!("KVM_CAP_SPLIT_IRQCHIP enabled (userspace IOAPIC, 24 lines)");
        } else {
            vm.create_irq_chip()
                .map_err(|e| VmmError::Kvm(e.to_string()))?;
        }
        // = MODERN x2APIC ONLY: no legacy xAPIC/MMIO path =============================
        // easyemu targets only the modern interrupt model. Enable KVM's x2APIC API with 32-bit
        // IDs so the guest's `x2apic enabled` mode is fully supported, and pin the max APIC id
        // to our single vCPU (id 0) so CPUID, MADT and the vCPUs all agree.
        {
            let mut cap: kvm_bindings::kvm_enable_cap = Default::default();
            cap.cap = kvm_bindings::KVM_CAP_X2APIC_API;
            // KVM_X2APIC_API_USE_32BIT_IDS (1<<0) | KVM_X2APIC_API_DISABLE_BROADCAST_QUIRK (1<<1)
            cap.args[0] = 0b11;
            if std::env::var("EASYEMU_NO_X2APIC").is_ok() {
                tracing::warn!("KVM_CAP_X2APIC_API SKIPPED (exp)");
            } else {
                match vm.enable_cap(&cap) {
                    Ok(()) => tracing::info!("KVM_CAP_X2APIC_API enabled"),
                    Err(e) => tracing::warn!("KVM_CAP_X2APIC_API NOT enabled: {e}"),
                }
            }
            let mut cap2: kvm_bindings::kvm_enable_cap = Default::default();
            cap2.cap = kvm_bindings::KVM_CAP_MAX_VCPU_ID;
            // KVM_CREATE_VCPU(id) requires id <= max_vcpu_id. MEASURED: capping this at 1 made
            // create_vcpu(1) fail with EINVAL for the AP thread (SMP). Raise it to the highest vCPU id.
            cap2.args[0] = max_vcpu_id.max(1);
            match vm.enable_cap(&cap2) {
                Ok(()) => tracing::info!(max_vcpu_id = cap2.args[0], "KVM_CAP_MAX_VCPU_ID enabled"),
                Err(e) => {
                    tracing::warn!(max_vcpu_id = cap2.args[0], err = %e, "KVM_CAP_MAX_VCPU_ID enable failed")
                }
            }
            // TSC-DEADLINE TIMER: a modern per-vCPU clock event on x2APIC + TSC guests. KVM exposes it as a
            // plain capability (checked on the VM fd) — NOT an enable-cap. MEASURED: calling
            // enable_cap(KVM_CAP_TSC_DEADLINE_TIMER) returns EINVAL, so TSC_DEADLINE was never advertised
            // (leaf1 ECX bit24 = 0) and the guest fell back to a PIT/LAPIC tick that does not fire once a
            // second vCPU is up. Checking the extension and advertising the CPUID bit lets the kernel
            // program MSR_IA32_TSCDEADLINE, which KVM arms precisely, so idle vCPUs wake on time (incl. SMP).
            if vm.check_extension_int(kvm_ioctls::Cap::TscDeadlineTimer) > 0
                && std::env::var("EASYEMU_NO_TSD").is_err()
            {
                tracing::info!("KVM_CAP_TSC_DEADLINE_TIMER available");
                TSC_DEADLINE_OK.store(true, std::sync::atomic::Ordering::Relaxed);
            } else {
                tracing::warn!("KVM_CAP_TSC_DEADLINE_TIMER NOT available");
            }
        }
        // qemu always reads the KVM clock after creating the irqchip (kvmclock_create + get_clock). It
        // initializes KVM's in-kernel clock subsystem early; skipping it can leave the LAPIC/timer clock
        // base uninitialized so an idle (HLT) vCPU's one-shot timer never fires. Do the same.
        {
            let _ = vm.get_clock();
        }
        // PIT is required on the in-kernel irqchip path (TSC calibration). With SPLIT_IRQCHIP the in-kernel
        // PIT can't be created (it needs the in-kernel PIC/IOAPIC) -> create_pit2 returns ENOENT.
        if cfg.pit && !use_split {
            // KVM_PIT_SPEAKER_DUMMY: port 0x61 (the PC speaker control) is written by the kernel
            // during timer setup; without this flag that write becomes a VM exit we must handle,
            // and the timer calibration stalls. Firecracker sets exactly this.
            let mut pit = kvm_bindings::kvm_pit_config::default();
            pit.flags = kvm_bindings::KVM_PIT_SPEAKER_DUMMY;
            vm.create_pit2(pit)
                .map_err(|e| VmmError::Kvm(e.to_string()))?;
        }
        // GSI routing (needed with in-kernel irqchip so GSI0/1/2 and the IOAPIC pins are wired):
        // qemu installs this; without it a GSI may have no route and IRQFD/IRQ_LINE go nowhere.
        // With SPLIT_IRQCHIP the PIC/IOAPIC are in userspace, so IRQCHIP routing returns ENOENT — skip it
        // (the userspace IOAPIC would service GSIs 0-23 instead).
        if !use_split {
            const IOAPIC: u32 = 2;
            let mut routes: Vec<(u32, u32, u32)> = Vec::new();
            // Every GSI 0..23 -> IOAPIC pin i. This EXACTLY includes GSI2, which the guest routes its
            // IRQ0 timer to via the MADT ISO override (IRQ0->GSI2). The previous version skipped GSI2
            // (`i != 2`) and added GSI0 twice (PIC + IOAPIC) — a malformed table that left the guest's
            // timer line (GSI2) with NO route, so the 8254/PIT tick never reached the guest and its
            // clockevent stopped. A modern x2APIC guest programs the IOAPIC itself; only the IOAPIC
            // routes are needed here (no separate PIC pin routes for the same GSI).
            for i in 0..24u32 {
                routes.push((i, IOAPIC, i));
            }
            let mut routing = kvm_bindings::KvmIrqRouting::new(routes.len())
                .map_err(|e| VmmError::Kvm(e.to_string()))?;
            for (slot, &(gsi, chip, pin)) in routing.as_mut_slice().iter_mut().zip(routes.iter()) {
                slot.gsi = gsi;
                slot.type_ = kvm_bindings::KVM_IRQ_ROUTING_IRQCHIP;
                slot.flags = 0;
                slot.u = kvm_bindings::kvm_irq_routing_entry__bindgen_ty_1 {
                    irqchip: kvm_bindings::kvm_irq_routing_irqchip { irqchip: chip, pin },
                };
            }
            vm.set_gsi_routing(&routing)
                .map_err(|e| VmmError::Kvm(format!("set_gsi_routing: {e}")))?;
            tracing::info!(count = routes.len(), "gsi routing installed");
        } else {
            // SPLIT IRQCHIP: qemu still installs GSI routing — one MSI route per IOAPIC pin (GSI 0..23),
            // each pointing at the BSP LAPIC — because the userspace IOAPIC raises a GSI by SIGNALING that
            // route (KVM_SIGNAL_MSI), and the kernel needs the route to exist to deliver it to a LAPIC
            // (kvm_arch_init_irq_routing "reserve MSI routes for signaling interrupts to the local apics").
            // Without these, a userspace-IOAPIC-delivered interrupt (timer GSI2, serial GSI4, ...) has no
            // route and is dropped, which is how the 2-vCPU boot wedges. We build MSI routes for GSI 0..23.
            let mut entries: Vec<kvm_bindings::kvm_irq_routing_entry> = Vec::new();
            for gsi in 0..24u32 {
                let mut e: kvm_bindings::kvm_irq_routing_entry = Default::default();
                e.gsi = gsi;
                e.type_ = kvm_bindings::KVM_IRQ_ROUTING_MSI;
                e.flags = 0;
                // qemu sets the reserved split MSI routes with address_lo=0/data=0 (a pure reservation;
                // the real address/vector is supplied per-call to KVM_SIGNAL_MSI). Match it.
                e.u.msi = kvm_bindings::kvm_irq_routing_msi {
                    address_lo: 0,
                    address_hi: 0,
                    data: 0,
                    ..Default::default()
                };
                entries.push(e);
            }
            let mut routing = kvm_bindings::KvmIrqRouting::new(entries.len())
                .map_err(|e| VmmError::Kvm(e.to_string()))?;
            for (slot, ent) in routing.as_mut_slice().iter_mut().zip(entries.iter()) {
                *slot = *ent;
            }
            if std::env::var("EASYEMU_NO_SPLIT_ROUTING").is_ok() {
                tracing::info!("split gsi routing SKIPPED (exp)");
            } else {
                vm.set_gsi_routing(&routing)
                    .map_err(|e| VmmError::Kvm(format!("set_gsi_routing(split): {e}")))?;
                tracing::info!("split gsi routing installed (24 MSI routes to LAPIC)");
            }
        }
    }
    Ok(())
}

/// Open a disk for read+write. When `overlay` is true, the guest must NOT mutate the source image, so
/// we make a per-boot copy-on-write copy in `work_dir` and open that. We try a reflink (FICLONE) first
/// (cheap, copy-on-write at the filesystem level) and fall back to a plain copy. MEASURED: the pc path
/// previously opened the source read+write directly, so repeated boots dirtied/shrunk the base image.
fn open_disk_file(path: &str, overlay: bool, work_dir: &str) -> std::io::Result<std::fs::File> {
    if !overlay {
        return std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path);
    }
    let base = std::path::Path::new(path)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "disk.img".into());
    let ov = std::path::Path::new(work_dir).join(format!("{base}.overlay"));
    std::fs::create_dir_all(work_dir)?;
    // (Re)create the overlay each boot so it starts from the pristine source.
    let _ = std::fs::remove_file(&ov);
    let src = std::fs::File::open(path)?;
    let dst = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&ov)?;

    // 1. REFLINK (best): an O(1) copy-on-write clone on btrfs/XFS(reflink). Costs no data copy.
    use std::os::unix::io::AsRawFd;
    const FICLONE: libc::c_ulong = 0x4004_9409;
    // SAFETY: both fds are valid open files owned by the caller; FICLONE takes no user pointer; result is checked.
    let r = unsafe { libc::ioctl(dst.as_raw_fd(), FICLONE as _, src.as_raw_fd()) };
    drop(src);
    drop(dst);
    if r == 0 {
        return std::fs::OpenOptions::new().read(true).write(true).open(&ov);
    }

    // 2. SPARSE copy (fallback): copy only the DATA runs, leaving holes as holes. This is what
    //    `cp --sparse=always` does and is REQUIRED for large sparse images: a plain `std::io::copy`
    //    would turn a 128 GiB-apparent / 33 MiB-allocated disk into a dense 128 GiB file, hanging the
    //    VMM and filling the host. If SEEK_DATA/SEEK_HOLE are unsupported here, we FAIL LOUDLY rather
    //    than fall back to a dense copy — data safety over convenience.
    sparse_copy(std::path::Path::new(path), &ov).map_err(|e| {
        std::io::Error::new(e.kind(), format!(
            "overlay of {path}: reflink unsupported and sparse copy failed ({e}); refusing to do a \
             dense copy of a possibly-sparse disk. Use overlay=false, or a reflink filesystem (btrfs/XFS), \
             or copy the disk yourself with `cp --sparse=always`."))
    })?;
    std::fs::OpenOptions::new().read(true).write(true).open(&ov)
}

/// Copy `src` to `dst` preserving holes using SEEK_DATA/SEEK_HOLE. Writes only real data segments and
/// then `ftruncate`s to the source length so the trailing hole is preserved. Returns an error
/// (EOPNOTSUPP) if the kernel/filesystem does not support hole seeking — the caller turns that into a
/// loud failure instead of silently densifying the image.
fn sparse_copy(src: &std::path::Path, dst: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let mut s = std::fs::File::open(src)?;
    let size = s.metadata()?.len();
    let mut d = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(dst)?;
    let sfd = s.as_raw_fd();
    let dfd = d.as_raw_fd();
    let mut off: i64 = 0;
    let end = size as i64;
    // 1 MiB chunks keep memory bounded while still doing few syscalls on real data.
    const CHUNK: usize = 1 << 20;
    let mut buf = vec![0u8; CHUNK];
    while off < end {
        // SAFETY: lseek on a valid fd with SEEK_DATA/SEEK_HOLE; returns the next boundary or -1 on
        // error (ENXIO = no more data; EINVAL/EOPNOTSUPP = unsupported, treated as an error here).
        let data = unsafe { libc::lseek(sfd, off, libc::SEEK_DATA) };
        if data < 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENXIO) {
                break;
            } // no more data: rest is hole
            return Err(e);
        }
        if data >= end {
            break;
        }
        // SAFETY: same as above; SEEK_HOLE finds the end of this data run.
        let hole = unsafe { libc::lseek(sfd, data, libc::SEEK_HOLE) };
        if hole < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let run_end = hole.min(end);
        let mut pos = data;
        while pos < run_end {
            let want = ((run_end - pos) as usize).min(CHUNK);
            // SAFETY: pread/pwrite with valid fds and a buffer of `want` <= buf.len() bytes.
            let n = unsafe { libc::pread(sfd, buf.as_mut_ptr() as *mut _, want, pos) };
            if n < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if n == 0 {
                break;
            }
            let mut written = 0i64;
            while written < n as i64 {
                // SAFETY: pwrite with a valid dst fd and a source pointer+len that stay inside `buf`
                // (offset `written` in [0, n), length n-written), at a valid file offset.
                let w = unsafe {
                    libc::pwrite(
                        dfd,
                        buf.as_ptr().add(written as usize) as *const _,
                        (n as i64 - written) as usize,
                        pos + written,
                    )
                };
                if w < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                written += w as i64;
            }
            pos += n as i64;
        }
        off = run_end;
    }
    // Preserve the trailing hole / exact length.
    // SAFETY: ftruncate on a valid fd to the source length.
    if unsafe { libc::ftruncate(dfd, end) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    d.sync_all()?;
    Ok(())
}

/// Open a disk as a `Disk` backend: qcow2 by magic (needs no overlay copy — its own COW is the
/// overlay), otherwise a raw file (optionally reflinked/sparse-copied for `overlay`).
fn open_disk(
    path: &str,
    overlay: bool,
    work_dir: &str,
) -> std::io::Result<Box<dyn crate::disk::Disk>> {
    // Sniff the first 4 bytes: qcow2 starts with "QFI\xfb" (0x51 0x46 0x49 0xfb).
    let mut magic = [0u8; 4];
    if let Ok(mut f) = std::fs::File::open(path) {
        use std::io::Read;
        let _ = f.read_exact(&mut magic);
    }
    if magic == [0x51, 0x46, 0x49, 0xfb] {
        if overlay {
            // A qcow2 is already copy-on-write; a reflink/copy overlay would multiply it. Use it directly.
            tracing::info!(path = %path, "qcow2 disk (overlay handled by the format)");
        }
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)?;
        return Ok(Box::new(crate::disk::Qcow2Disk::open(f)?));
    }
    let f = open_disk_file(path, overlay, work_dir)?;
    Ok(Box::new(crate::disk::RawDisk::new(f)?))
}

impl MicroVm {
    /// Shared VNC input queue (delegates to the device set).
    pub fn input_queue(
        &self,
    ) -> std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<virtio_input::InputEvent>>>
    {
        self.devices
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .input_queue()
    }
    /// Shared display framebuffer (delegates to the device set).
    pub fn display_fb(&self) -> Option<virtio_gpu::SharedFb> {
        self.devices
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .display_fb()
    }
    /// Build the VM and load+boot-prep the kernel for a `microvm`. The `pc` machine is rejected here — it is a UEFI
    /// machine that grows its own constructor.
    pub fn create(config: &MachineConfig) -> Result<Self, VmmError> {
        if config.machine != MachineKind::Microvm {
            return Err(VmmError::NotMicrovm(config.machine.clone()));
        }
        let kernel = config
            .kernel
            .as_ref()
            .ok_or_else(|| VmmError::Load("microvm needs a kernel".into()))?;

        // MEMORY IS CONFIG-DRIVEN. (Previously this was a hard-coded 512 MiB constant that ignored
        // config.memory_mib - a real bug. The guest must see exactly the RAM the config asks for.)
        let mem_size: u64 = (config.memory_mib as u64) << 20;
        let mem = Arc::new(
            GuestMemoryMmap::from_ranges(&[(GuestAddress(0), mem_size as usize)])
                .map_err(|e| VmmError::Memory(e.to_string()))?,
        );

        let kvm = Kvm::new().map_err(|e| VmmError::Kvm(e.to_string()))?;
        tracing::info!(
            max_vcpus = kvm.check_extension_int(kvm_ioctls::Cap::MaxVcpus),
            max_vcpu_id = kvm.check_extension_int(kvm_ioctls::Cap::MaxVcpuId),
            "KVM caps"
        );
        let vm = kvm.create_vm().map_err(|e| VmmError::Kvm(e.to_string()))?;
        setup_irqchip(&vm, config.vcpus.max(1) as u64, config)?;
        let region = kvm_bindings::kvm_userspace_memory_region {
            slot: 0,
            guest_phys_addr: 0,
            memory_size: mem_size,
            userspace_addr: mem.get_host_address(GuestAddress(0)).unwrap() as u64,
            flags: 0,
        };
        // SAFETY: `region` describes owned guest memory that outlives the VM; KVM reads it during the call only.
        unsafe {
            vm.set_user_memory_region(region)
                .map_err(|e| VmmError::Kvm(e.to_string()))?
        };

        // = IRQ TOPOLOGY / ACPI MODE (matches qemu hw/i386/microvm.c) ======================
        // With ioapic2 (ACPI-on) virtio-mmio IRQs are on GSIs 24..47; WITHOUT ioapic2 (acpi=off — the
        // layout the Firecracker/MICROVM guest kernels are built for) they stay on virtio_irq_base = 5,
        // and qemu auto-appends "virtio_mmio.device=512@0x..:irq" per transport to the cmdline.
        // `machine.acpi = false` selects the acpi=off layout (MP table + virtio on GSI 5..); ACPI on
        // (default) uses ioapic2/GSI24+.
        let acpi_off = !config.acpi;
        // virtio-mmio lives on GSI 5-7 (< 24, inside the in-kernel IOAPIC0) in BOTH ACPI and acpi=off
        // modes, and completions are delivered via KVM irqfd (the Firecracker / Cloud Hypervisor model:
        // the device writes its irqfd eventfd and KVM injects the guest interrupt directly). We do NOT
        // put virtio on a userspace second IOAPIC (GSI 24+) + KVM_SIGNAL_MSI: that required the BSP run
        // loop to poll and inject, which wedged the guest whenever the BSP was HLT-ed in KVM_RUN.
        let virtio_irq_base: u32 = 5;
        let blk_gsi = virtio_irq_base;
        let net_gsi = virtio_irq_base + 1;
        let gpu_gsi = virtio_irq_base + 2;

        // 1. DETECT THE KERNEL FORMAT AND LOAD IT ============================================
        // Linux publishes a bzImage (MZ header) entered per the 64-bit Linux boot protocol. NetBSD and
        // FreeBSD publish an ELF kernel with a PVH note (XEN_ELFNOTE_PHYS32_ENTRY) entered per the PVH
        // x86/HVM direct boot ABI. Both are firmware-free; we pick by magic number.
        use linux_loader::loader::KernelLoader;
        let mut image = std::fs::File::open(kernel)
            .map_err(|e| VmmError::Load(format!("open {kernel}: {e}")))?;
        let mut magic = [0u8; 4];
        {
            use std::io::Read;
            image
                .read_exact(&mut magic)
                .map_err(|e| VmmError::Load(format!("read {kernel} magic: {e}")))?;
        }
        // Rewind so the loader reads the whole file from the start.
        {
            use std::io::Seek;
            image
                .seek(std::io::SeekFrom::Start(0))
                .map_err(|e| VmmError::Load(format!("seek {kernel}: {e}")))?;
        }
        let is_elf = magic == [0x7f, b'E', b'L', b'F'];
        // An ELF may be a PVH kernel (NetBSD/FreeBSD) or a Multiboot kernel (Unikraft). Multiboot is
        // detected by its header magic+checksum in the first 8 KiB; it is checked FIRST because
        // linux-loader's Elf::load rejects a multiboot ELF32 (`InvalidProgramHeaderSize`).
        let mb_header = if is_elf {
            use std::io::{Read, Seek};
            let mut all = Vec::new();
            let _ = image.seek(std::io::SeekFrom::Start(0));
            let _ = image.read_to_end(&mut all);
            let _ = image.seek(std::io::SeekFrom::Start(0));
            if multiboot::find_header(&all).is_ok() {
                Some(all)
            } else {
                None
            }
        } else {
            None
        };

        let (kernel_format, setup_header, pvh_entry) = if is_elf && mb_header.is_some() {
            // MULTIBOOT: load PT_LOAD segments (ELF32/64) and build multiboot_info.
            let all = mb_header.as_ref().unwrap();
            // Load the initrd high in RAM (page-aligned, below 4G) and pass it as mods[0], because
            // Unikraft's CONFIG_KVM_BOOT_PROTO_MULTIBOOT expects its .cpio initrd as a multiboot module.
            let mut initrd_loc: Option<(u64, u64)> = None;
            if let Some(ipath) = &config.initrd {
                let initrd = std::fs::read(ipath)
                    .map_err(|e| VmmError::Load(format!("initrd {ipath}: {e}")))?;
                let size = initrd.len() as u64;
                if size > 0 {
                    let addr = ((mem_size.saturating_sub(size).saturating_sub(0x10_0000))
                        & !0xFFFu64)
                        & 0xFFFF_FFFFu64;
                    mem.write_slice(&initrd, GuestAddress(addr))
                        .map_err(|e| VmmError::Memory(e.to_string()))?;
                    tracing::info!(
                        addr = format!("{:#x}", addr),
                        size,
                        "loaded multiboot initrd module"
                    );
                    initrd_loc = Some((addr, size));
                }
            }
            let entry = multiboot::load(
                &mem,
                all,
                config.cmdline.as_deref().unwrap_or(""),
                mem_size,
                initrd_loc,
            )
            .map_err(|e| VmmError::Load(format!("multiboot: {e}")))?;
            tracing::info!(
                entry = format!("{:#x}", entry),
                info = format!("{:#x}", multiboot::MB_INFO_ADDR),
                mods = initrd_loc.is_some(),
                "loaded Multiboot kernel"
            );
            (KernelFormat::Multiboot, None, Some(entry))
        } else if is_elf {
            // Detect ELFCLASS32 up front: linux-loader's Elf::load requires ELF64 and rejects ELF32
            // (`InvalidProgramHeaderSize`), but qemu boots a 32-bit PVH kernel (e.g. a `gcc -m32`
            // unikernel with a Xen PHYS32_ENTRY note). Handle ELF32 ourselves via multiboot::load_pvh32.
            let elf32 = {
                use std::io::{Read, Seek, SeekFrom};
                let _ = image.seek(SeekFrom::Start(0));
                let mut h = [0u8; 6];
                let r = image.read_exact(&mut h).is_ok();
                let _ = image.seek(SeekFrom::Start(0));
                r && h[4] == 1
            };
            let entry = if elf32 {
                use std::io::{Read, Seek, SeekFrom};
                let _ = image.seek(SeekFrom::Start(0));
                let mut all = Vec::new();
                let _ = image.read_to_end(&mut all);
                let e = multiboot::load_pvh32(&mem, &all)
                    .map_err(|e| VmmError::Load(format!("PVH32 load: {e}")))?;
                tracing::info!(pvh_entry = format!("{:#x}", e), "loaded ELF32/PVH kernel");
                e
            } else {
                // PVH/ELF: the loader copies each PT_LOAD segment to its p_paddr and reports the PVH
                // 32-bit entry point parsed from the ELF note.
                let loaded = linux_loader::loader::Elf::load(&*mem, None, &mut image, None)
                    .map_err(|e| VmmError::Load(format!("Elf::load: {e:?}")))?;
                let entry = match loaded.pvh_boot_cap {
                linux_loader::loader::elf::PvhBootCapability::PvhEntryPresent(addr) => addr.0,
                other => return Err(VmmError::Load(format!(
                    "ELF kernel has no PVH entry point ({other}); easyemu requires PVH for ELF kernels"))),
            };
                tracing::info!(
                    pvh_entry = format!("{:#x}", entry),
                    kernel_load = format!("{:#x}", loaded.kernel_load.0),
                    "loaded ELF/PVH kernel"
                );
                // = ZERO THE .bss TAIL OF EVERY PT_LOAD ==========================================
                // linux-loader copies only p_filesz bytes per segment; the trailing p_memsz-p_filesz
                // region (.bss) is left as whatever was in guest RAM. MEASURED on FreeBSD: its global
                // `kenvp` (char **) lives in .bss; a non-zero garbage value made kenv_acquire() walk an
                // unterminated environment array and strtoq() spin parsing garbage digits forever - the
                // "100% CPU, no exits" hang. A real loader zeroes BSS; we must too.
                {
                    use std::io::{Read, Seek, SeekFrom};
                    let _ = image.seek(SeekFrom::Start(0));
                    let mut hdr = [0u8; 64];
                    if image.read_exact(&mut hdr).is_ok() && hdr[4] == 2
                    /* ELFCLASS64 */
                    {
                        let e_phoff = virtio_ring::le_u64(&hdr, 32).unwrap_or(0);
                        let e_phentsize = virtio_ring::le_u16(&hdr, 54).unwrap_or(0) as u64;
                        let e_phnum = virtio_ring::le_u16(&hdr, 56).unwrap_or(0) as u64;
                        for i in 0..e_phnum {
                            let mut ph = [0u8; 56];
                            if image
                                .seek(SeekFrom::Start(e_phoff + i * e_phentsize))
                                .is_err()
                            {
                                break;
                            }
                            if image.read_exact(&mut ph).is_err() {
                                break;
                            }
                            let p_type = virtio_ring::le_u32(&ph, 0).unwrap_or(0);
                            if p_type != 1 {
                                continue;
                            } // PT_LOAD
                            let p_offset = virtio_ring::le_u64(&ph, 8).unwrap_or(0);
                            let p_paddr = virtio_ring::le_u64(&ph, 24).unwrap_or(0);
                            let p_filesz = virtio_ring::le_u64(&ph, 32).unwrap_or(0);
                            let p_memsz = virtio_ring::le_u64(&ph, 40).unwrap_or(0);
                            if p_memsz > p_filesz {
                                let start = p_paddr + p_filesz;
                                let len = p_memsz - p_filesz;
                                let _ =
                                    mem.write_slice(&vec![0u8; len as usize], GuestAddress(start));
                            }
                            let _ = p_offset;
                        }
                        tracing::info!("zeroed ELF .bss tails");
                    }
                }
                entry // value of the 64-bit (else) branch
            }; // end elf32/elf64 split; `entry` is now the PVH entry either way
            (KernelFormat::Pvh, None, Some(entry))
        } else {
            // bzImage (MZ). Load per the Linux boot protocol at 1 MiB.
            let loaded = linux_loader::loader::BzImage::load(
                &*mem,
                Some(GuestAddress(KERNEL_LOAD_ADDR)),
                &mut image,
                Some(GuestAddress(0)),
            )
            .map_err(|e| VmmError::Load(format!("BzImage::load: {e:?}")))?;
            let sh = loaded
                .setup_header
                .ok_or_else(|| VmmError::Load("bzImage did not return a setup header".into()))?;
            tracing::info!("loaded bzImage kernel");
            (KernelFormat::BzImage, Some(sh), None)
        };

        // virtio-blk over the first disk, described in ACPI so the guest finds it (no CMDLINE_DEVICES).
        let mut blk: Option<VirtioBlkMmio> = None;
        let mut mmio_devs: Vec<acpi::MmioDev> = Vec::new();
        if let Some(d) = config.disks.first() {
            tracing::info!(path = %d.path, overlay = d.overlay, "opening disk (overlay setup may copy)");
            let file = open_disk(&d.path, d.overlay, &config.work_dir)
                .map_err(|e| VmmError::Load(format!("open disk {}: {e}", d.path)))?;
            blk = Some(
                VirtioBlkMmio::new(file, blk_gsi)
                    .map_err(|e| VmmError::Load(format!("virtio-blk: {e}")))?,
            );
            mmio_devs.push(acpi::MmioDev {
                uid: 0,
                addr: VIRTIO_MMIO_ADDR,
                len: VIRTIO_MMIO_LEN,
                gsi: blk_gsi,
            });
        }
        // = PCI host bridge (q35 prerequisite) ============================================
        // Enabled by `machine.pci`. Exposes a modern virtio-pci-blk on bus 0, dev 2, fn 0, so a guest's
        // PCI core enumerates a real function over legacy 0xCF8/0xCFC.
        let mut pci_bridge: Option<pci::PciBridge> = None;
        if config.pci {
            let mut br = pci::PciBridge::new();
            if let Some(d) = config.disks.first() {
                tracing::info!(path = %d.path, overlay = d.overlay, "opening disk (overlay setup may copy)");
                let file = open_disk_file(&d.path, d.overlay, &config.work_dir)
                    .map_err(|e| VmmError::Load(format!("open disk {}: {e}", d.path)))?;
                let dev = virtio_pci_blk::VirtioPciBlk::new(file, PCI_BLK_GSI)
                    .map_err(|e| VmmError::Load(format!("virtio-pci-blk: {e}")))?;
                br.add(0, 2, 0, Box::new(dev));
            }
            if config.ahci {
                br.add(0, 3, 0, Box::new(ahci::Ahci::new(16)));
            }
            if config.nvme {
                let file = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open("/disks/nvme.raw")
                    .map_err(|e| {
                        VmmError::Load(format!("open /disks/nvme.raw (set by machine.nvme): {e}"))
                    })?;
                let dev =
                    nvme::Nvme::new(file).map_err(|e| VmmError::Load(format!("nvme: {e}")))?;
                br.add(0, 4, 0, Box::new(dev));
            }
            pci_bridge = Some(br);
        }
        // virtio-net over a second virtio-mmio transport, if the config asks for a NIC.
        let mut gpu_dev: Option<VirtioGpuMmio> = None;
        if config.display.is_some() {
            gpu_dev = Some(VirtioGpuMmio::new(gpu_gsi));
            mmio_devs.push(acpi::MmioDev {
                uid: 2,
                addr: VIRTIO_GPU_ADDR,
                len: VIRTIO_MMIO_LEN,
                gsi: gpu_gsi,
            });
        }
        // Optional virtio-input (keyboard + tablet) as extra virtio-mmio slots, only when a display is
        // configured AND `machine.input` is set (the guest kernel needs CONFIG_VIRTIO_INPUT to bind them).
        let mut input_kbd: Option<virtio_input::VirtioInput> = None;
        let mut input_tab: Option<virtio_input::VirtioInput> = None;
        if config.display.is_some() && config.input {
            let kbd = virtio_input::VirtioInput::new(
                virtio_input::InputKind::Keyboard,
                virtio_irq_base + 3,
            );
            let tab = virtio_input::VirtioInput::new(
                virtio_input::InputKind::Tablet,
                virtio_irq_base + 4,
            );
            mmio_devs.push(acpi::MmioDev {
                uid: 3,
                addr: VIRTIO_INPUT_KBD_ADDR,
                len: VIRTIO_MMIO_LEN,
                gsi: virtio_irq_base + 3,
            });
            mmio_devs.push(acpi::MmioDev {
                uid: 4,
                addr: VIRTIO_INPUT_TAB_ADDR,
                len: VIRTIO_MMIO_LEN,
                gsi: virtio_irq_base + 4,
            });
            input_kbd = Some(kbd);
            input_tab = Some(tab);
        }
        // virtio-balloon over slot 5, when requested. Needs the RAM host base (for madvise) and len.
        let mut balloon: Option<virtio_balloon::VirtioBalloonMmio> = None;
        if config.balloon {
            let ram_host = mem
                .get_host_address(GuestAddress(0))
                .map(|p| p as usize)
                .unwrap_or(0);
            let dev =
                virtio_balloon::VirtioBalloonMmio::new(virtio_irq_base + 5, ram_host, mem_size);
            mmio_devs.push(acpi::MmioDev {
                uid: 5,
                addr: VIRTIO_BALLOON_ADDR,
                len: VIRTIO_MMIO_LEN,
                gsi: virtio_irq_base + 5,
            });
            balloon = Some(dev);
        }
        // TPM 2.0 TIS over MMIO, when requested. The TPM implementation is external (swtpm); the VMM
        // connects to its unix socket at <work_dir>/swtpm.sock. The guest's tpm_tis driver binds the
        // MMIO region at 0xFED40000 (described in the DSDT) and drives commands through the FIFO.
        let mut tpm: Option<tpm_tis::TpmTis> = None;
        if config.tpm {
            let sock = format!("{}/swtpm.sock", config.work_dir.trim_end_matches('/'));
            tpm = Some(
                tpm_tis::TpmTis::connect(&sock, TPM_TIS_GSI)
                    .map_err(|e| VmmError::Load(format!("tpm: {e}")))?,
            );
            mmio_devs.push(acpi::MmioDev {
                uid: 7,
                addr: TPM_TIS_ADDR,
                len: TPM_TIS_LEN,
                gsi: TPM_TIS_GSI,
            });
            tracing::info!(sock = %sock, "TPM 2.0 TIS attached (swtpm backend)");
        }
        // Reserve slot 6 in the DSDT for a runtime hot-added block device (no device attached yet).
        if config.hotplug {
            mmio_devs.push(acpi::MmioDev {
                uid: 6,
                addr: VIRTIO_HOTPLUG_ADDR,
                len: VIRTIO_MMIO_LEN,
                gsi: virtio_irq_base + 6,
            });
        }
        let mut net: Option<VirtioNetMmio> = None;
        if let Some(ncfg) = config.net.as_ref() {
            let mut nd = VirtioNetMmio::new(net_gsi);
            // MAC: from config if set, else derive deterministically from the tap name so two instances
            // never share a MAC by accident (the fixed default would collide on a shared L2 segment).
            let mac = if !ncfg.mac.is_empty() {
                parse_mac(&ncfg.mac).unwrap_or_else(|| {
                    tracing::warn!(mac = %ncfg.mac, "invalid MAC in config; deriving from tap name");
                    derive_mac(&ncfg.tap)
                })
            } else {
                derive_mac(&ncfg.tap)
            };
            nd.set_mac(mac);
            tracing::info!(mac = %format_mac(&mac), tap = %ncfg.tap, "virtio-net MAC");
            if ncfg.up {
                // REAL TAP: open the host interface and start the RX reader thread. The reader pushes
                // frames into an inbox and wakes the vCPU; the run loop drains it in drive_irq_lines.
                match tap::Tap::open(&ncfg.tap) {
                    Ok(t) => {
                        tracing::info!(tap = %ncfg.tap, "virtio-net: attached real TAP backend");
                        nd.attach_tap(t);
                        let inbox = nd.rx_inbox.clone().unwrap();
                        nd.tap.as_ref().unwrap().spawn_reader(inbox, wake_bsp);
                    }
                    Err(e) => {
                        // LOUD, not silent: a guest that boots with an unopened tap has no network and
                        // the reason must be in the log, not a hang later.
                        tracing::warn!(tap = %ncfg.tap, err = %e, "virtio-net: could not open TAP; falling back to loopback (no connectivity)");
                    }
                }
            }
            net = Some(nd);
            mmio_devs.push(acpi::MmioDev {
                uid: 1,
                addr: VIRTIO_NET_ADDR,
                len: VIRTIO_MMIO_LEN,
                gsi: net_gsi,
            });
        }
        tracing::info!(mmio = mmio_devs.len(), uids = ?mmio_devs.iter().map(|d| d.uid).collect::<Vec<_>>(), "create: mmio devices");
        // Build + place ACPI (RSDP at 0xE0000, tables at 0xE1000). The kernel finds RSDP by scanning.
        if config.acpi {
            let ecam = if pci_bridge.is_some() {
                Some(acpi::Ecam {
                    base: PCI_ECAM_ADDR,
                    bus_end: 0,
                })
            } else {
                None
            };
            let acpi = acpi::build_with_pci(
                config.vcpus,
                IOAPIC_GSI_BASE,
                &mmio_devs,
                ecam,
                None,
                &[],
                config.tpm,
            );
            mem.write_slice(&acpi.rsdp, GuestAddress(acpi::RSDP_ADDR))
                .map_err(|e| VmmError::Memory(e.to_string()))?;
            mem.write_slice(&acpi.tables, GuestAddress(acpi::TABLES_ADDR))
                .map_err(|e| VmmError::Memory(e.to_string()))?;
        }
        // Legacy MP table for non-ACPI guests (NetBSD/FreeBSD MICROVM kernels). Harmless for Linux.
        if config.mptable {
            mptable::install(&mem, config.vcpus.max(1))?;
        }

        // 2. WRITE THE BOOT PARAMETERS FOR THE CHOSEN PROTOCOL ===============================
        let cmdline = {
            let base = config.cmdline.clone().unwrap_or_default();
            // Only auto-inject when the caller did not already hand-write a virtio_mmio.device hint —
            // otherwise we would append a second (conflicting) hint for the same address (qemu skips
            // this too; a user-supplied hint is authoritative).
            if acpi_off && !base.contains("virtio_mmio.device=") {
                // qemu microvm_fix_kernel_cmdline: append a virtio_mmio.device hint per attached
                // transport so an acpi=off guest (Linux/FreeBSD/NetBSD Firecracker configs) discovers
                // the devices without ACPI. Layout: base+i*512, IRQ = virtio_irq_base + i.
                let mut c = base;
                for (i, present) in [
                    (
                        0u32,
                        !mmio_devs.is_empty() && config.disks.first().is_some(),
                    ),
                    (1u32, net.is_some()),
                    (2u32, gpu_dev.is_some()),
                ] {
                    if present {
                        c.push_str(&format!(
                            " virtio_mmio.device=512@0x{:x}:{}",
                            VIRTIO_MMIO_BASE + (i as u64) * VIRTIO_MMIO_LEN,
                            virtio_irq_base + i,
                        ));
                    }
                }
                c
            } else {
                base
            }
        };
        let entry_rip = match kernel_format {
            // create() (the microvm constructor) never produces Uefi; that is create_pc().
            KernelFormat::Uefi => unreachable!("microvm constructor produced Uefi format"),
            KernelFormat::BzImage => {
                // Zero page (boot_params) at 0x7000: setup header + loader tag + e820.
                let mut params = linux_loader::loader::bootparam::boot_params {
                    hdr: setup_header
                        .ok_or_else(|| VmmError::Load("bzImage has no setup header".into()))?,
                    ..Default::default()
                };
                params.hdr.type_of_loader = 0xff; // "no assigned bootloader id"
                params.hdr.cmd_line_ptr = CMDLINE_ADDR as u32;
                params.hdr.boot_flag = 0xAA55;
                // Load the initrd (if any) high in RAM, page-aligned, and point the kernel at it. The
                // bzImage protocol reads initrd at hdr.ramdisk_image/size. Place it just below the top
                // of RAM (clear of the kernel at 1 MiB and the zero page / cmdline at low memory).
                if let Some(ipath) = &config.initrd {
                    let initrd = std::fs::read(ipath)
                        .map_err(|e| VmmError::Load(format!("initrd {ipath}: {e}")))?;
                    let size = initrd.len() as u64;
                    let top = mem_size;
                    let addr = ((top - size - 0x10_0000) & !0xFFFu64) & 0xFFFF_FFFFu64; // below 4G, page-aligned
                    mem.write_slice(&initrd, GuestAddress(addr))
                        .map_err(|e| VmmError::Memory(e.to_string()))?;
                    params.hdr.ramdisk_image = addr as u32;
                    params.hdr.ramdisk_size = size as u32;
                    tracing::info!(addr = format!("{:#x}", addr), size, "loaded initrd");
                }
                // Point the kernel straight at our RSDP (Firecracker sets this too).
                params.acpi_rsdp_addr = acpi::RSDP_ADDR;
                // e820: low RAM (0..640 KiB) and high RAM from 1 MiB to the top of guest memory.
                add_e820(&mut params, 0, 0x9_FC00, 1)?;
                add_e820(
                    &mut params,
                    KERNEL_LOAD_ADDR,
                    mem_size - KERNEL_LOAD_ADDR,
                    1,
                )?;
                mem.write_obj(params, GuestAddress(ZERO_PAGE_START))
                    .map_err(|e| VmmError::Memory(e.to_string()))?;
                // command line at 0x20000
                if !cmdline.is_empty() {
                    mem.write_slice(cmdline.as_bytes(), GuestAddress(CMDLINE_ADDR))
                        .map_err(|e| VmmError::Memory(e.to_string()))?;
                    mem.write_obj(0u8, GuestAddress(CMDLINE_ADDR + cmdline.len() as u64))
                        .map_err(|e| VmmError::Memory(e.to_string()))?;
                }
                KERNEL_LOAD_ADDR + 0x200
            }
            KernelFormat::Multiboot => {
                // multiboot::load already loaded the segments and wrote multiboot_info + mmap +
                // cmdline; the entry point is all this arm needs to return.
                pvh_entry
                    .ok_or_else(|| VmmError::Load("multiboot kernel has no entry point".into()))?
            }
            KernelFormat::Pvh => {
                // Command line: zero-terminated ASCII, reachable below 1 MiB.
                if !cmdline.is_empty() {
                    mem.write_slice(cmdline.as_bytes(), GuestAddress(PVH_CMDLINE_ADDR))
                        .map_err(|e| VmmError::Memory(e.to_string()))?;
                    mem.write_obj(0u8, GuestAddress(PVH_CMDLINE_ADDR + cmdline.len() as u64))
                        .map_err(|e| VmmError::Memory(e.to_string()))?;
                }
                // hvm_memmap_table_entry array: low RAM window and high RAM (from 1 MiB).
                use linux_loader::loader::elf::start_info::{
                    hvm_memmap_table_entry, hvm_start_info,
                };
                let mut entries: Vec<hvm_memmap_table_entry> = Vec::new();
                let mut push = |addr: u64, size: u64, type_: u32| {
                    entries.push(hvm_memmap_table_entry {
                        addr,
                        size,
                        type_,
                        reserved: 0,
                    });
                };
                push(0, 0x9_FC00, E820_RAM); // low 640 KiB
                push(0x9_FC00, 0x400, E820_RESERVED); // EBDA/BIOS area
                push(KERNEL_LOAD_ADDR, mem_size - KERNEL_LOAD_ADDR, E820_RAM); // 1 MiB..top
                                                                               // Write the memmap table.
                for (i, e) in entries.iter().enumerate() {
                    mem.write_obj(*e, GuestAddress(PVH_MEMMAP_ADDR + (i as u64) * 24))
                        .map_err(|e| VmmError::Memory(e.to_string()))?;
                }
                // hvm_start_info: magic, version, memmap, cmdline, rsdp.
                let mut si = hvm_start_info::default();
                si.magic = XEN_HVM_START_MAGIC_VALUE;
                si.version = 1;
                si.flags = 0;
                si.nr_modules = 0;
                si.modlist_paddr = 0;
                si.cmdline_paddr = if cmdline.is_empty() {
                    0
                } else {
                    PVH_CMDLINE_ADDR
                };
                si.rsdp_paddr = if !config.acpi { 0 } else { acpi::RSDP_ADDR };
                si.memmap_paddr = PVH_MEMMAP_ADDR;
                si.memmap_entries = entries.len() as u32;
                mem.write_obj(si, GuestAddress(PVH_START_INFO_ADDR))
                    .map_err(|e| VmmError::Memory(e.to_string()))?;
                tracing::info!(
                    start_info = format!("{:#x}", PVH_START_INFO_ADDR),
                    memmap = format!("{:#x}", PVH_MEMMAP_ADDR),
                    entries = entries.len(),
                    "PVH boot params written"
                );
                pvh_entry.ok_or_else(|| VmmError::Load("PVH kernel has no entry point".into()))?
            }
        };

        let serial = config
            .serial_log
            .as_ref()
            .and_then(|p| std::fs::File::create(p).ok())
            .map(|f| std::sync::Arc::new(std::sync::Mutex::new(f)));

        // COM1 RX: if a serial_in path is given, a background thread tails it into a queue the IoIn
        // handler drains. This is how a person (or a test) types into the guest console.
        let serial_rx = Arc::new(std::sync::Mutex::new(
            std::collections::VecDeque::<u8>::new(),
        ));
        if let Some(path) = config.serial_in.as_ref() {
            match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .open(path)
            {
                Ok(mut f) => {
                    let q = serial_rx.clone();
                    std::thread::spawn(move || {
                        use std::io::Read;
                        let mut buf = [0u8; 256];
                        loop {
                            match f.read(&mut buf) {
                                Ok(0) => std::thread::sleep(std::time::Duration::from_millis(50)),
                                Ok(n) => {
                                    let mut g = q.lock().unwrap_or_else(|e| e.into_inner());
                                    for &b in &buf[..n] {
                                        g.push_back(b);
                                    }
                                }
                                Err(_) => std::thread::sleep(std::time::Duration::from_millis(50)),
                            }
                        }
                    });
                }
                Err(e) => tracing::warn!("could not open serial_in {path}: {e}"),
            }
        }
        let gpu_fb = gpu_dev.as_ref().map(|g| g.core.shared_fb());
        let uart_sink = serial.clone().unwrap_or_else(uart8250::null_sink);
        let vm_arc = std::sync::Arc::new(vm);
        let mem_arc = mem.clone();
        Ok(MicroVm {
            _kvm: kvm,
            vm: vm_arc.clone(),
            memory: mem,
            _fw_memory: None,
            split_irqchip: config.irqchip == easyemu_config::Irqchip::Split,
            virtio_irq_base: virtio_irq_base,
            ecam_base: PCI_ECAM_ADDR,
            serial_path_for_tick: config.serial_log.clone(),
            kernel_format: kernel_format,
            entry_rip: entry_rip,
            vcpus: config.vcpus.max(1),
            smp: config.smp,
            devices: std::sync::Arc::new(std::sync::Mutex::new(Devices {
                fw_cfg: None,
                cmos: cmos::Cmos::new(mem_size),
                dma: dma::Dma8237::new(),
                acpi_pm: acpi_pm::AcpiPm::new(),
                ged: ged::Ged::new(),
                ioapic2: ioapic::IoApic2::new(),
                ioapic0: ioapic::IoApic2::with(ioapic::IOAPIC0_BASE, 0, 0),
                split_last_tick: std::time::Instant::now(),
                pit_pic: pit_pic::PitPic::new(),
                virtio_msi_latch: [false; 7],
                serial: serial,
                blk: blk,
                net: net,
                gpu: gpu_dev,
                input_kbd: input_kbd,
                input_tab: input_tab,
                balloon: balloon,
                tpm: tpm,
                hot_blk: None,
                input_events: std::sync::Arc::new(std::sync::Mutex::new(
                    std::collections::VecDeque::new(),
                )),
                display_fb: gpu_fb,
                pci: pci_bridge,
                serial_rx: serial_rx,
                blk_irqfd: None,
                net_irqfd: None,
                gpu_irqfd: None,
                pci_irqfd: None,
                uart: std::sync::Arc::new(std::sync::Mutex::new(uart8250::Uart8250::new(
                    uart_sink,
                ))),
            })),
            ctx: DevCtx {
                vm: vm_arc.clone(),
                memory: mem_arc,
                split_irqchip: config.irqchip == easyemu_config::Irqchip::Split,
                virtio_irq_base: virtio_irq_base,
                ecam_base: PCI_ECAM_ADDR,
                serial_path_for_tick: config.serial_log.clone(),
            },
        })
    }

    /// Build the `pc` machine: a UEFI (OVMF) PC. RAM at 0, OVMF firmware mapped in the top 4 MiB, a
    /// PCIe host bridge with an NVMe disk (and optional AHCI + virtio), ACPI with MCFG. The vCPU is
    /// entered at the x86 reset vector and runs the firmware, which finds and boots the disk.
    pub fn create_pc(config: &MachineConfig) -> Result<Self, VmmError> {
        if config.machine != MachineKind::Pc {
            return Err(VmmError::NotMicrovm(config.machine.clone()));
        }
        let fw = config
            .firmware
            .as_ref()
            .ok_or_else(|| VmmError::Load("pc needs `firmware` (OVMF code+vars)".into()))?;

        // RAM must stay below the firmware (top 4 MiB). Cap the usable low RAM to end below ECAM and
        // firmware; a pc VM normally has 1-2 GiB here.
        let mem_size: u64 = (config.memory_mib as u64) << 20;
        let mem = Arc::new(
            GuestMemoryMmap::from_ranges(&[(GuestAddress(0), mem_size as usize)])
                .map_err(|e| VmmError::Memory(e.to_string()))?,
        );

        let kvm = Kvm::new().map_err(|e| VmmError::Kvm(e.to_string()))?;
        tracing::info!(
            max_vcpus = kvm.check_extension_int(kvm_ioctls::Cap::MaxVcpus),
            max_vcpu_id = kvm.check_extension_int(kvm_ioctls::Cap::MaxVcpuId),
            "KVM caps"
        );
        let vm = kvm.create_vm().map_err(|e| VmmError::Kvm(e.to_string()))?;
        setup_irqchip(&vm, config.vcpus.max(1) as u64, config)?;

        // slot 0: RAM
        let region = kvm_bindings::kvm_userspace_memory_region {
            slot: 0,
            guest_phys_addr: 0,
            memory_size: mem_size,
            userspace_addr: mem.get_host_address(GuestAddress(0)).unwrap() as u64,
            flags: 0,
        };
        // SAFETY: `region` describes owned guest memory that outlives the VM; KVM reads it during the call only.
        unsafe {
            vm.set_user_memory_region(region)
                .map_err(|e| VmmError::Kvm(e.to_string()))?
        };

        // slot 1: OVMF firmware in the top 4 MiB. A SECOND GuestMemoryMmap backs it (it is at a high
        // guest-physical address, not contiguous with RAM). We keep it alive on the MicroVm.
        let fw_image = firmware::load(&fw.code, &fw.vars)
            .map_err(|e| VmmError::Load(format!("firmware: {e}")))?;
        let fw_mem: Arc<GuestMemoryMmap> = Arc::new(
            GuestMemoryMmap::from_ranges(&[(
                GuestAddress(firmware::FIRMWARE_BASE),
                fw_image.len(),
            )])
            .map_err(|e| VmmError::Memory(e.to_string()))?,
        );
        fw_mem
            .write_slice(&fw_image, GuestAddress(firmware::FIRMWARE_BASE))
            .map_err(|e| VmmError::Memory(e.to_string()))?;
        let fw_region = kvm_bindings::kvm_userspace_memory_region {
            slot: 1,
            guest_phys_addr: firmware::FIRMWARE_BASE,
            memory_size: fw_image.len() as u64,
            userspace_addr: fw_mem
                .get_host_address(GuestAddress(firmware::FIRMWARE_BASE))
                .unwrap() as u64,
            flags: 0,
        };
        // SAFETY: `fw_region` describes the owned firmware mapping; KVM reads it during the call only.
        unsafe {
            vm.set_user_memory_region(fw_region)
                .map_err(|e| VmmError::Kvm(e.to_string()))?
        };

        // PCI host bridge: NVMe (primary), AHCI (optional), all over ECAM (MCFG) placed in the PCIe
        // MMIO window just below the firmware (32-bit, non-overlapping with RAM at load).
        const PC_ECAM_ADDR: u64 = 0xE000_0000; // 0xE0000000..0xE0FFFFFF (16 MiB), below firmware
        let mut br = pci::PciBridge::new();
        let mut pc_display_fb: Option<virtio_gpu::SharedFb> = None;
        // Host bridge at 0:00.0 so firmware/OS see a real PCI bus (OVMF stops enumerating if the
        // first slot reads all-ones).
        br.add(0, 0, 0, Box::new(pci::HostBridge));
        // ICH9 LPC bridge at 0:1f.0: OVMF finds the ACPI PM base here (PMBASE/ACPI_CTRL registers).
        br.add(0, 0x1f, 0, Box::new(pci::LpcBridge::new()));
        if let Some(d) = config.disks.first() {
            tracing::info!(path = %d.path, overlay = d.overlay, "opening disk (overlay setup may copy)");
            let file = open_disk_file(&d.path, d.overlay, &config.work_dir)
                .map_err(|e| VmmError::Load(format!("open disk {}: {e}", d.path)))?;
            br.add(
                0,
                4,
                0,
                Box::new(nvme::Nvme::new(file).map_err(|e| VmmError::Load(format!("nvme: {e}")))?),
            );
        }
        // virtio-gpu over PCIe (bus0/dev3): OVMF's VirtioGpuDxe binds it to give a GOP framebuffer,
        // and the OS's virtio-gpu DRM driver drives it later. Same modern transport as virtio-pci-blk.
        if config.display.is_some() {
            let gpu = virtio_pci_gpu::VirtioPciGpu::new(PCI_GPU_GSI);
            pc_display_fb = Some(gpu.shared_fb());
            br.add(0, 3, 0, Box::new(gpu));
        }
        // virtio-net NIC @dev5, matching the qemu q35 reference so the guest has a link and
        // systemd-networkd-wait-online does not block forever on a NIC-less machine.
        br.add(
            0,
            5,
            0,
            Box::new(virtio_pci_net::VirtioPciNet::new(PCI_NET_GSI)),
        );
        if let Some(seed) = &config.cloud_seed {
            let sf = std::fs::File::open(seed).map_err(|e| VmmError::Load(format!("seed: {e}")))?;
            let dev = virtio_pci_blk::VirtioPciBlk::new(sf, PCI_SEED_GSI)
                .map_err(|e| VmmError::Load(format!("seed blk: {e}")))?;
            br.add(0, 6, 0, Box::new(dev));
        }
        let pci_bridge = Some(br);

        // ACPI: MADT + MCFG (ECAM). Linux needs MCFG to use ECAM for PCI config; without it the kernel
        // prints "PCI: Fatal: No config space access function found" and never sees the NVMe disk.
        // OVMF installs ACPI ONLY through the etc/table-loader script (QemuFwCfgAcpiPlatform), so build
        // a loader-compatible payload: etc/acpi/tables (XSDT first, internal pointers relative),
        // etc/table-loader (allocate + AddPointer + AddChecksum + WritePointer), etc/acpi/rsdp.
        let mut mmio_devs: Vec<acpi::MmioDev> = Vec::new();
        let _ = &mut mmio_devs;
        // PCI IRQ routing table (_PRT): (dev, INTx pin, GSI). virtio-blk @dev2 -> 15,
        // virtio-gpu @dev3 -> 16, NVMe @dev4 -> 17 (legacy INTx; it also uses MSI). This lets Linux
        // route IRQs and resolves "Bus 0000:00 not present in PCI namespace".
        let pci_irqs: [(u8, u8, u32); 5] = [
            (2, 0, PCI_BLK_GSI),
            (3, 0, PCI_GPU_GSI),
            (4, 0, PCI_NVME_GSI),
            (5, 0, PCI_NET_GSI),
            (6, 0, PCI_SEED_GSI),
        ];
        let lacpi = acpi::build_loader(
            config.vcpus,
            IOAPIC_GSI_BASE,
            &mmio_devs,
            Some(acpi::Ecam {
                base: PC_ECAM_ADDR,
                bus_end: 0xff,
            }),
            Some(0x608),
            &pci_irqs,
            config.tpm,
        );
        // Also leave an RSDP+tables in RAM (harmless; the loader path puts them in OVMF-allocated NVS).
        let _ = mem.write_slice(&lacpi.rsdp, GuestAddress(acpi::RSDP_ADDR));
        let _ = mem.write_slice(&lacpi.tables, GuestAddress(acpi::TABLES_ADDR));

        // fw_cfg: OVMF's boot inputs. e820: low 640K RAM, 1MiB..top-of-RAM as RAM, ACPI area reserved,
        // and the top-of-4GiB firmware region reserved.
        let mut fwc = fw_cfg::FwCfg::new();
        fwc.set_ram_size(mem_size);
        // Firmware console selection (FW_CFG_NOGRAPHIC): no display -> serial console on COM1.
        fwc.set_nographic(config.display.is_none());
        // edk2 OvmfPkg reads "etc/sercon-port" (u16 LE I/O port) to add a serial console terminal to
        // ConOut. Without this OVMF has no UEFI serial console handle, so it never writes COM1 even
        // with nographic set. 0x3F8 = COM1.
        fwc.add_file("etc/sercon-port", 0x03F8u16.to_le_bytes().to_vec());
        fwc.set_e820(&[
            (0, 0x9_FC00, 1),                                      // low RAM
            (0x9_FC00, 0x400, 2),                                  // EBDA/BIOS reserved
            (0x10_0000, mem_size - 0x10_0000, 1),                  // RAM from 1MiB
            (0xE000_0000, 0x0100_0000, 2),                         // ECAM reserved
            (firmware::FIRMWARE_BASE, firmware::FIRMWARE_SIZE, 2), // OVMF flash reserved
        ]);
        // ACPI via the qemu table-loader interface (the only path OVMF's QemuFwCfgAcpiPlatform uses).
        // SMBIOS/DMI tables (OVMF SmbiosPlatformDxe reads etc/smbios/smbios-tables directly). Gives
        // Linux/Windows a populated DMI (otherwise "DMI not present or invalid").
        let smbios_tables = smbios::build_table();
        fwc.add_file(
            "etc/smbios/smbios-anchor",
            smbios::build_anchor(smbios_tables.len()),
        );
        fwc.add_file("etc/smbios/smbios-tables", smbios_tables);
        fwc.add_file("etc/acpi/tables", lacpi.tables.clone());
        fwc.add_file("etc/acpi/rsdp", lacpi.rsdp.clone());
        fwc.add_file("etc/table-loader", lacpi.loader.clone());
        let serial = config
            .serial_log
            .as_ref()
            .and_then(|p| std::fs::File::create(p).ok())
            .map(|f| std::sync::Arc::new(std::sync::Mutex::new(f)));
        let serial_rx = Arc::new(std::sync::Mutex::new(
            std::collections::VecDeque::<u8>::new(),
        ));

        tracing::info!(
            mem_mib = config.memory_mib,
            fw = firmware::FIRMWARE_BASE,
            ecam = PC_ECAM_ADDR,
            "pc (UEFI) machine created; entering at reset vector"
        );
        let uart_sink = serial.clone().unwrap_or_else(uart8250::null_sink);
        let vm_arc = std::sync::Arc::new(vm);
        let mem_arc = mem.clone();
        Ok(MicroVm {
            _kvm: kvm,
            vm: vm_arc.clone(),
            memory: mem,
            _fw_memory: Some(fw_mem),
            ecam_base: PC_ECAM_ADDR,
            split_irqchip: config.irqchip == easyemu_config::Irqchip::Split,
            virtio_irq_base: VIRTIO_IRQ_BASE,
            serial_path_for_tick: config.serial_log.clone(),
            kernel_format: KernelFormat::Uefi,
            entry_rip: firmware::RESET_VECTOR,
            vcpus: config.vcpus.max(1),
            smp: config.smp,
            devices: std::sync::Arc::new(std::sync::Mutex::new(Devices {
                serial: serial,
                blk: None,
                net: None,
                gpu: None,
                input_kbd: None,
                input_tab: None,
                balloon: None,
                tpm: None,
                hot_blk: None,
                input_events: std::sync::Arc::new(std::sync::Mutex::new(
                    std::collections::VecDeque::new(),
                )),
                display_fb: pc_display_fb,
                pci: pci_bridge,
                fw_cfg: Some(fwc),
                cmos: cmos::Cmos::new(mem_size),
                dma: dma::Dma8237::new(),
                acpi_pm: acpi_pm::AcpiPm::new(),
                ged: ged::Ged::new(),
                ioapic2: ioapic::IoApic2::new(),
                ioapic0: ioapic::IoApic2::with(ioapic::IOAPIC0_BASE, 0, 0),
                split_last_tick: std::time::Instant::now(),
                pit_pic: pit_pic::PitPic::new(),
                virtio_msi_latch: [false; 7],
                serial_rx: serial_rx,
                blk_irqfd: None,
                net_irqfd: None,
                gpu_irqfd: None,
                pci_irqfd: None,
                uart: std::sync::Arc::new(std::sync::Mutex::new(uart8250::Uart8250::new(
                    uart_sink,
                ))),
            })),
            ctx: DevCtx {
                vm: vm_arc.clone(),
                memory: mem_arc,
                split_irqchip: config.irqchip == easyemu_config::Irqchip::Split,
                virtio_irq_base: VIRTIO_IRQ_BASE,
                ecam_base: PC_ECAM_ADDR,
                serial_path_for_tick: config.serial_log.clone(),
            },
        })
    }

    /// The pc machine with DIRECT Linux kernel boot (no OVMF): same PCI host bridge, NVMe, optional
    /// virtio-gpu, ACPI (with MCFG so the kernel uses ECAM), ACPI PM block, serial, CMOS and DMA as
    /// `create_pc`, but the vCPU starts at a bzImage's 64-bit entry with the caller's cmdline (+initrd).
    /// This is the path that lets us inject arbitrary kernel parameters (e.g. systemd.log_target=console)
    /// and directly observe the guest.
    pub fn create_pc_kernel(config: &MachineConfig) -> Result<Self, VmmError> {
        if config.machine != MachineKind::Pc {
            return Err(VmmError::NotMicrovm(config.machine.clone()));
        }
        let kernel_path = config
            .kernel
            .as_ref()
            .ok_or_else(|| VmmError::Load("create_pc_kernel needs `kernel`".into()))?;
        let mem_size: u64 = (config.memory_mib as u64) << 20;
        let mem = Arc::new(
            GuestMemoryMmap::from_ranges(&[(GuestAddress(0), mem_size as usize)])
                .map_err(|e| VmmError::Memory(e.to_string()))?,
        );
        let kvm = Kvm::new().map_err(|e| VmmError::Kvm(e.to_string()))?;
        tracing::info!(
            max_vcpus = kvm.check_extension_int(kvm_ioctls::Cap::MaxVcpus),
            max_vcpu_id = kvm.check_extension_int(kvm_ioctls::Cap::MaxVcpuId),
            "KVM caps"
        );
        let vm = kvm.create_vm().map_err(|e| VmmError::Kvm(e.to_string()))?;
        setup_irqchip(&vm, config.vcpus.max(1) as u64, config)?;
        let region = kvm_bindings::kvm_userspace_memory_region {
            slot: 0,
            guest_phys_addr: 0,
            memory_size: mem_size,
            userspace_addr: mem.get_host_address(GuestAddress(0)).unwrap() as u64,
            flags: 0,
        };
        // SAFETY: `region` describes owned guest memory that outlives the VM; KVM reads it during the call only.
        unsafe {
            vm.set_user_memory_region(region)
                .map_err(|e| VmmError::Kvm(e.to_string()))?
        };

        const PC_ECAM_ADDR: u64 = 0xE000_0000;
        let mut br = pci::PciBridge::new();
        let mut pc_display_fb: Option<virtio_gpu::SharedFb> = None;
        br.add(0, 0, 0, Box::new(pci::HostBridge));
        br.add(0, 0x1f, 0, Box::new(pci::LpcBridge::new()));
        if let Some(d) = config.disks.first() {
            tracing::info!(path = %d.path, overlay = d.overlay, "opening disk (overlay setup may copy)");
            let file = open_disk_file(&d.path, d.overlay, &config.work_dir)
                .map_err(|e| VmmError::Load(format!("open disk {}: {e}", d.path)))?;
            br.add(
                0,
                4,
                0,
                Box::new(nvme::Nvme::new(file).map_err(|e| VmmError::Load(format!("nvme: {e}")))?),
            );
        }
        if config.display.is_some() {
            let gpu = virtio_pci_gpu::VirtioPciGpu::new(PCI_GPU_GSI);
            pc_display_fb = Some(gpu.shared_fb());
            br.add(0, 3, 0, Box::new(gpu));
        }
        // virtio-net NIC @dev5, matching the qemu q35 reference so the guest has a link and
        // systemd-networkd-wait-online does not block forever on a NIC-less machine.
        br.add(
            0,
            5,
            0,
            Box::new(virtio_pci_net::VirtioPciNet::new(PCI_NET_GSI)),
        );
        if let Some(seed) = &config.cloud_seed {
            let sf = std::fs::File::open(seed).map_err(|e| VmmError::Load(format!("seed: {e}")))?;
            let dev = virtio_pci_blk::VirtioPciBlk::new(sf, PCI_SEED_GSI)
                .map_err(|e| VmmError::Load(format!("seed blk: {e}")))?;
            br.add(0, 6, 0, Box::new(dev));
        }
        let pci_bridge = Some(br);

        // ACPI with absolute pointers, placed in low RAM at TABLES_ADDR (the kernel finds the RSDP via
        // boot_params.acpi_rsdp_addr). MCFG makes Linux use ECAM for PCI config.
        let pci_irqs: [(u8, u8, u32); 5] = [
            (2, 0, PCI_BLK_GSI),
            (3, 0, PCI_GPU_GSI),
            (4, 0, PCI_NVME_GSI),
            (5, 0, PCI_NET_GSI),
            (6, 0, PCI_SEED_GSI),
        ];
        let acpi = acpi::build_with_pci(
            config.vcpus,
            IOAPIC_GSI_BASE,
            &[],
            Some(acpi::Ecam {
                base: PC_ECAM_ADDR,
                bus_end: 0xff,
            }),
            Some(0x608),
            &pci_irqs,
            config.tpm,
        );
        mem.write_slice(&acpi.rsdp, GuestAddress(acpi::RSDP_ADDR))
            .map_err(|e| VmmError::Memory(e.to_string()))?;
        mem.write_slice(&acpi.tables, GuestAddress(acpi::TABLES_ADDR))
            .map_err(|e| VmmError::Memory(e.to_string()))?;

        // Load the bzImage at 1 MiB.
        let mut image = std::fs::File::open(kernel_path)
            .map_err(|e| VmmError::Load(format!("open kernel {kernel_path}: {e}")))?;
        use linux_loader::loader::KernelLoader;
        let loaded = linux_loader::loader::BzImage::load(
            &*mem,
            Some(GuestAddress(KERNEL_LOAD_ADDR)),
            &mut image,
            Some(GuestAddress(0)),
        )
        .map_err(|e| VmmError::Load(format!("BzImage::load: {e:?}")))?;
        let setup_header = loaded
            .setup_header
            .ok_or_else(|| VmmError::Load("bzImage missing setup header".into()))?;

        let cmdline = config.cmdline.clone().unwrap_or_default();
        let mut params = linux_loader::loader::bootparam::boot_params {
            hdr: setup_header,
            ..Default::default()
        };
        params.hdr.type_of_loader = 0xff;
        params.hdr.cmd_line_ptr = CMDLINE_ADDR as u32;
        params.hdr.boot_flag = 0xAA55;
        params.acpi_rsdp_addr = acpi::RSDP_ADDR;
        add_e820(&mut params, 0, 0x9_FC00, 1)?;
        add_e820(
            &mut params,
            KERNEL_LOAD_ADDR,
            mem_size - KERNEL_LOAD_ADDR,
            1,
        )?;
        if !cmdline.is_empty() {
            mem.write_slice(cmdline.as_bytes(), GuestAddress(CMDLINE_ADDR))
                .map_err(|e| VmmError::Memory(e.to_string()))?;
            mem.write_obj(0u8, GuestAddress(CMDLINE_ADDR + cmdline.len() as u64))
                .map_err(|e| VmmError::Memory(e.to_string()))?;
        }
        if let Some(ipath) = &config.initrd {
            let initrd =
                std::fs::read(ipath).map_err(|e| VmmError::Load(format!("initrd {ipath}: {e}")))?;
            let size = initrd.len() as u64;
            let addr = ((mem_size - size - 0x20_0000) & !0xFFFu64) & 0xFFFF_FFFFu64;
            mem.write_slice(&initrd, GuestAddress(addr))
                .map_err(|e| VmmError::Memory(e.to_string()))?;
            params.hdr.ramdisk_image = addr as u32;
            params.hdr.ramdisk_size = size as u32;
            tracing::info!(addr = format!("{:#x}", addr), size, "loaded initrd");
        }
        mem.write_obj(params, GuestAddress(ZERO_PAGE_START))
            .map_err(|e| VmmError::Memory(e.to_string()))?;

        let serial = config
            .serial_log
            .as_ref()
            .and_then(|p| std::fs::File::create(p).ok())
            .map(|f| std::sync::Arc::new(std::sync::Mutex::new(f)));
        let serial_rx = Arc::new(std::sync::Mutex::new(
            std::collections::VecDeque::<u8>::new(),
        ));
        tracing::info!(
            mem_mib = config.memory_mib,
            ecam = PC_ECAM_ADDR,
            "pc (direct-kernel) machine created; entering bzImage 64-bit entry"
        );
        let uart_sink = serial.clone().unwrap_or_else(uart8250::null_sink);
        let vm_arc = std::sync::Arc::new(vm);
        let mem_arc = mem.clone();
        Ok(MicroVm {
            _kvm: kvm,
            vm: vm_arc.clone(),
            memory: mem,
            _fw_memory: None,
            ecam_base: PC_ECAM_ADDR,
            split_irqchip: config.irqchip == easyemu_config::Irqchip::Split,
            virtio_irq_base: VIRTIO_IRQ_BASE,
            serial_path_for_tick: config.serial_log.clone(),
            kernel_format: KernelFormat::BzImage,
            entry_rip: KERNEL_LOAD_ADDR + 0x200,
            vcpus: config.vcpus.max(1),
            smp: config.smp,
            devices: std::sync::Arc::new(std::sync::Mutex::new(Devices {
                serial: serial,
                blk: None,
                net: None,
                gpu: None,
                input_kbd: None,
                input_tab: None,
                balloon: None,
                tpm: None,
                hot_blk: None,
                input_events: std::sync::Arc::new(std::sync::Mutex::new(
                    std::collections::VecDeque::new(),
                )),
                display_fb: pc_display_fb,
                pci: pci_bridge,
                fw_cfg: None,
                cmos: cmos::Cmos::new(mem_size),
                dma: dma::Dma8237::new(),
                acpi_pm: acpi_pm::AcpiPm::new(),
                ged: ged::Ged::new(),
                ioapic2: ioapic::IoApic2::new(),
                ioapic0: ioapic::IoApic2::with(ioapic::IOAPIC0_BASE, 0, 0),
                split_last_tick: std::time::Instant::now(),
                pit_pic: pit_pic::PitPic::new(),
                virtio_msi_latch: [false; 7],
                serial_rx: serial_rx,
                blk_irqfd: None,
                net_irqfd: None,
                gpu_irqfd: None,
                pci_irqfd: None,
                uart: std::sync::Arc::new(std::sync::Mutex::new(uart8250::Uart8250::new(
                    uart_sink,
                ))),
            })),
            ctx: DevCtx {
                vm: vm_arc.clone(),
                memory: mem_arc,
                split_irqchip: config.irqchip == easyemu_config::Irqchip::Split,
                virtio_irq_base: VIRTIO_IRQ_BASE,
                ecam_base: PC_ECAM_ADDR,
                serial_path_for_tick: config.serial_log.clone(),
            },
        })
    }

    /// Enter a PVH/ELF kernel exactly as Firecracker does (arch/x86_64/regs.rs, BootProtocol::PvhBoot):
    /// 32-bit protected mode (CR0 = PE|ET, CR4 = 0, no paging, no EFER.LME), a 4-entry GDT whose code
    /// descriptor has limit 0xffff_ffff, a real TSS (limit 0x67), %rbx = hvm_start_info, and NO rsp
    /// (the guest sets up its own stack). This is the value-for-value PVH contract; the 32-bit stub in
    /// the kernel then switches itself to long mode.
    fn setup_pvh_boot(
        &self,
        vcpu: &kvm_ioctls::VcpuFd,
        entry: u64,
        multiboot: bool,
    ) -> Result<(), VmmError> {
        let gdt_table: [u64; 4] = [
            gdt_entry(0, 0, 0),                // NULL
            gdt_entry(0xc09b, 0, 0xffff_ffff), // CODE: 32-bit, g=1, db=1
            gdt_entry(0xc093, 0, 0xffff_ffff), // DATA: 32-bit, g=1, db=1
            gdt_entry(0x008b, 0, 0x67),        // TSS: 32-bit available, limit 0x67
        ];
        for (i, e) in gdt_table.iter().enumerate() {
            self.memory
                .write_obj(*e, GuestAddress(BOOT_GDT_OFFSET + (i as u64) * 8))
                .map_err(|e| VmmError::Memory(e.to_string()))?;
        }
        // A real (zeroed) TSS body at the GDT's TSS base 0 is not needed because tr.base stays 0; but
        // the descriptor must be present. Write a zeroed IDT slot as Firecracker does (limit 7).
        self.memory
            .write_obj(0u64, GuestAddress(BOOT_IDT_OFFSET))
            .map_err(|e| VmmError::Memory(e.to_string()))?;

        let code_seg = kvm_segment_from_gdt(gdt_table[1], 1);
        let data_seg = kvm_segment_from_gdt(gdt_table[2], 2);
        let tss_seg = kvm_segment_from_gdt(gdt_table[3], 3);

        let mut sregs = vcpu.get_sregs()?;
        sregs.gdt.base = BOOT_GDT_OFFSET;
        sregs.gdt.limit = (std::mem::size_of_val(&gdt_table)) as u16 - 1;
        sregs.idt.base = BOOT_IDT_OFFSET;
        sregs.idt.limit = (std::mem::size_of::<u64>()) as u16 - 1;
        sregs.cs = code_seg;
        sregs.ds = data_seg;
        sregs.es = data_seg;
        sregs.fs = data_seg;
        sregs.gs = data_seg;
        sregs.ss = data_seg;
        sregs.tr = tss_seg;
        // PVH: 32-bit protected mode, paging OFF. CR0 = PE | ET; CR4 = 0; EFER untouched.
        sregs.cr0 = X86_CR0_PE | 0x10; // PE | ET
        sregs.cr4 = 0;
        sregs.cr3 = 0;
        sregs.efer &= !(EFER_LME | EFER_LMA);
        vcpu.set_sregs(&sregs)?;

        let regs = if multiboot {
            // MULTIBOOT v1: %eax = 0x2BADB002, %ebx = &multiboot_info; 32-bit PM, paging off.
            kvm_bindings::kvm_regs {
                rflags: 0x2,
                rax: multiboot::MULTIBOOT_BOOT_MAGIC as u64,
                rbx: multiboot::MB_INFO_ADDR,
                rip: entry,
                ..Default::default()
            }
        } else {
            // PVH regs: rflags=2, rbx=start_info, rip=entry; rsp/rbp/rsi all 0.
            // %rbx is the RAW PHYSICAL address of hvm_start_info, exactly as qemu's pvh_main passes it
            // and as the x86/HVM direct boot ABI specifies. FreeBSD's hammer_time_xen deliberately does
            // `start_info = %rbx - 0x80000000` to form the KERNBASE virtual alias; the kernel's initial
            // page tables map that alias back to the same physical page. Passing a pre-biased %rbx makes
            // the kernel subtract twice, leaving a raw physical pointer used as virtual -> bogus memory
            // map -> CR3 far outside RAM -> #PF (KVM_EXIT_INTERNAL_ERROR DELIVERY_EV). NetBSD reads the raw
            // address directly. Both want the raw physical value, so there is no bias to apply.
            kvm_bindings::kvm_regs {
                rflags: 0x2,
                rbx: PVH_START_INFO_ADDR,
                rip: entry,
                ..Default::default()
            }
        };
        vcpu.set_regs(&regs)?;
        if multiboot {
            tracing::info!(
                entry = format!("{:#x}", entry),
                info = format!("{:#x}", multiboot::MB_INFO_ADDR),
                "Multiboot boot: 32-bit protected mode, %eax=0x2BADB002, %ebx=multiboot_info"
            );
        } else {
            tracing::info!(
                entry = format!("{:#x}", entry),
                start_info = format!("{:#x}", PVH_START_INFO_ADDR),
                "PVH boot: 32-bit protected mode, %rbx=start_info (Firecracker parity)"
            );
        }
        Ok(())
    }

    /// Enter the CPU in its architectural reset state so it starts executing OVMF at the reset
    /// vector: real mode, CS.base = 0xFFFF0000, CS.selector = 0xF000, EIP = 0xFFF0 (=> linear
    /// 0xFFFFFFF0), CR0 = 0 (PE=0), paging off, all data segments flat. This is exactly what a real
    /// x86 does out of reset, and it is how OVMF's reset stub (`jmp` into 32/64-bit setup) runs.
    fn setup_uefi_reset(&self, vcpu: &kvm_ioctls::VcpuFd) -> Result<(), VmmError> {
        let mut sregs = vcpu.get_sregs()?;
        // Real-mode code segment at the reset base with a 64 KiB limit.
        sregs.cs = kvm_bindings::kvm_segment {
            base: 0xFFFF_0000,
            limit: 0xFFFF,
            selector: 0xF000,
            type_: 0xB, // code, execute/read, accessed
            present: 1,
            dpl: 0,
            db: 0, // 16-bit
            s: 1,
            l: 0,
            g: 0,
            avl: 0,
            unusable: 0,
            padding: 0,
        };
        // Real-mode data segments, flat base 0.
        let data = kvm_bindings::kvm_segment {
            base: 0,
            limit: 0xFFFF,
            selector: 0,
            type_: 0x3,
            present: 1,
            dpl: 0,
            db: 0,
            s: 1,
            l: 0,
            g: 0,
            avl: 0,
            unusable: 0,
            padding: 0,
        };
        sregs.ds = data;
        sregs.es = data;
        sregs.fs = data;
        sregs.gs = data;
        sregs.ss = data;
        // Reset state: no paging, no protected mode, no long mode.
        sregs.cr0 = 0;
        sregs.cr3 = 0;
        sregs.cr4 = 0;
        sregs.efer = 0;
        sregs.gdt.base = 0;
        sregs.gdt.limit = 0;
        sregs.idt.base = 0;
        sregs.idt.limit = 0xFFFF;
        vcpu.set_sregs(&sregs)?;
        // EIP = 0xFFF0; CS:base 0xFFFF0000 => linear 0xFFFFFFF0.
        let regs = kvm_bindings::kvm_regs {
            rip: 0xFFF0,
            rflags: 0x2,
            ..Default::default()
        };
        vcpu.set_regs(&regs)?;
        tracing::info!("UEFI reset: CS.base=0xffff0000 EIP=0xfff0 (linear 0xffffff f0), real mode");
        Ok(())
    }

    fn setup_long_mode(&self, vcpu: &kvm_ioctls::VcpuFd, rip: u64) -> Result<(), VmmError> {
        // = EXACTLY FIRECRACKER'S LinuxBoot sregs/regs (arch/x86_64/regs.rs) ==================
        // Identity-page [0,1GiB) with 2MiB pages.
        self.memory
            .write_obj(PDPTE_START | 0x03, GuestAddress(PML4_START))
            .map_err(|e| VmmError::Memory(e.to_string()))?;
        self.memory
            .write_obj(PDE_START | 0x03, GuestAddress(PDPTE_START))
            .map_err(|e| VmmError::Memory(e.to_string()))?;
        for i in 0..512u64 {
            self.memory
                .write_obj((i << 21) | 0x83, GuestAddress(PDE_START + i * 8))
                .map_err(|e| VmmError::Memory(e.to_string()))?;
        }
        // GDT: [null, CODE 0xa09b, DATA 0xc093, TSS 0x808b] -> cs=0x08, ds=0x10, tr=0x18.
        let gdt: [u64; 4] = [
            gdt_entry(0, 0, 0),
            gdt_entry(0xa09b, 0, 0xfffff),
            gdt_entry(0xc093, 0, 0xfffff),
            gdt_entry(0x808b, 0, 0xfffff),
        ];
        for (i, e) in gdt.iter().enumerate() {
            self.memory
                .write_obj(*e, GuestAddress(BOOT_GDT_OFFSET + (i as u64) * 8))
                .map_err(|e| VmmError::Memory(e.to_string()))?;
        }
        // A real 8-byte IDT at BOOT_IDT_OFFSET (0x520), like Firecracker (idt.limit = 7).
        self.memory
            .write_obj(0u64, GuestAddress(BOOT_IDT_OFFSET))
            .map_err(|e| VmmError::Memory(e.to_string()))?;

        let code = kvm_segment_from_gdt(gdt[1], 1);
        let data = kvm_segment_from_gdt(gdt[2], 2);
        let tss = kvm_segment_from_gdt(gdt[3], 3);

        let mut sregs = vcpu.get_sregs()?;
        sregs.cs = code;
        sregs.ds = data;
        sregs.es = data;
        sregs.fs = data;
        sregs.gs = data;
        sregs.ss = data;
        sregs.tr = tss;
        sregs.gdt.base = BOOT_GDT_OFFSET;
        sregs.gdt.limit = (gdt.len() * 8 - 1) as u16;
        sregs.idt.base = BOOT_IDT_OFFSET;
        sregs.idt.limit = 7;
        sregs.cr3 = PML4_START;
        sregs.cr4 |= X86_CR4_PAE;
        sregs.cr0 |= X86_CR0_PE | X86_CR0_PG;
        sregs.efer |= EFER_LME | EFER_LMA;
        vcpu.set_sregs(&sregs)?;

        let regs = kvm_bindings::kvm_regs {
            rflags: 0x2,
            rip,
            rsp: BOOT_STACK_POINTER,
            rbp: BOOT_STACK_POINTER,
            rsi: ZERO_PAGE_START,
            ..Default::default()
        };
        vcpu.set_regs(&regs)?;
        Ok(())
    }

    /// The contiguous guest-RAM mapping as `(host_base, len)` — what `snapshot::save`/`load` need.
    /// `host_base` is 0 if the address is unavailable.
    pub fn ram_region(&self) -> (usize, u64) {
        // Guest phys 0 maps to the start of the single memory region, whose host address we read.
        let host = self
            .memory
            .get_host_address(GuestAddress(0))
            .map(|p| p as usize)
            .unwrap_or(0);
        let len = self.memory.last_addr().0.saturating_add(1);
        (host, len)
    }

    pub fn run(&mut self) -> Result<(), VmmError> {
        SHUTDOWN.store(false, std::sync::atomic::Ordering::SeqCst);
        VM_STOP.store(false, std::sync::atomic::Ordering::SeqCst);
        BSP_ENTERED_GUEST.store(false, std::sync::atomic::Ordering::SeqCst);
        {
            use std::os::unix::io::AsRawFd;
        }
        let mut vcpu = self.vm.create_vcpu(0)?;
        // Match qemu: pin the TSC frequency to the host's so the guest's TSC-deadline timer arms
        // against a correct rate. MEASURED: qemu does KVM_GET_TSC_KHZ/KVM_SET_TSC_KHZ; without a
        // sane TSC rate the deadline timer mis-arms. Remember it so CPUID 0x15/0x16 (the guest's own
        // TSC-rate derivation, used when there is no in-kernel PIT to calibrate against — i.e. in
        // split-irqchip) reports the SAME frequency; a mismatch makes every TSC-deadline arm late and
        // the idle vCPU never wakes.
        let tsc_khz = vcpu.get_tsc_khz().ok().filter(|k| *k > 0);
        // = KVM_SET_CPUID2 IS MANDATORY, AND ITS ABSENCE IS WHY THE KERNEL HALTED ==============
        // MEASURED: without it the decompressor ran fine but the booted kernel executed `hlt` at
        // its very first instructions - Linux probes CPUID immediately on entry and a vCPU with no
        // CPUID model faults. We take the host-supported CPUID and hand it to the vCPU before the
        // first KVM_RUN. (The CPU model is the host's; pinning a specific model is a later concern.)
        let mut cpuid = self
            ._kvm
            .get_supported_cpuid(256usize)
            .map_err(|e| VmmError::Kvm(format!("get_supported_cpuid: {e}")))?;
        // = KVM_CLOCK: THE GUEST'S TIME ONLY ADVANCES IF IT CAN SEE IT ======================
        // MEASURED: without kvm-clock the boot STALLS at 'Coldplug All udev Devices' with kernel time
        // frozen - the guest falls back to `tsc-early`, which cannot be a stable clocksource on this
        // host, and no timer IRQ wakes the idle vCPU. QEMU's microvm calls `kvmclock_create(true)`;
        // the guest half is discovering KVM_FEATURE_CLOCKSOURCE2 in CPUID leaf 0x40000001. We OR the
        // KVM-clock feature bits into that leaf so the guest arms MSR_KVM_SYSTEM_TIME and reads host
        // time directly - no interrupt needed for the clock to tick.
        //   bit 0  KVM_FEATURE_CLOCKSOURCE      (legacy MSR 0x11)
        //   bit 3  KVM_FEATURE_CLOCKSOURCE2      (MSR_KVM_SYSTEM_TIME_NEW)
        //   bit 24 KVM_FEATURE_CLOCKSOURCE_STABLE_BIT
        const KVM_CPUID_SIGNATURE: u32 = 0x4000_0000;
        const KVM_CPUID_FEATURES: u32 = 0x4000_0001;
        let entries = cpuid.as_mut_slice();
        // Always present the hypervisor bit (leaf1 ECX bit31); KVM's supported cpuid already sets it
        // for -cpu host, but be explicit so kvm-clock never silently disables.
        for e in entries.iter_mut() {
            if e.function == 1 && e.index == 0 {
                e.ecx |= 1 << 31;
            }
        }
        apply_cpu_model_n(
            entries,
            TSC_DEADLINE_OK.load(std::sync::atomic::Ordering::Relaxed),
            0,
            self.vcpus as u32,
            tsc_khz.unwrap_or(0),
        );
        // = KVM PV TIMING INFO (CPUID 0x40000010): TSC + local-APIC bus frequency ==========
        // MEASURED/参照 CH (arch/src/x86_64/mod.rs): the host's KVM supported-CPUID does NOT include
        // 0x40000010; Cloud Hypervisor APPENDS it explicitly with EAX=tsc_khz, EBX=1000000 (KVM's
        // hardcoded 1GHz APIC bus). A Linux KVM guest reads THIS leaf to learn the exact TSC rate
        // instead of calibrating. WITHOUT it (and with no in-kernel PIT to calibrate against, i.e.
        // split-irqchip) the guest derives the wrong TSC frequency, arms MSR_IA32_TSC_DEADLINE too late,
        // and the idle vCPU never wakes — the hard freeze at "clk: Disabling unused clocks". This is
        // the split-irqchip-only bug that FC (full irqchip + PIT) and CH (this leaf) never hit.
        if let Some(khz) = tsc_khz {
            let mut v: Vec<kvm_bindings::kvm_cpuid_entry2> = cpuid.as_slice().to_vec();
            add_tsc_timing_leaf(&mut v, khz);
            if let Ok(mut cpuid2) = kvm_bindings::CpuId::new(v.len()) {
                for (slot, ent) in cpuid2.as_mut_slice().iter_mut().zip(v.iter()) {
                    *slot = *ent;
                }
                cpuid = cpuid2;
            }
        }
        vcpu.set_cpuid2(&cpuid)
            .map_err(|e| VmmError::Kvm(format!("set_cpuid2: {e}")))?;
        // qemu sets KVM_SET_TSC_KHZ AFTER KVM_SET_CPUID2 (strace order). We used to do it before
        // SET_CPUID2 in setup_irqchip-adjacent code; KVM reads the TSC rate when priming the
        // TSC-deadline, so match qemu's ordering: pin the vCPU TSC rate right after CPUID.
        if let Some(khz) = tsc_khz {
            let _ = vcpu.set_tsc_khz(khz);
        }
        // = INITIALIZE FPU / XSAVE / XCRS LIKE FIRECRACKER + QEMU ==========================
        // Firecracker setup_fpu() sets a specific control word + MXCSR (fcw=0x37f, mxcsr=0x1f80);
        // without it the guest can start with a KVM-default FPU state that userspace doing FP
        // (systemd, hashing) trips over. Set it explicitly.
        {
            let fpu = kvm_bindings::kvm_fpu {
                fcw: 0x37f,
                mxcsr: 0x1f80,
                ..Default::default()
            };
            let _ = vcpu.set_fpu(&fpu);
        }
        // LINT0 = ExtINT (route the 8259 PIC through the LAPIC), LINT1 = NMI — exactly Firecracker's
        // set_lint() / qemu. Without LINT0=ExtINT the guest's legacy PIC interrupts are not delivered
        // through the LAPIC, and a guest that (re)programs the PIC (systemd/rc) can wedge waiting for
        // an IRQ that never arrives.
        {
            // (KVM_SET_LAPIC moved to AFTER set_sregs/set_regs below — see the note there.)
        }
        // qemu issues KVM_SET_VCPU_EVENTS + KVM_SET_MP_STATE after SET_LAPIC (strace-confirmed). The
        // vCPU_EVENTS reset clears the pending interrupt/NMI/SMI shadow state; MP_STATE=RUNNABLE lets
        // the vCPU run. Skipping these leaves KVM's vCPU in whatever reset state and can keep an idle
        // (HLT) vCPU from being woken by the LAPIC timer. Match qemu.
        {
            let events = kvm_bindings::kvm_vcpu_events::default();
            let _ = vcpu.set_vcpu_events(&events);
            let mp = kvm_bindings::kvm_mp_state {
                mp_state: kvm_bindings::KVM_MP_STATE_RUNNABLE,
            };
            let _ = vcpu.set_mp_state(mp);
            // Reset debug registers (qemu KVM_SET_DEBUGREGS): a stale DR6/DR7 can raise #DB and wedge
            // the vCPU. Default = all zero is the architectural reset.
            let dr = kvm_bindings::kvm_debugregs::default();
            let _ = vcpu.set_debug_regs(&dr);
        }

        // MEASURED (ioctl dump): qemu issues KVM_SET_XSAVE twice before RUN and we never do. A vCPU
        // whose XSAVE/XCR0 is unset can fault the guest's early FPU/AVX init. We round-trip the reset
        // state and set XCR0 to the architectural x87|SSE|AVX set the CPUID advertises, so FPU init
        // never faults.
        {
            if let Ok(xsave) = vcpu.get_xsave() {
                // SAFETY: `xsave` was just produced by get_xsave() for this same vcpu; set_xsave only reads it.
                let _ = unsafe { vcpu.set_xsave(&xsave) };
            }
            if let Ok(mut xcrs) = vcpu.get_xcrs() {
                // XCR0 bit0 x87 | bit1 SSE | bit2 AVX (the kernel enables more from CPUID later).
                if let Some(xcr0) = xcrs.xcrs.iter_mut().find(|x| x.xcr == 0) {
                    xcr0.value = 0x7; // x87 | SSE | AVX
                }
                let _ = vcpu.set_xcrs(&xcrs);
            }
        }
        // = BOOT MSRs mirroring qemu's direct-boot (acpi=off) MSR set ========================
        // MEASURED (ioctl dump of qemu with acpi=off, i.e. qemu drives the vCPU directly like us):
        //   APICBASE=0xfee00900, IA32_BIOS_SIGN_ID(0x8b)=microcode sig, ARCH_CAPABILITIES(0x10a),
        //   MISC_ENABLE(0x1a0)=fast-string, TSC_DEADLINE(0x6e0)=0 (cleared), PERF 0x345=0x2000,
        //   and MTRRdefType(0x2ff)=0 (qemu does NOT enable MTRR in this path and still boots).
        {
            use kvm_bindings::{kvm_msr_entry, Msrs};
            let e = |index: u32, data: u64| kvm_msr_entry {
                index,
                reserved: 0,
                data,
            };
            let entries = [
                e(0xFE, 0x508), // MTRRcap: 8 variable ranges, fixed, WC
                // IA32_TSC = 0. Cloud Hypervisor's boot_msr_entries includes `msr!(MSR_IA32_TSC)`
                // (a zero-valued entry) — it writes 0 at boot. KVM arms the TSC-deadline timer
                // relative to the guest TSC; a nonzero base read back and rewritten by a full-MSR
                // round-trip can leave the idle vCPU's deadline mis-primed. Match CH: start at 0.
                e(0x10, 0),                 // IA32_TSC = 0 (CH parity)
                e(0x8b, 0xd00042100000000), // IA32_BIOS_SIGN_ID (microcode signature)
                e(0x10a, 0xc02a0eb),        // IA32_ARCH_CAPABILITIES
                e(0x1a0, 1),                // MISC_ENABLE: fast-string
                e(0x2ff, (1 << 11) | 0x6),  // MTRRdefType: MTRR ENABLE (bit11) + write-back (0x6).
                // Firecracker sets exactly this (create_boot_msr_entries).
                // Setting 0 disables MTRR => guest RAM is UNCACHED (UC),
                // which is pathologically slow / breaks timing. Match the
                // reference and the AP's value (below) to avoid the
                // "inconsistent MTRRdefType" SMP path too.
                e(0x345, 0x2000), // PERF_CTL (qemu sets this)
                e(0x6e0, 0),      // TSC_DEADLINE cleared (qemu clears it)
            ];
            if let Ok(mut msrs) = Msrs::new(entries.len()) {
                for (slot, ent) in msrs.as_mut_slice().iter_mut().zip(entries.iter()) {
                    *slot = *ent;
                }
                match vcpu.set_msrs(&msrs) {
                    Ok(n) => tracing::info!(written = n, "boot MSRs (qemu acpi=off parity)"),
                    Err(er) => tracing::warn!("boot msrs: {er}"),
                }
            }
        }
        // qemu additionally round-trips EVERY supported MSR (GET+SET of all ~135). Cloud Hypervisor
        // does NOT — it sets only boot_msr_entries. The full round-trip reads each MSR then writes it
        // back (including IA32_TSC = the live host value), which can perturb the TSC-deadline priming.
        // Default OFF (CH parity); opt in with EASYEMU_MSR_RT.
        if std::env::var("EASYEMU_MSR_RT").is_ok() {
            use kvm_bindings::{kvm_msr_entry, Msrs};
            if let Ok(list) = self._kvm.get_msr_index_list() {
                let n = list.as_slice().len();
                if n > 0 {
                    if let Ok(mut msrs) = Msrs::new(n) {
                        for (slot, idx) in
                            msrs.as_mut_slice().iter_mut().zip(list.as_slice().iter())
                        {
                            *slot = kvm_msr_entry {
                                index: *idx,
                                reserved: 0,
                                data: 0,
                            };
                        }
                        let got = vcpu.get_msrs(&mut msrs).unwrap_or(0);
                        if got > 0 {
                            let _ = vcpu.set_msrs(&msrs);
                        }
                        tracing::info!(n, got, "MSR round-trip (qemu parity)");
                    }
                }
            }
        }
        match self.kernel_format {
            KernelFormat::BzImage => self.setup_long_mode(&vcpu, self.entry_rip)?,
            KernelFormat::Pvh => self.setup_pvh_boot(&vcpu, self.entry_rip, false)?,
            KernelFormat::Multiboot => self.setup_pvh_boot(&vcpu, self.entry_rip, true)?,
            KernelFormat::Uefi => self.setup_uefi_reset(&vcpu)?,
        }
        // = KVM_SET_LAPIC MUST COME AFTER SET_SREGS/SET_REGS (Cloud Hypervisor ordering) =====
        // CH set_state() does set_sregs BEFORE set_lapic because "SET_LAPIC must come after SET_SREGS,
        // because the latter restores the apic base msr". We used to set LAPIC BEFORE setup_long_mode()
        // (which does set_sregs), so the SREGS write of the APIC base MSR ran after and could reset the
        // LAPIC we configured -> the in-kernel LAPIC timer never arms. In full-irqchip the PIT masks
        // this; in split-irqchip (no PIT) the guest freezes at "clk: Disabling unused clocks".
        {
            if let Ok(mut lapic) = vcpu.get_lapic() {
                let get = |l: &kvm_bindings::kvm_lapic_state, o: usize| -> u32 {
                    u32::from_le_bytes([
                        l.regs[o] as u8,
                        l.regs[o + 1] as u8,
                        l.regs[o + 2] as u8,
                        l.regs[o + 3] as u8,
                    ])
                };
                let set = |l: &mut kvm_bindings::kvm_lapic_state, o: usize, v: u32| {
                    for (i, b) in v.to_le_bytes().iter().enumerate() {
                        l.regs[o + i] = *b as i8;
                    }
                };
                // APIC_LVT0=0x350 (delivery mode bits 8-10: 0b111=ExtINT), APIC_LVT1=0x360 (NMI=0b100).
                if std::env::var("EASYEMU_NO_LVT_FORCE").is_err() {
                    let l0 = get(&lapic, 0x350) & !0x700 | (0x7 << 8);
                    let l1 = get(&lapic, 0x360) & !0x700 | (0x4 << 8);
                    set(&mut lapic, 0x350, l0);
                    set(&mut lapic, 0x360, l1);
                }
                let _ = vcpu.set_lapic(&lapic);
            }
            // split-irqchip + qemu parity: qemu issues KVM_SET_VAPIC_ADDR on each vCPU (strace #38),
            // we never did. With split-irqchip KVM keeps an in-kernel LAPIC; wiring a vAPIC page is
            // what qemu (and CH) do. Give it a scratch page in the low reserved area. Gated so we can
            // A/B it. KVM_SET_VAPIC_ADDR = _IO(KVMIO, 0x93) = 0xae93; arg is a u64 guest-physical addr.
            if self.split_irqchip && std::env::var("EASYEMU_VAPIC").is_ok() {
                use std::os::unix::io::AsRawFd;
                const KVM_SET_VAPIC_ADDR: libc::c_ulong = 0xae93;
                let vapic_addr: u64 = 0xfffbc000; // reuse the identity-map page qemu/CH reserve
                                                  // SAFETY: vcpu fd is valid; arg is a pointer to a u64 (kvm_vapic_addr) that lives for
                                                  // the duration of this ioctl, which reads it.
                let _ = unsafe {
                    libc::ioctl(
                        vcpu.as_raw_fd(),
                        KVM_SET_VAPIC_ADDR as _,
                        &vapic_addr as *const u64,
                    )
                };
            }
        }
        // DIAG: read MSR_IA32_APICBASE (0x1B) back to confirm the LAPIC is enabled (bit 11) and in
        // x2apic mode (bit 10). If bit 11 is clear, no APIC timer can fire.
        {
            use kvm_bindings::{kvm_msr_entry, Msrs};
            if let Ok(mut m) = Msrs::new(1) {
                m.as_mut_slice()[0] = kvm_msr_entry {
                    index: 0x1B,
                    reserved: 0,
                    data: 0,
                };
                if vcpu.get_msrs(&mut m).is_ok() {
                    let v = m.as_slice()[0].data;
                    tracing::info!(
                        apicbase = format!("{:#x}", v),
                        enabled = v & (1 << 11) != 0,
                        x2apic = v & (1 << 10) != 0,
                        "APICBASE readback"
                    );
                }
            }
        }
        // = INTERRUPT DELIVERY VIA KVM_IRQFD (Firecracker's model, the modern one) ============
        // MEASURED: KVM_IRQ_LINE (and its STATUS variant) did not wake a vCPU parked in KVM_RUN on
        // this in-kernel irqchip. KVM_IRQFD registers an eventfd on a GSI: any thread that writes the
        // eventfd makes KVM raise that GSI and wake the parked vCPU - decoupled from the vCPU thread,
        // which is exactly our architecture (vCPU in KVM_RUN, devices in other threads). We register
        // eventfds for the ISA timer line (GSI0), the COM1 line (GSI4) and the virtio line, and drive
        // them from background threads.
        {
            use vmm_sys_util::eventfd::EventFd;
            let mk = |gsi: u32| -> Option<EventFd> {
                match EventFd::new(libc::EFD_NONBLOCK) {
                    Ok(efd) => match self.vm.register_irqfd(&efd, gsi) {
                        Ok(()) => {
                            tracing::info!(gsi, "irqfd registered");
                            Some(efd)
                        }
                        Err(e) => {
                            tracing::warn!(gsi, "register_irqfd failed: {e}");
                            None
                        }
                    },
                    Err(e) => {
                        tracing::warn!("eventfd: {e}");
                        None
                    }
                }
            };
            // Timer tick on GSI0. Wait until systemd is up (guest IDT ready) before writing, so we
            // never inject IRQ0 into an unready guest; then tick ~1kHz so the timer wheel advances.
            // For the UEFI/pc machine there is no systemd console text to wait for (OVMF doesn't write
            // our serial log), but the firmware DOES use the PIT/IRQ0 for delays and its event loop,
            // so tick right away.
            let uefi_tick = self.kernel_format == KernelFormat::Uefi;
            // split-irqchip: GSI0 IRQFD routing is skipped (PIC/IOAPIC are userspace), so the paced-PIT
            // tick below cannot reach the guest. Provide the timer tick by injecting the guest's LAPIC
            // timer vector (0xec, from its LVT timer) to the BSP LAPIC via KVM_SIGNAL_MSI ~1kHz, so a
            // parked idle vCPU is woken to service the clock event. Without this, under split the guest
            // goes fully idle at systemd startup and never wakes (MEASURED: 295 -> 420 lines).
            // split-irqchip keeps the LAPIC IN-KERNEL (only PIC/IOAPIC are userspace). So KVM itself
            // arms each vCPU's LAPIC timer from MSR_IA32_TSCDEADLINE (the guest's clockevent) and delivers
            // it on time — exactly as qemu's split mode does. The old 1kHz fake injection of vector 0xec
            // to both CPUs was WRONG: it injected the timer vector even when the guest had NOT armed its
            // timer, so every vCPU saw "Spurious LAPIC timer interrupt" and the AP's interrupt/APIC state
            // was corrupted — a prime suspect for the 2-vCPU stall. We no longer inject a synthetic timer;
            // the in-kernel LAPIC handles the real TSC-deadline. (If a guest chooses PIT/periodic instead,
            // it programs IOAPIC0 GSI2, which the userspace IOAPIC tick below services.)
            if let (Some(tickfd), Some(cpath)) = (mk(0), self.serial_path_for_tick.clone()) {
                std::thread::spawn(move || {
                    if !uefi_tick {
                        loop {
                            if let Ok(t) = std::fs::read_to_string(&cpath) {
                                if t.contains("Coldplug") || t.contains("Reached target") {
                                    break;
                                }
                            }
                            std::thread::sleep(std::time::Duration::from_millis(50));
                        }
                    }
                    let _ = &cpath;
                    loop {
                        let _ = tickfd.write(1);
                        std::thread::sleep(std::time::Duration::from_micros(1000));
                    }
                });
            }
            // COM1 RX on GSI4: write when bytes are queued for the guest.
            if let Some(rxfd) = mk(4) {
                let rx = self
                    .devices
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .serial_rx
                    .clone();
                std::thread::spawn(move || loop {
                    if !rx.lock().unwrap().is_empty() {
                        let _ = rxfd.write(1);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                });
            }
            // virtio completion on its GSI. In the acpi=off layout virtio sits on GSI 5..7 (within
            // in-kernel IOAPIC0) and uses irqfd; in the ACPI/ioapic2 layout it is on GSI 24+ and is
            // delivered via KVM_SIGNAL_MSI (drive_irq_lines) instead. Only register an irqfd when the
            // GSI is within IOAPIC0's range (GSI < 24).
            let blk_gsi = self.virtio_irq_base;
            let net_gsi = self.virtio_irq_base + 1;
            let gpu_gsi = self.virtio_irq_base + 2;
            {
                let mut d = self.devices.lock().unwrap_or_else(|e| e.into_inner());
                if blk_gsi < 24 {
                    if let Some(vfd) = mk(blk_gsi) {
                        d.blk_irqfd = Some(vfd);
                    }
                }
                // virtio-net completion on its own GSI (only when a NIC is configured).
                if d.net.is_some() && net_gsi < 24 {
                    if let Some(vfd) = mk(net_gsi) {
                        d.net_irqfd = Some(vfd);
                    }
                }
                if d.gpu.is_some() && gpu_gsi < 24 {
                    if let Some(vfd) = mk(gpu_gsi) {
                        d.gpu_irqfd = Some(vfd);
                    }
                }
                if d.pci.is_some() {
                    if let Some(vfd) = mk(PCI_BLK_GSI) {
                        d.pci_irqfd = Some(vfd);
                    }
                }
            }
        }
        // = AP vCPUs (SMP) — OPT-IN (EASYEMU_SMP=1) ===========================================
        // run() historically created/ran only vCPU 0, so >1 vCPU produced "CPU1 failed to report
        // alive state". The AP bring-up below now DOES create the AP vCPUs and gets them through
        // INIT/SIPI (guest reports "smp: Brought up N CPUs"), which fixes that specific symptom.
        // HOWEVER: on this host's in-kernel LAPIC, both the BSP and the AP then park in KVM_RUN at
        // smp_init and the guest never reaches userspace — the IPI/timer wakeup for the parked AP is
        // not delivered (qemu sidesteps this with split-irqchip / a userspace LAPIC). Because that is
        // not yet resolved, SMP is left OFF by default so multi-vCPU configs still boot (as a single
        // active CPU). Set EASYEMU_SMP=1 to exercise the real AP bring-up for further debugging.
        let smp_enabled = self.smp;
        if self.vcpus > 1 && smp_enabled {
            let cpuid_for_ap = cpuid.clone();
            // Give APs their own handle to the serial log so console output printed from an AP (e.g. an
            // AP-side panic or early printk) is captured instead of silently dropped. `serial` is now a
            // shared Arc<Mutex<File>>; dup its raw fd into an independent File for the AP thread.
            let ap_serial: Option<std::fs::File> = {
                let serial_sink = self
                    .devices
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .serial
                    .clone();
                serial_sink.as_ref().and_then(|arc| {
                    use std::os::unix::io::AsRawFd;
                    // AP_SERFILE: capture the AP's serial output to its own file so it can be read in
                    // isolation from the BSP's (diagnostic for the 2-vCPU stall).
                    if let Ok(path) = std::env::var("AP_SERFILE") {
                        return std::fs::OpenOptions::new()
                            .create(true)
                            .append(true)
                            .open(path)
                            .ok();
                    }
                    let f = arc.lock().ok()?;
                    // SAFETY: `f` is a live File behind an acquired lock; dup() takes no user pointer.
                    let fd = unsafe { libc::dup(f.as_raw_fd()) };
                    // SAFETY: `fd` was just dup()'d and is >= 0; wrapping it in File takes exclusive ownership (no double close).
                    if fd >= 0 {
                        // SAFETY: `fd` was just dup()'d and is >= 0; wrapping it in File takes exclusive ownership (no double close).
                        Some(unsafe {
                            <std::fs::File as std::os::unix::io::FromRawFd>::from_raw_fd(fd)
                        })
                    } else {
                        None
                    }
                })
            };
            let ap_msr_indices: Vec<u32> = self
                ._kvm
                .get_msr_index_list()
                .map(|l| l.as_slice().to_vec())
                .unwrap_or_default();
            for ap in 1..self.vcpus {
                let ap_msr_indices = ap_msr_indices.clone();
                let mut ap_vcpu = match self.vm.create_vcpu(ap as u64) {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!(ap, err = %e, "create AP vcpu failed");
                        break;
                    }
                };
                // Patch the x2APIC topology leaf so THIS AP reports its own apic id (ap) and the total
                // cpu count. Otherwise every AP claims apic id 0 (colliding with the BSP) and IPIs
                // misroute, deadlocking smp_init.
                let mut ap_cpuid = cpuid_for_ap.clone();
                let aleaf = ap_cpuid.as_mut_slice();
                let ncpu = self.vcpus as u32;
                for e in aleaf.iter_mut() {
                    if e.function == 0x1 {
                        // Leaf 1 EBX[31:24] = initial APIC ID. Without patching this, every AP reports
                        // APIC ID 0 (same as the BSP); the kernel then programs IPIs for "cpu 1" to the
                        // BSP's LAPIC and logs "clocksource: Watchdog remote CPU 1 read timed out",
                        // never waking the real AP. Patch it to this AP's id.
                        e.ebx = (e.ebx & 0x00ff_ffff) | ((ap as u32) << 24);
                    } else if (e.function == 0xb || e.function == 0x1f) && e.index == 0 {
                        // SMT level: 1 thread/core (matches the BSP path above), id = this AP.
                        e.eax = 0;
                        e.ebx = 1;
                        e.ecx = (1 << 8) | 0;
                        e.edx = ap as u32;
                    } else if (e.function == 0xb || e.function == 0x1f) && e.index == 1 && ncpu > 1
                    {
                        e.ebx = ncpu.max(1);
                        e.ecx = (2 << 8) | 0;
                        e.edx = ap as u32;
                    }
                }
                if let Err(e) = ap_vcpu.set_cpuid2(&ap_cpuid) {
                    tracing::warn!(ap, err = %e, "AP set_cpuid2 failed");
                    continue;
                }
                // TSC frequency parity (qemu does KVM_GET_TSC_KHZ then KVM_SET_TSC_KHZ on EVERY vCPU
                // fd, not just the BSP). Without a matching TSC rate on the AP, its TSC-deadline timer
                // is armed against the wrong frequency, never fires on time, and the AP stays HLT — so
                // the BSP's cross-CPU call hangs and the guest freezes at "clk: Disabling unused clocks".
                if let Ok(khz) = ap_vcpu.get_tsc_khz() {
                    if khz > 0 {
                        let _ = ap_vcpu.set_tsc_khz(khz);
                    }
                }
                {
                    // SAFETY: `xsave` was just produced by get_xsave() for this same AP vcpu; set_xsave only reads it.
                    if let Ok(xsave) = ap_vcpu.get_xsave() {
                        // SAFETY: `xsave` was just produced by get_xsave() for this same AP vcpu; set_xsave only reads it.
                        let _ = unsafe { ap_vcpu.set_xsave(&xsave) };
                    }
                    if let Ok(mut xcrs) = ap_vcpu.get_xcrs() {
                        if let Some(xcr0) = xcrs.xcrs.iter_mut().find(|x| x.xcr == 0) {
                            xcr0.value = 0x7;
                        }
                        let _ = ap_vcpu.set_xcrs(&xcrs);
                    }
                    // Initialize the AP's LAPIC to a clean reset state (qemu does KVM_GET/SET_LAPIC per
                    // vCPU). MEASURED: without a valid LAPIC state the AP never received the BSP's
                    // smp_call_function IPI, so smp_init blocked forever. Round-tripping the LAPIC makes
                    // the in-kernel LAPIC deliver IPIs/timer to the AP.
                    // CRITICAL: force the AP's LAPIC ID (reg 0x20 bits 24-31) to its own vCPU id. If left
                    // at 0 (the reset value we read back), the AP shares the BSP's APIC ID 0, so an IPI
                    // the BSP sends to "CPU 1" (APIC ID 1) targets a non-existent LAPIC and is dropped —
                    // the AP never wakes ("Watchdog remote CPU 1 read timed out"). This is the SMP root cause.
                    if let Ok(mut lapic) = ap_vcpu.get_lapic() {
                        let o = 0x20usize;
                        for (i, b) in ((ap as u32) << 24).to_le_bytes().iter().enumerate() {
                            lapic.regs[o + i] = *b as i8;
                        }
                        let _ = ap_vcpu.set_lapic(&lapic);
                    }
                    // PER-AP MSR ROUND-TRIP (qemu parity): qemu does KVM_GET_MSR_INDEX_LIST +
                    // GET/SET of EVERY supported MSR on EACH vCPU, not just the BSP. This forces KVM to
                    // materialize every per-vCPU MSR — including the LAPIC TSC-deadline/timer MSRs — so
                    // the AP's idle timer is actually armed. MEASURED: without it the AP's TSC-deadline is
                    // written by the guest but KVM never fires it, so the AP stays halted forever (both
                    // vCPUs park in the idle loop and PID1's async work never runs).
                    // Per-AP full MSR round-trip (qemu parity), using the index list captured once before
                    // spawning the AP threads (see `ap_msr_indices`).
                    if !ap_msr_indices.is_empty() {
                        use kvm_bindings::{kvm_msr_entry, Msrs};
                        if let Ok(mut msrs) = Msrs::new(ap_msr_indices.len()) {
                            for (slot, idx) in
                                msrs.as_mut_slice().iter_mut().zip(ap_msr_indices.iter())
                            {
                                *slot = kvm_msr_entry {
                                    index: *idx,
                                    reserved: 0,
                                    data: 0,
                                };
                            }
                            let got = ap_vcpu.get_msrs(&mut msrs).unwrap_or(0);
                            if got > 0 {
                                let _ = ap_vcpu.set_msrs(&msrs);
                            }
                            tracing::info!(ap, n = ap_msr_indices.len(), got, "AP MSR round-trip");
                        }
                    }
                    // Mirror the BSP's MTRR/MSR boot setup on each AP. MEASURED: with only the BSP
                    // configured, the kernel logged "mtrr: your CPUs had inconsistent MTRRdefType
                    // settings ... corrected configuration" and then STALLED at ~0.2s — the corrected
                    // MTRR reprogram on SMP needs every CPU to agree. Setting the same MTRRdefType (and
                    // related boot MSRs) on the APs removes the inconsistency.
                    if true {
                        use kvm_bindings::{kvm_msr_entry, Msrs};
                        let e = |index: u32, data: u64| kvm_msr_entry {
                            index,
                            reserved: 0,
                            data,
                        };
                        let msr_entries = [
                            e(0xFE, 0x508),            // MTRRcap: 8 variable ranges, fixed, WC
                            e(0x2ff, (1 << 11) | 0x6), // MTRRdefType: E=1, default write-back
                            e(0x10a, 0xc02a0eb),       // IA32_ARCH_CAPABILITIES
                            e(0x1a0, 1),               // MISC_ENABLE: fast-string
                            e(0x6e0, 0),               // TSC_DEADLINE cleared (matches BSP)
                        ];
                        if let Ok(mut msrs) = Msrs::new(msr_entries.len()) {
                            for (slot, ent) in
                                msrs.as_mut_slice().iter_mut().zip(msr_entries.iter())
                            {
                                *slot = *ent;
                            }
                            let _ = ap_vcpu.set_msrs(&msrs);
                        }
                    } else {
                        // AP_NO_MTRR: skip the two MTRR MSRs (harmful on the AP) but DO set MISC_ENABLE
                        // fast-string to match the BSP; otherwise early_init_intel clears feature 0x70 on the
                        // AP and it wedges in the serial WARN path.
                        use kvm_bindings::{kvm_msr_entry, Msrs};
                        let e = |index: u32, data: u64| kvm_msr_entry {
                            index,
                            reserved: 0,
                            data,
                        };
                        let ap_fix = [
                            e(0x10a, 0xc02a0eb), // IA32_ARCH_CAPABILITIES (matches BSP)
                            e(0x1a0, 1),         // MISC_ENABLE: fast-string ON
                            e(0x6e0, 0),
                        ];
                        if let Ok(mut msrs) = Msrs::new(ap_fix.len()) {
                            for (slot, ent) in msrs.as_mut_slice().iter_mut().zip(ap_fix.iter()) {
                                *slot = *ent;
                            }
                            let _ = ap_vcpu.set_msrs(&msrs);
                        }
                    }
                    // Do NOT pre-enable the AP's LAPIC here: a matching qemu/KVM AP starts in
                    // KVM_MP_STATE_UNINITIALIZED and KVM_RUN blocks (EAGAIN) until the BSP's INIT/SIPI
                    // moves it to RUNNABLE at the SIPI vector. Forcing APICBASE/LAPIC on from reset made
                    // the AP execute at the firmware reset vector (0xF0000:0xFFF0) -> triple fault.
                }
                let _ap_ser = ap_serial.as_ref().and_then(|f| {
                    use std::os::unix::io::AsRawFd;
                    // SAFETY: `f` is a live File behind an acquired lock; dup() takes no user pointer.
                    let fd = unsafe { libc::dup(f.as_raw_fd()) };
                    // SAFETY: `fd` was just dup()'d and is >= 0; wrapping it in File takes exclusive ownership (no double close).
                    if fd >= 0 {
                        // SAFETY: `fd` was just dup()'d and is >= 0; wrapping it in File takes exclusive ownership (no double close).
                        Some(unsafe {
                            <std::fs::File as std::os::unix::io::FromRawFd>::from_raw_fd(fd)
                        })
                    } else {
                        None
                    }
                });
                let smem_ap = self.memory.clone();
                let devs_ap = self.devices.clone();
                let ctx_ap = self.ctx.clone();
                std::thread::spawn(move || {
                    // SAFETY: pthread_self() takes no args.
                    let ap_tid = unsafe { libc::pthread_self() } as u64;
                    AP_TIDS.lock().unwrap().push(ap_tid);
                    // Wait until the BSP has entered the guest, so APs do not race the BSP's guest setup
                    // with repeated KVM_RUN attempts during early bring-up.
                    while !BSP_ENTERED_GUEST.load(std::sync::atomic::Ordering::SeqCst) {
                        std::thread::sleep(std::time::Duration::from_micros(100));
                    }
                    let mut cnt = [0u64; 8];
                    let stall_dbg = std::env::var("EASYEMU_STALL").is_ok();
                    let mut last_dump = std::time::Instant::now();
                    loop {
                        if stall_dbg && last_dump.elapsed().as_secs() >= 6 {
                            last_dump = std::time::Instant::now();
                            if let (Ok(r), Ok(sr)) = (ap_vcpu.get_regs(), ap_vcpu.get_sregs()) {
                                let mp = ap_vcpu.get_mp_state().map(|m| m.mp_state).unwrap_or(9999);
                                let stack = dump_kernel_stack_mem(&smem_ap, sr.cr3, r.rsp, r.rip)
                                    .unwrap_or_default();
                                use kvm_bindings::{kvm_msr_entry, Msrs};
                                let rd = |idx: u32| -> u64 {
                                    Msrs::new(1)
                                        .ok()
                                        .and_then(|mut m| {
                                            m.as_mut_slice()[0] = kvm_msr_entry {
                                                index: idx,
                                                reserved: 0,
                                                data: 0,
                                            };
                                            ap_vcpu
                                                .get_msrs(&mut m)
                                                .ok()
                                                .map(|_| m.as_slice()[0].data)
                                        })
                                        .unwrap_or(0)
                                };
                                let tscdl = rd(0x6e0);
                                let tsc = rd(0x10);
                                let lapic_timer = ap_vcpu.get_lapic().ok().map(|l| {
                                    let g = |o: usize| {
                                        u32::from_le_bytes([
                                            l.regs[o] as u8,
                                            l.regs[o + 1] as u8,
                                            l.regs[o + 2] as u8,
                                            l.regs[o + 3] as u8,
                                        ])
                                    };
                                    (g(0x320), g(0x380), g(0x390)) // LVT timer, initial count, current count
                                });
                                // SVR(0xF0: bit8 = APIC software enable), TPR(0x80), ISR/IRR presence, ESR(0x280).
                                let ap_svr = ap_vcpu.get_lapic().ok().map(|l| {
                                    let g=|o:usize| u32::from_le_bytes([l.regs[o] as u8,l.regs[o+1] as u8,l.regs[o+2] as u8,l.regs[o+3] as u8]);
                                    let irr_pending = (0..8).any(|w| g(0x200+w*0x10) != 0);
                                    format!("svr={:#x}(en={}) tpr={:#x} id={:#x} irr_pending={} esr={:#x}", g(0xF0), g(0xF0)&0x100!=0, g(0x80), g(0x20)>>24, irr_pending, g(0x280))
                                }).unwrap_or_default();
                                tracing::warn!(ap, rip=format!("{:#x}",r.rip), iflag=(r.rflags&0x200!=0), mp,
                                    tsc=format!("{:#x}",tsc), tscdl=format!("{:#x}",tscdl),
                                    tscdl_past=(tscdl!=0 && tscdl<=tsc), lapic=?lapic_timer, ap_svr=%ap_svr, stack=%stack, "AP PERIODIC STACK");
                            }
                        }
                        LAST_EXIT_MS.store(now_millis(), std::sync::atomic::Ordering::Relaxed);
                        match ap_vcpu.run() {
                            Ok(VcpuExit::Shutdown) | Ok(VcpuExit::InternalError) => {
                                tracing::warn!(ap, "AP shutdown/ierr");
                                break;
                            }
                            // CH-style: the AP services its OWN MMIO/PIO exit directly against the
                            // shared device set (behind a short mutex). No forwarding to the BSP, no
                            // round-trip, no cross-vCPU stall — exactly Cloud Hypervisor's model.
                            // After servicing, run drive_irq_lines on THIS thread so the completion the
                            // exit produced is delivered level-based (re-asserted until the guest ACKs),
                            // exactly as the BSP loop does — a single-shot inline MSI could be lost.
                            Ok(ex @ VcpuExit::MmioRead(..)) => {
                                cnt[2] += 1;
                                let mut d = devs_ap.lock().unwrap_or_else(|e| e.into_inner());
                                d.handle_exit(ex, &ctx_ap);
                                d.drive_irq_lines(&ctx_ap);
                            }
                            Ok(ex @ VcpuExit::MmioWrite(..)) => {
                                cnt[3] += 1;
                                let mut d = devs_ap.lock().unwrap_or_else(|e| e.into_inner());
                                d.handle_exit(ex, &ctx_ap);
                                d.drive_irq_lines(&ctx_ap);
                            }
                            Ok(ex @ VcpuExit::IoIn(..)) => {
                                cnt[1] += 1;
                                let mut d = devs_ap.lock().unwrap_or_else(|e| e.into_inner());
                                d.handle_exit(ex, &ctx_ap);
                                d.drive_irq_lines(&ctx_ap);
                            }
                            Ok(ex @ VcpuExit::IoOut(..)) => {
                                cnt[0] += 1;
                                let mut d = devs_ap.lock().unwrap_or_else(|e| e.into_inner());
                                d.handle_exit(ex, &ctx_ap);
                                d.drive_irq_lines(&ctx_ap);
                            }
                            Ok(VcpuExit::Hlt) => {
                                cnt[4] += 1;
                            }
                            Ok(_) => {
                                cnt[7] += 1;
                            }
                            Err(e) => {
                                // KVM returns EAGAIN when an AP isn't runnable yet (MP_STATE_UNINITIALIZED
                                // before the BSP's INIT/SIPI). Sleep briefly and retry rather than exiting.
                                if e.errno() == libc::EAGAIN {
                                    std::thread::sleep(std::time::Duration::from_micros(200));
                                    continue;
                                }
                                if e.errno() == libc::EINTR {
                                    if let (Ok(r), Ok(sr)) =
                                        (ap_vcpu.get_regs(), ap_vcpu.get_sregs())
                                    {
                                        let stack =
                                            dump_kernel_stack_mem(&smem_ap, sr.cr3, r.rsp, r.rip)
                                                .unwrap_or_default();
                                        let tscdl = {
                                            use kvm_bindings::{kvm_msr_entry, Msrs};
                                            Msrs::new(1)
                                                .ok()
                                                .and_then(|mut m| {
                                                    m.as_mut_slice()[0] = kvm_msr_entry {
                                                        index: 0x6e0,
                                                        reserved: 0,
                                                        data: 0,
                                                    };
                                                    ap_vcpu
                                                        .get_msrs(&mut m)
                                                        .ok()
                                                        .map(|_| m.as_slice()[0].data)
                                                })
                                                .unwrap_or(0)
                                        };
                                        let tscnow = {
                                            use kvm_bindings::{kvm_msr_entry, Msrs};
                                            Msrs::new(1)
                                                .ok()
                                                .and_then(|mut m| {
                                                    m.as_mut_slice()[0] = kvm_msr_entry {
                                                        index: 0x10,
                                                        reserved: 0,
                                                        data: 0,
                                                    };
                                                    ap_vcpu
                                                        .get_msrs(&mut m)
                                                        .ok()
                                                        .map(|_| m.as_slice()[0].data)
                                                })
                                                .unwrap_or(0)
                                        };
                                        tracing::info!(ap, rip=format!("{:#x}",r.rip), rsp=format!("{:#x}",r.rsp),
                                            iflag=(r.rflags&0x200!=0), tsc=format!("{:#x}",tscnow), tscdl=format!("{:#x}",tscdl),
                                            stack=%stack, "AP STALL STACK");
                                    }
                                    continue;
                                }
                                tracing::warn!(ap, err = %e, "AP run err");
                                break;
                            }
                        }
                        static REPORT: std::sync::atomic::AtomicU64 =
                            std::sync::atomic::AtomicU64::new(0);
                        if tracing::enabled!(tracing::Level::DEBUG) {
                            let n = REPORT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if n % 2000 == 0 {
                                let (rip, iflag) = ap_vcpu
                                    .get_regs()
                                    .ok()
                                    .map(|r| (r.rip, r.rflags & 0x200 != 0))
                                    .unwrap_or((0, false));
                                let mp = ap_vcpu.get_mp_state().map(|m| m.mp_state).unwrap_or(9999);
                                tracing::info!(
                                    ap,
                                    ioout = cnt[0],
                                    ioin = cnt[1],
                                    mmior = cnt[2],
                                    mmiow = cnt[3],
                                    hlt = cnt[4],
                                    other = cnt[7],
                                    rip = format!("{:#x}", rip),
                                    iflag,
                                    mp,
                                    "AP exits"
                                );
                            }
                        }
                    }
                });
                tracing::info!(ap, "AP vCPU thread started");
            }
        }
        // = INPUT WAKE PATH =========================================================================
        // The vCPU parks in KVM_RUN on HLT when the guest is idle (a desktop sitting at the login
        // prompt is exactly this). VNC pushes key/mouse events from its own thread; without a wake the
        // run loop never reaches drive_irq_lines() to drain them into the virtio-input queue, so the
        // guest sees nothing. Install a benign SIGUSR1 handler, remember our thread id, and spawn a
        // watcher that sends SIGUSR1 to us whenever the input queue is non-empty. KVM_RUN then returns
        // EINTR, the loop drains + fills the event buffers + raises the input IRQ, and re-enters.
        {
            // SAFETY: `sa` is a zeroed, fully-initialized sigaction for SIGUSR1; sigaction reads it for the call only.
            unsafe {
                let mut sa: libc::sigaction = std::mem::zeroed();
                sa.sa_sigaction = sigusr1_noop as usize;
                sa.sa_flags = 0; // no SA_RESTART: we WANT KVM_RUN to return EINTR
                libc::sigemptyset(&mut sa.sa_mask);
                libc::sigaction(libc::SIGUSR1, &sa, std::ptr::null_mut());
            }
            // SAFETY: pthread_self() takes no arguments and cannot fail.
            let bsp_tid = unsafe { libc::pthread_self() } as u64;
            BSP_TID.store(bsp_tid, std::sync::atomic::Ordering::Relaxed);
            // NOTE: there is deliberately NO periodic heartbeat/kick of the BSP. Cloud Hypervisor and
            // qemu leave each vCPU blocked in vcpu.run() and wake it only on real events (an interrupt
            // becoming injectable, an exit/reset/debug eventfd, or a pause/kick). A blind periodic
            // kick burns CPU and is not what the reference VMMs do; the split-irqchip interrupt
            // routing (virtio + serial via the userspace IOAPIC0) is what actually keeps the guest
            // moving. If a host-specific HLT-wake bug ever needs a workaround, it is opt-in only.
            // EVENT-DRIVEN WAKE: create the eventfd, publish it, and run ONE epoll thread that blocks on
            // it. Any producer (VNC input, tap RX, serial RX) calls notify_wake(); this thread wakes,
            // immediately kicks the BSP out of KVM_RUN, and the run loop drains the queues. No 5ms poll.
            // SAFETY: eventfd(2) with valid flags returns a new fd or -1.
            let efd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
            if efd >= 0 {
                let _ = WAKE_FD.set(efd);
                // SAFETY: epoll_create1 takes only a flags word and returns a new fd (or -1).
                let ep = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
                if ep >= 0 {
                    let mut ev = libc::epoll_event {
                        events: libc::EPOLLIN as u32,
                        u64: efd as u64,
                    };
                    // SAFETY: registering `efd` on the epoll fd; `ev` is a valid event on the stack.
                    unsafe {
                        libc::epoll_ctl(ep, libc::EPOLL_CTL_ADD, efd, &mut ev);
                    }
                    std::thread::spawn(move || {
                        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 4];
                        loop {
                            // Block indefinitely until a producer notifies; no CPU while idle.
                            // SAFETY: `events` is a 4-element array on the stack; epoll_wait writes at
                            // most that many events and blocks for -1 ms (forever).
                            let n = unsafe { libc::epoll_wait(ep, events.as_mut_ptr(), 4, -1) };
                            if n <= 0 {
                                continue;
                            }
                            // Drain the eventfd counter.
                            let mut buf = [0u8; 8];
                            // SAFETY: `buf` is 8 bytes and `efd` is a valid eventfd; reading the counter
                            // is the eventfd protocol. The result is intentionally ignored (we only wake).
                            unsafe {
                                libc::read(efd, buf.as_mut_ptr() as *mut _, 8);
                            }
                            let t = BSP_TID.load(std::sync::atomic::Ordering::Relaxed);
                            if t != 0 {
                                // SAFETY: `t` is a pthread_t from BSP_TID (pthread_self); pthread_kill only signals it.
                                unsafe {
                                    libc::pthread_kill(t as libc::pthread_t, libc::SIGUSR1);
                                }
                            }
                        }
                    });
                }
            }
            // Keep the input queue handle alive for the VNC path (VNC calls `notify_wake` after pushing;
            // we also expose the queue itself). No polling thread — the epoll thread above handles wake.
            let _ = &self.devices;
        }
        // = HOST TIMER THREAD (qemu/CH-parity): a dedicated thread delivers the guest's LAPIC-timer
        // interrupt to an idle (HLT) vCPU. WHY A THREAD: when the guest goes tickless the vCPU parks
        // inside KVM_RUN (kvm_vcpu_block) and the run loop does NOT iterate, so injecting from the loop
        // never happens. qemu/CH deliver timer IRQs from their host event-loop thread instead. We dup
        // the VM fd and, ~1kHz, KVM_SIGNAL_MSI the guest's own LVT-timer vector (read from LAPIC 0x320
        // by the run loop into BSP_TIMER_VEC) to the BSP LAPIC — KVM posts it to the IRR and kicks the
        // vCPU awake. This is the split-mode timer source; harmless in full mode (the in-kernel PIT
        // also ticks; the guest ignores the extra vector since it re-arms its own timer).
        {
            use std::os::unix::io::AsRawFd;
            let vm_fd = self.vm.as_raw_fd();
            // SAFETY: dup of a valid fd; the copy is independently owned by the timer thread.
            let dup_fd = unsafe { libc::dup(vm_fd) };
            if dup_fd >= 0 {
                let us: u64 = std::env::var("EASYEMU_TIMER_TICK")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                if us > 0 {
                    std::thread::spawn(move || {
                        const KVM_SIGNAL_MSI: libc::c_ulong = 0x4020_aea5; // _IOW(0xAE, 0xa5, struct kvm_msi[32])
                        loop {
                            std::thread::sleep(std::time::Duration::from_micros(us));
                            // Kick the BSP out of KVM_RUN so the run loop iterates and PUBLISHES the
                            // guest's current LVT vector (BSP_TIMER_VEC). Without an iteration the loop
                            // is parked and we never learn the vector. This kick is the equivalent of
                            // qemu's host-loop wakeup; the real interrupt is the SIGNAL_MSI below.
                            let bt = BSP_TID.load(std::sync::atomic::Ordering::Relaxed);
                            // SAFETY: bt came from BSP_TID (a pthread_self); pthread_kill only signals it.
                            if bt != 0 {
                                // SAFETY: bt came from BSP_TID (a pthread_self); pthread_kill only signals it.
                                unsafe {
                                    libc::pthread_kill(bt as libc::pthread_t, libc::SIGUSR1);
                                }
                            }
                            let vec = BSP_TIMER_VEC.load(std::sync::atomic::Ordering::Relaxed);
                            if vec < 0x20 {
                                continue;
                            }
                            // struct kvm_msi { __u32 address_lo, address_hi, data, flags, devid; __u8 pad[12]; }
                            // = 4*5 + 12 = 32 bytes.
                            #[repr(C)]
                            struct Msi {
                                alo: u32,
                                ahi: u32,
                                data: u32,
                                flags: u32,
                                devid: u32,
                                pad: [u8; 12],
                            }
                            let msi = Msi {
                                alo: 0xFEE0_0000,
                                ahi: 0,
                                data: vec as u32,
                                flags: 0,
                                devid: 0,
                                pad: [0; 12],
                            };
                            // SAFETY: dup_fd is a valid vm fd owned by this thread; KVM_SIGNAL_MSI reads the struct.
                            let rc = unsafe {
                                libc::ioctl(dup_fd, KVM_SIGNAL_MSI as _, &msi as *const Msi)
                            };
                            static LOGGED: std::sync::atomic::AtomicBool =
                                std::sync::atomic::AtomicBool::new(false);
                            if !LOGGED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                                tracing::warn!(
                                    vec = format!("{:#x}", vec),
                                    rc = rc,
                                    errno =
                                        std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
                                    "SPLIT TIMER MSI inject"
                                );
                            }
                        }
                    });
                }
            }
        }
        // STALL WATCHDOG (diagnostic): if EASYEMU_STALL is set, kick the BSP + all AP threads with
        // SIGUSR1 when no vCPU exit has happened for ~8s, so each dumps its kernel stack in-thread.
        if std::env::var("EASYEMU_STALL").is_ok() {
            LAST_EXIT_MS.store(now_millis(), std::sync::atomic::Ordering::Relaxed);
            std::thread::spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(2));
                let last = LAST_EXIT_MS.load(std::sync::atomic::Ordering::Relaxed);
                if now_millis().saturating_sub(last) < 8000 {
                    continue;
                }
                let t = BSP_TID.load(std::sync::atomic::Ordering::Relaxed);
                if t != 0 {
                    // SAFETY: t is the BSP's pthread_t; pthread_kill only signals that thread.
                    unsafe {
                        libc::pthread_kill(t as libc::pthread_t, libc::SIGUSR1);
                    }
                }
                for tid in AP_TIDS.lock().unwrap().iter().copied() {
                    if tid != 0 {
                        // SAFETY: tid came from an AP thread's pthread_self; signal only.
                        unsafe {
                            libc::pthread_kill(tid as libc::pthread_t, libc::SIGUSR1);
                        }
                    }
                }
            });
        }
        BSP_ENTERED_GUEST.store(true, std::sync::atomic::Ordering::SeqCst);
        // EXIT PROFILE is a debug-only per-second exit-reason histogram (RUST_LOG=debug).
        let profile = tracing::enabled!(tracing::Level::DEBUG);
        let mut cnt = [0u64; 8];
        let mut last_report = std::time::Instant::now();
        let mut mpstate = String::new();
        loop {
            // Drive the level-triggered virtio IRQ lines BEFORE entering the guest. Doing this at the
            // TOP of the iteration is essential: an MMIO ISR read acks the interrupt and marks the line
            // for deassert, but the MMIO arms `continue` straight back to vcpu.run(), skipping any
            // bottom-of-loop drive. With the drive only at the bottom, the still-high level INTx was
            // re-injected on the very next KVM_RUN before we ever dropped it -> an endless spurious
            // interrupt storm (~100k ISR reads, 99.9% isr=0, for a few hundred real notifications), and
            // guests crashed at random kernel addresses. Drive here so the deassert lands first.
            // Graceful stop: an external supervisor's SIGTERM/SIGINT set SHUTDOWN. Return Ok so the
            // MicroVm drops, running destructors (fds close, overlay flushes) — a clean stop, not a
            // SIGABRT that skips cleanup.
            if SHUTDOWN.load(std::sync::atomic::Ordering::SeqCst)
                || VM_STOP.load(std::sync::atomic::Ordering::SeqCst)
            {
                tracing::info!("stop requested; stopping VM cleanly");
                return Ok(());
            }
            // PAUSE: hold here (OUTSIDE KVM_RUN) so the full vCPU state is stable and readable. The
            // state setter for `PAUSED_BY` is written by pause_vm(); we simply spin-sleep until resumed.
            while PAUSED.load(std::sync::atomic::Ordering::SeqCst) {
                if SHUTDOWN.load(std::sync::atomic::Ordering::SeqCst) {
                    return Ok(());
                }
                // Service a pending snapshot op HERE: this thread owns `vcpu`, and we are outside
                // KVM_RUN, so its full state is stable for KVM_GET_*/SET_*.
                snapshot::service(&vcpu);
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            LAST_EXIT_MS.store(now_millis(), std::sync::atomic::Ordering::Relaxed);
            self.devices
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .drive_irq_lines(&self.ctx);
            // (No per-iteration get_lapic here: KVM_GET_LAPIC can mutate LAPIC state, and reading it
            // every loop iteration stole/clobbered the pending timer interrupt. The optional host
            // timer thread is disabled by default; split relies on the in-kernel LAPIC timer.)
            if tracing::enabled!(tracing::Level::DEBUG) {
                static SD: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                let n = SD.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if n % 4000 == 0 {
                    if let (Ok(r), Ok(sr)) = (vcpu.get_regs(), vcpu.get_sregs()) {
                        tracing::info!(
                            n,
                            rip = format!("{:#x}", r.rip),
                            cr0 = format!("{:#x}", sr.cr0),
                            cr4 = format!("{:#x}", sr.cr4),
                            efer = format!("{:#x}", sr.efer),
                            rflags = format!("{:#x}", r.rflags),
                            "STATE"
                        );
                    }
                }
            }
            let run_result = vcpu.run();
            // EINTR IS ALWAYS A "GO BACK AND DRIVE IRQS", NOT AN ERROR. We break KVM_RUN on purpose to
            // wake a HLT-parked vCPU: (a) the diagnostic stall watchdog, and (b) INPUT — when VNC pushes
            // key/mouse events the run loop must leave KVM_RUN to drain the queue into the virtio-input
            // event queue and raise the input IRQ (the guest is otherwise parked in select()/HLT and the
            // queue would never be drained). `continue` returns to the top of the loop, which calls
            // drive_irq_lines() and then re-enters KVM_RUN.
            if let Err(e) = &run_result {
                if e.errno() == libc::EINTR {
                    if std::env::var("EASYEMU_STALL").is_ok() {
                        if let (Ok(r), Ok(sr)) = (vcpu.get_regs(), vcpu.get_sregs()) {
                            let stack = dump_kernel_stack_mem(&self.memory, sr.cr3, r.rsp, r.rip)
                                .unwrap_or_default();
                            use kvm_bindings::{kvm_msr_entry, Msrs};
                            let rd = |idx: u32| -> u64 {
                                Msrs::new(1)
                                    .ok()
                                    .and_then(|mut m| {
                                        m.as_mut_slice()[0] = kvm_msr_entry {
                                            index: idx,
                                            reserved: 0,
                                            data: 0,
                                        };
                                        vcpu.get_msrs(&mut m).ok().map(|_| m.as_slice()[0].data)
                                    })
                                    .unwrap_or(0)
                            };
                            let tscdl = rd(0x6e0);
                            let tsc = rd(0x10);
                            let lapic = vcpu.get_lapic().ok().map(|l| {
                                let g=|o:usize| u32::from_le_bytes([l.regs[o] as u8,l.regs[o+1] as u8,l.regs[o+2] as u8,l.regs[o+3] as u8]);
                                // SVR(0xF0), TPR(0x80), LVT0(0x350), LVT1(0x360), LVT-timer(0x320),
                                // timer initial(0x380) & current(0x390) counts.
                                (format!("id={:#x} svr={:#x} tpr={:#x} lvt0={:#x} lvt1={:#x} lvtt={:#x} icr={:#x} ccr={:#x}",
                                    g(0x20)>>24, g(0xF0), g(0x80), g(0x350), g(0x360), g(0x320), g(0x380), g(0x390)))
                            });
                            // Full LAPIC IRR (0x200..0x210) and ISR (0x100..0x110) decoded to the set of
                            // pending / in-service vector numbers, so a stalled (HLT-parked) vCPU shows
                            // exactly which interrupt KVM is or is not deferring.
                            let (irr, isr) = vcpu
                                .get_lapic()
                                .ok()
                                .map(|l| {
                                    let g = |o: usize| {
                                        u32::from_le_bytes([
                                            l.regs[o] as u8,
                                            l.regs[o + 1] as u8,
                                            l.regs[o + 2] as u8,
                                            l.regs[o + 3] as u8,
                                        ])
                                    };
                                    let mut iv = Vec::new();
                                    let mut sv = Vec::new();
                                    for w in 0..8 {
                                        let ir = g(0x200 + w * 0x10);
                                        let sr = g(0x100 + w * 0x10);
                                        for b in 0..32 {
                                            if ir & (1 << b) != 0 {
                                                iv.push(w * 32 + b);
                                            }
                                            if sr & (1 << b) != 0 {
                                                sv.push(w * 32 + b);
                                            }
                                        }
                                    }
                                    (iv, sv)
                                })
                                .unwrap_or((Vec::new(), Vec::new()));
                            tracing::warn!(rip=format!("{:#x}",r.rip), iflag=(r.rflags&0x200!=0),
                                tsc=format!("{:#x}",tsc), tscdl=format!("{:#x}",tscdl), tscdl_past=(tscdl!=0&&tscdl<=tsc),
                                lapic=?lapic, irr=?irr, isr=?isr, stack=%stack, "BSP STALL STACK");
                        }
                    }
                    continue;
                }
            }
            let ex = run_result?;
            let is_internal_err = matches!(&ex, VcpuExit::InternalError);
            // Always-on exit accounting (one relaxed atomic bump; negligible on the exit path).
            metrics::global().record_exit(match &ex {
                VcpuExit::IoIn(..) => metrics::ExitKind::IoIn,
                VcpuExit::IoOut(..) => metrics::ExitKind::IoOut,
                VcpuExit::MmioRead(..) => metrics::ExitKind::MmioRead,
                VcpuExit::MmioWrite(..) => metrics::ExitKind::MmioWrite,
                VcpuExit::Hlt => metrics::ExitKind::Hlt,
                VcpuExit::Shutdown => metrics::ExitKind::Shutdown,
                VcpuExit::Intr => metrics::ExitKind::Intr,
                _ => metrics::ExitKind::Other,
            });
            let kind = if profile {
                Some(match &ex {
                    VcpuExit::IoOut(..) => 0,
                    VcpuExit::IoIn(..) => 1,
                    VcpuExit::MmioRead(..) => 2,
                    VcpuExit::MmioWrite(..) => 3,
                    VcpuExit::Hlt => 4,
                    VcpuExit::Shutdown => 5,
                    VcpuExit::Intr => 6,
                    _ => 7,
                })
            } else {
                None
            };
            let action = self
                .devices
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .handle_exit(ex, &self.ctx);
            if action == ExitAction::Stop {
                return Ok(());
            }
            if is_internal_err {
                static IE_LOGGED: std::sync::atomic::AtomicU64 =
                    std::sync::atomic::AtomicU64::new(0);
                let n = IE_LOGGED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if n < 8 {
                    // Read the raw kvm_run.internal fields: suberror names the failure class
                    // (1=EMULATION, 2=UNSUPPORTED, 3=HYPERV, 4=IRQ_WINDOW...), ndata+data carry detail.
                    let (suberror, ndata, d0, d1) = {
                        let kr = vcpu.get_kvm_run();
                        // SAFETY: `kr` is the vcpu's own kvm_run mmap; reading its `internal` union is
                        // valid when exit_reason == KVM_EXIT_INTERNAL_ERROR (which we are handling).
                        unsafe {
                            let int = &kr.__bindgen_anon_1.internal;
                            (int.suberror, int.ndata, int.data[0], int.data[1])
                        }
                    };
                    if let Ok(r) = vcpu.get_regs() {
                        let sr = vcpu.get_sregs().ok();
                        tracing::warn!(
                            rip = format!("{:#x}", r.rip),
                            rsp = format!("{:#x}", r.rsp),
                            rax = format!("{:#x}", r.rax),
                            rbx = format!("{:#x}", r.rbx),
                            rdx = format!("{:#x}", r.rdx),
                            suberror,
                            ndata,
                            d0 = format!("{:#x}", d0),
                            d1 = format!("{:#x}", d1),
                            cr0 = sr
                                .as_ref()
                                .map(|s| format!("{:#x}", s.cr0))
                                .unwrap_or_default(),
                            cr3 = sr
                                .as_ref()
                                .map(|s| format!("{:#x}", s.cr3))
                                .unwrap_or_default(),
                            cr4 = sr
                                .as_ref()
                                .map(|s| format!("{:#x}", s.cr4))
                                .unwrap_or_default(),
                            efer = sr
                                .as_ref()
                                .map(|s| format!("{:#x}", s.efer))
                                .unwrap_or_default(),
                            "KVM_EXIT_INTERNAL_ERROR"
                        );
                    }
                }
            }
            if let Some(idx) = kind {
                cnt[idx] += 1;
                if last_report.elapsed().as_secs() >= 1 {
                    if let Ok(s) = vcpu.get_mp_state() {
                        mpstate = format!("{:?}", s.mp_state);
                    }
                    tracing::debug!(
                        ioout=cnt[0], ioin=cnt[1], mmior=cnt[2], mmiow=cnt[3],
                        hlt=cnt[4], shutdown=cnt[5], intr=cnt[6], other=cnt[7],
                        mp = %mpstate, "EXIT PROFILE"
                    );
                    cnt = [0u64; 8];
                    last_report = std::time::Instant::now();
                }
            }
            // Also drive at the bottom so device work done during this exit (e.g. a queue notify that
            // raised a new interrupt) is asserted before the next iteration's top-of-loop drive.
            self.devices
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .drive_irq_lines(&self.ctx);
        }
    }
}

/// Throttled warning for an I/O port we do not model. Keeps each distinct (dir, port) to a handful
/// of log lines so a real model gap is visible without flooding the console.
fn warn_unmodeled_io(dir: &str, port: u16) {
    use std::collections::HashSet;
    use std::sync::Mutex;
    use std::sync::OnceLock;
    // Ports that are DELIBERATELY absent (not a model gap), so no warning:
    //  - PCI config (0xCF8/0xCFC/0xCF9): qemu microvm with pcie=off has no PCI bus; reading them as
    //    0xFF is exactly what the reference does. FreeBSD probes them and correctly finds no device.
    //  - 0x80 (POST/delay), 0x92 (A20), 0x70/0x71 (CMOS index/data), 0x61 (speaker, handled by KVM PIT).
    const KNOWN_ABSENT: &[u16] = &[0xCF8, 0xCFC, 0xCFD, 0xCFE, 0xCFF, 0xCF9, 0x80, 0x92, 0x61];
    if KNOWN_ABSENT.contains(&port) {
        return;
    }
    static SEEN: OnceLock<Mutex<HashSet<(String, u16)>>> = OnceLock::new();
    let set = SEEN.get_or_init(|| Mutex::new(HashSet::new()));
    let mut g = set.lock().unwrap_or_else(|e| e.into_inner());
    if g.len() < 64 && g.insert((dir.to_string(), port)) {
        tracing::warn!(
            dir,
            port = format!("{:#x}", port),
            "unmodeled I/O port access"
        );
    }
}

/// Apply the fixed Skylake-Client-v4 CPU model (qemu target/i386/cpu.c, version 4) to the
/// host-supported CPUID entries in place. This is a pure transform so it can be unit-tested against
/// the reference definition. `tsc_deadline` reflects whether KVM_CAP_TSC_DEADLINE_TIMER is usable.
///
/// PRINCIPLE (learned from FreeBSD-only bugs): the CPU a guest sees is a CLOSED, declared model, not
/// the host passed through. Leaves above the model bounds are zeroed (host-leak guard); the model's
/// identity, topology, feature masks and TSC/XSAVE leaves are set explicitly; leaf 0xD is left alone
/// because it must match KVM's real XSAVE area.
/// Add the KVM PV Timing Info leaf (CPUID 0x40000010: EAX = TSC kHz, EBX = local-APIC bus frequency)
/// to `entries`, raising the KVM signature leaf's max basic leaf so the guest probes it. This is what
/// Cloud Hypervisor does explicitly; the host-supported CPUID does not include this leaf. A Linux KVM
/// guest reads it to learn the exact TSC rate instead of calibrating — impossible in split-irqchip,
/// which has no in-kernel PIT — so without it the TSC-deadline timer is armed against the wrong
/// frequency and the idle vCPU never wakes.
fn add_tsc_timing_leaf(entries: &mut Vec<kvm_bindings::kvm_cpuid_entry2>, tsc_khz: u32) {
    let mut found = false;
    for e in entries.iter_mut() {
        if e.function == 0x4000_0010 && e.index == 0 {
            e.eax = tsc_khz;
            e.ebx = 1_000_000; // KVM's hardcoded 1GHz APIC bus (APIC_BUS_CYCLE_NS = 1ns)
            e.ecx = 0;
            e.edx = 0;
            found = true;
        }
    }
    if !found {
        let mut e: kvm_bindings::kvm_cpuid_entry2 = Default::default();
        e.function = 0x4000_0010;
        e.index = 0;
        e.eax = tsc_khz;
        e.ebx = 1_000_000;
        entries.push(e);
    }
    for e in entries.iter_mut() {
        if e.function == 0x4000_0000 && e.index == 0 && e.eax < 0x4000_0010 {
            e.eax = 0x4000_0010;
        }
    }
}

fn apply_cpu_model(entries: &mut [kvm_bindings::kvm_cpuid_entry2], tsc_deadline: bool) {
    apply_cpu_model_n(entries, tsc_deadline, 0, 1, 0)
}

/// `apply_cpu_model` with SMP topology: `apic_id` is this vCPU's x2APIC id, `ncpus` the total logical
/// processors. Leaf 0x0B/0x1F must report every CPU's real x2APIC id or the guest computes all APs' ids
/// as 0 (colliding with the BSP) and IPIs misroute — which deadlocks SMP bring-up.
/// `tsc_khz` is the vCPU's real KVM TSC frequency (0 if unknown): leaf 0x15/0x16 must report it so a
/// guest that derives its TSC rate from CPUID (no in-kernel PIT to calibrate — split-irqchip) arms its
/// TSC-deadline against the true frequency instead of a fictional one.
fn apply_cpu_model_n(
    entries: &mut [kvm_bindings::kvm_cpuid_entry2],
    tsc_deadline: bool,
    apic_id: u32,
    ncpus: u32,
    tsc_khz: u32,
) {
    const KVM_CPUID_SIGNATURE: u32 = 0x4000_0000;
    const KVM_CPUID_FEATURES: u32 = 0x4000_0001;
    // = FIXED Skylake-Client-v4 CPU MODEL (qemu target/i386/cpu.c, version 4) ==============
    // We do NOT pass the host CPU through. The host reports 128 logical processors and a cache /
    // topology that NetBSD's x86_cpu_topology() turns into a divide-by-zero (a triple fault we
    // measured at its `div %ecx`). We present a stable, well-defined Skylake-Client-v4 with a
    // SINGLE vCPU topology, which is what this VMM actually runs. Feature bits are masked to the
    // qemu model's set (v4 = IBRS + XSAVES, no TSX), so a guest sees exactly one known CPU.
    //
    // A KVM guest must still only advertise features KVM can actually emulate, so we start from
    // the host-supported CPUID and AND the model bits with what KVM left enabled. The identity,
    // topology and hypervisor leaves are set explicitly.
    let mut have_sig = false;
    let mut have_max = false;
    let mut have_ext_max = false;
    let mut have_tsc_leaf = false;
    // = MODEL BOUNDS + HOST-LEAK GUARD ====================================================
    // A Skylake-Client implements basic leaves up to 0x16 and extended leaves up to 0x80000008.
    // The KVM "supported CPUID" set mirrors the HOST, which may expose leaves ABOVE these bounds
    // (a newer host CPU). Passing such a leaf through would advertise a feature this model does
    // not claim - exactly how the LA57 (leaf 7 ECX bit16) leak happened. So any leaf outside the
    // declared bounds is zeroed, except the KVM hypervisor range 0x40000000..0x400000FF (kvm-clock
    // and friends) which KVM owns. This makes "the model is a closed set" an invariant.
    const MAX_BASIC_LEAF: u32 = 0x16;
    const MAX_EXT_LEAF: u32 = 0x8000_0008;
    // NOTE: leaf 0xD (XSAVE) is intentionally NOT overridden - it describes the vCPU's real FPU
    // state layout and must stay exactly consistent with the XSAVE area KVM actually uses. MEASURED:
    // hand-writing 0xD (EBX=0x340) caused Linux "XSAVE consistency problem: size 576 != 832" and
    // disabled XSAVE (which broke root-mount). KVM's supported-CPUID 0xD is self-consistent, so we
    // pass it through untouched; the leaf-7 feature mask still bounds which states a guest may use.
    let is_hv_leaf = |f: u32| (0x4000_0000..=0x4000_00FF).contains(&f);
    for e in entries.iter_mut() {
        let f = e.function;
        if !is_hv_leaf(f) && ((f > MAX_BASIC_LEAF && f < 0x8000_0000) || f > MAX_EXT_LEAF) {
            if e.eax | e.ebx | e.ecx | e.edx != 0 {
                tracing::warn!(
                    leaf = format!("{:#x}", f),
                    "zeroing CPUID leaf above the Skylake model bounds (host leak guard)"
                );
            }
            e.eax = 0;
            e.ebx = 0;
            e.ecx = 0;
            e.edx = 0;
            continue;
        }
        match e.function {
            0x0 => {
                have_max = true;
                // max basic leaf = 0xd (Skylake); vendor "GenuineIntel".
                e.eax = 0x16;
                e.ebx = 0x756e_6547; // "Genu"
                e.ecx = 0x6c65_746e; // "ntel"
                e.edx = 0x4965_6e69; // "ineI"
            }
            0x1 => {
                // EAX: stepping=3, model=0xE (extended), family=6, proc type=0.  -> 0x000506e3
                e.eax = 0x0005_06e3;
                // EBX: brand=0, CLFLUSH=8, logical processors = ncpus (bits 23:16), initial APIC
                // id = this vCPU (bits 31:24). MEASURED: hardcoding logical=1/APIC=0 while leaf 0xB
                // reports ncpus CPUs makes the SMP kernel see an inconsistent topology and wedge
                // during secondary bringup; the two leaves must agree.
                e.ebx = 0x0000_0800 | ((ncpus.max(1) & 0xff) << 16) | ((apic_id & 0xff) << 24);
                // ECX: Skylake-Client set, AND'd with KVM's, plus OSXSAVE + (gated) TSC_DEADLINE.
                let model_ecx: u32 = 0x7ffa_3203 & !(if tsc_deadline { 0 } else { 1 << 24 });
                e.ecx = (e.ecx & model_ecx) | (1 << 31) /* hypervisor present */;
                if tsc_deadline {
                    e.ecx |= 1 << 24;
                }
                // EDX: Skylake-Client set, AND'd with KVM's.
                e.edx &= 0x078b_fbff;
            }
            0x4 => {
                // Deterministic cache topology. MEASURED: NetBSD's x86_cpu_topology() reads
                // EAX[31:26] ("maximum addressable IDs for logical processors sharing this cache
                // - 1") and EAX[25:14] ("logical processors sharing this cache - 1"); the host's
                // 32-core values (0x3f / >0) made it compute a zero divisor and triple-fault in
                // `div`. Present every cache as shared by ONE logical processor (both fields 0)
                // so a single-vCPU guest derives a topology of exactly 1. Clear EAX entirely for
                // the terminating subleaf (cache type 0).
                if e.eax & 0x1f == 0 {
                    e.eax = 0;
                    e.ebx = 0;
                    e.ecx = 0;
                    e.edx = 0;
                } else {
                    e.eax &= 0x0000_3fff; // keep type[4:0], level[7:5], self-init[8], fully-assoc[9], 0x3fff reserved bits 13:10; zero 31:14
                }
            }
            0x15 => {
                have_tsc_leaf = true;
                // TSC/crystal ratio: TSC_MHz = crystal_MHz * EBX / EAX. Report the vCPU's REAL TSC
                // frequency (tsc_khz) when known, because in split-irqchip there is no in-kernel PIT to
                // calibrate against, so the guest derives its TSC rate from THIS leaf. A wrong value
                // makes every TSC-deadline arm late and the idle vCPU never wakes. With crystal=1 MHz,
                // EAX=1, EBX=tsc_khz/1000 (= TSC MHz). Fall back to the old 24/2/192 (2304 MHz).
                if tsc_khz > 0 {
                    e.eax = 1; // denominator
                    e.ebx = tsc_khz / 1000; // numerator: crystal(1MHz) * ebx = TSC MHz
                    e.ecx = 1; // crystal MHz
                    e.edx = 0;
                } else {
                    e.eax = 2; // denominator
                    e.ebx = 192; // numerator -> 24MHz * 192/2 = 2304 MHz
                    e.ecx = 24; // nominal crystal MHz
                    e.edx = 0;
                }
            }
            0x16 => {
                // Processor frequency info: base/max/bus MHz. Report the real TSC MHz when known.
                let mhz = if tsc_khz > 0 { tsc_khz / 1000 } else { 2300 };
                e.eax = mhz; // base MHz
                e.ebx = mhz; // max MHz
                e.ecx = 100; // bus MHz
                e.edx = 0;
            }
            0x6 => {
                // Thermal & power leaf: qemu Skylake-Client sets CPUID_6_EAX_ARAT (bit 2, "always
                // running APIC timer"). This is what lets a guest print "TSC: P-state invariant" and
                // trust the LAPIC timer as a stable clocksource. Clear EBX/ECX/EDX (no digital thermal
                // sensor / power reporting modeled), matching the reference model.
                e.eax = 0x04; // ARAT
                e.ebx = 0;
                e.ecx = 0;
                e.edx = 0;
            }
            0x7 => {
                if e.index != 0 {
                    // Subleaves 1+ (SGX, etc.) are not part of this model; zero them.
                    e.eax = 0;
                    e.ebx = 0;
                    e.ecx = 0;
                    e.edx = 0;
                    continue;
                }
                if e.index == 0 {
                    // EBX: Skylake-Client v4 (no HLE/RTM), AND'd with KVM's.
                    e.ebx &= 0x001c_07a9;
                    // ECX/EDX: Skylake-Client has almost nothing here. MEASURED: the host's
                    // leaf 7 ECX carries LA57 (bit 16, 5-level paging), which a Skylake does NOT
                    // have. FreeBSD saw LA57, set CR4.LA57 and CR3 to a 5-level table, and KVM
                    // raised KVM_EXIT_INTERNAL_ERROR on the mode switch. Zero ECX/EDX so no guest
                    // believes in 5-level paging.
                    e.ecx = 0;
                    e.edx = 0;
                }
            }
            0xb | 0x1f => {
                // x2APIC topology. Model each vCPU as its own core with 1 SMT thread (qemu's default
                // topology for -smp N,cores=N,threads=1). Leaf 0xB semantics:
                //   subleaf 0 (level type 1 = SMT): ebx = threads per core = 1, shift = log2(1) = 0
                //   subleaf 1 (level type 2 = Core): ebx = total logical processors = ncpus, shift = 0
                // Previously subleaf 0 reported ebx=ncpus (i.e. "N threads per core"), which Linux
                // flagged as "[Firmware Bug]: CPUID leaf 0xb subleaf 0 has shift level 0 but N CPUs"
                // and patched up — qemu never emits this. edx = this vCPU's x2APIC id.
                if e.index == 0 {
                    e.eax = 0; // shift 0 (1 thread/core)
                    e.ebx = 1; // logical processors at SMT level
                    e.ecx = (1 << 8) | 0; // level type = 1 (SMT)
                    e.edx = apic_id; // this vCPU's x2APIC id
                } else if e.index == 1 && ncpus > 1 {
                    e.eax = 0;
                    e.ebx = ncpus.max(1); // logical processors at Core level
                    e.ecx = (2 << 8) | 0; // level type = 2 (Core)
                    e.edx = apic_id;
                } else {
                    e.eax = 0;
                    e.ebx = 0;
                    e.ecx = 0;
                    e.edx = 0;
                }
            }
            KVM_CPUID_SIGNATURE => {
                have_sig = true;
                if e.eax < KVM_CPUID_FEATURES {
                    e.eax = KVM_CPUID_FEATURES;
                }
            }
            KVM_CPUID_FEATURES => {
                e.eax |= (1 << 0) | (1 << 3) | (1 << 24);
                // KVM_FEATURE_PV_SEND_IPI (bit 11) / PV_SEND_IPI_NOPV (bit 17): the guest then sends
                // IPIs via KVM's paravirt MSR instead of the LAPIC ICR. If our MSR plumbing mishandles
                // that, the AP never sees the IPI ("Watchdog remote CPU 1 read timed out"). Gate it off
                // to test falling back to the plain ICR path.
                if std::env::var("EASYEMU_NO_PV_IPI").is_ok() {
                    e.eax &= !(1 << 11) & !(1 << 17);
                }
            }
            0x8000_0000 => {
                have_ext_max = true;
                e.eax = 0x8000_0008;
            }
            0x8000_0001 => {
                // EDX: LM | RDTSCP | NX | SYSCALL (AND'd with KVM's).
                e.edx &= 0x2810_0800;
                // ECX: ABM | LAHF_LM | 3DNOWPREFETCH (AND'd with KVM's).
                e.ecx &= 0x0000_0121;
            }
            0x8000_0005 | 0x8000_0006 | 0x8000_0007 => {
                // AMD-style L1/L2/L3 cache + TLB (0x80000005/06) and APM (0x80000007). These are AMD
                // leaves; a Skylake-Client does not define them with the host's values. Passing the
                // host's through would advertise the HOST's cache/TLB geometry (often an AMD or a
                // different core) under an Intel Skylake identity - the same class of inconsistency
                // as the LA57 leak. Zero them so the model is self-consistent; guests that need cache
                // geometry use leaf 4 (deterministic cache), which we model.
                e.eax = 0;
                e.ebx = 0;
                e.ecx = 0;
                e.edx = 0;
            }
            0x8000_0008 => {
                // phys addr bits = 39, virt = 48, single core (NC=0, no threads).
                e.eax = (48 << 8) | 39;
                e.ecx = 0;
            }
            0x8000_001e => {
                // AMD topology leaf: not an Intel CPU -> all zero (core id 0).
                e.eax = 0;
                e.ebx = 0;
                e.ecx = 0;
                e.edx = 0;
            }
            _ => {}
        }
    }
    if !have_max {
        tracing::warn!("CPUID leaf 0 missing; CPU model may be incomplete");
    }
    if !have_ext_max {
        tracing::warn!("CPUID ext leaf 0x80000000 missing");
    }
    if !have_sig {
        tracing::warn!("KVM signature CPUID leaf missing; kvm-clock may not arm");
    }
    if !have_tsc_leaf {
        // The model cannot synthesize leaves the host does not expose; if this fires, a guest that
        // derives its TSC rate from CPUID 0x15/0x16 (FreeBSD) will misbehave. Observability, not a
        // silent gap.
        tracing::warn!("host CPUID lacks leaf 0x15 (TSC); FreeBSD may panic 'TSC not initialized'");
    }
}

fn add_e820(
    params: &mut linux_loader::loader::bootparam::boot_params,
    addr: u64,
    size: u64,
    typ: u32,
) -> Result<(), VmmError> {
    let n = params.e820_entries as usize;
    if n >= params.e820_table.len() {
        return Err(VmmError::Memory("e820 table full".into()));
    }
    params.e820_table[n].addr = addr;
    params.e820_table[n].size = size;
    params.e820_table[n].r#type = typ;
    params.e820_entries += 1;
    Ok(())
}

/// Whether this environment can run KVM — fail fast with a clear message.
pub fn kvm_available() -> bool {
    std::path::Path::new("/dev/kvm").exists()
}

/// Install the SIGTERM/SIGINT handler early (before VM creation), so a supervisor's stop request during
/// setup is not the default terminate action but sets `SHUTDOWN`: the run loop then sees it and returns
/// Ok, letting destructors flush the overlay and close fds. Safe to call more than once.
/// Ask a running `MicroVm::run()` to stop cleanly (same flag SIGTERM sets). Used by the daemon's
/// `stop` command. The run loop returns Ok and destructors flush the overlay.
pub fn request_stop() {
    SHUTDOWN.store(true, std::sync::atomic::Ordering::SeqCst);
    let t = BSP_TID.load(std::sync::atomic::Ordering::Relaxed);
    if t != 0 {
        // SAFETY: `t` came from the run loop's pthread_self(); pthread_kill only signals that thread.
        unsafe {
            libc::pthread_kill(t as libc::pthread_t, libc::SIGUSR1);
        }
    }
}

/// Ask the running VM to stop WITHOUT stopping the daemon process. Used by the daemon `stop` command:
/// the current guest is torn down (destructors flush the overlay) but `easyemu serve` keeps accepting
/// requests, so the slot returns to `not_started` and a later `launch` can start a new guest.
pub fn request_vm_stop() {
    VM_STOP.store(true, std::sync::atomic::Ordering::SeqCst);
    let t = BSP_TID.load(std::sync::atomic::Ordering::Relaxed);
    if t != 0 {
        // SAFETY: `t` came from the run loop's pthread_self(); pthread_kill only signals that thread.
        unsafe {
            libc::pthread_kill(t as libc::pthread_t, libc::SIGUSR1);
        }
    }
}

/// Pause the running VM: the run loop stops re-entering KVM_RUN and holds until `resume_vm()`. The
/// vCPU is kicked out of KVM_RUN (SIGUSR1) so the pause takes effect promptly. Used by snapshot and the
/// daemon's pause; the caller should poll `is_paused()` (or sleep briefly) before reading vCPU state.
pub fn pause_vm() {
    PAUSED.store(true, std::sync::atomic::Ordering::SeqCst);
    let t = BSP_TID.load(std::sync::atomic::Ordering::Relaxed);
    if t != 0 {
        // SAFETY: `t` came from the run loop's pthread_self(); pthread_kill only signals that thread.
        unsafe {
            libc::pthread_kill(t as libc::pthread_t, libc::SIGUSR1);
        }
    }
}

/// Resume after `pause_vm()`.
pub fn resume_vm() {
    PAUSED.store(false, std::sync::atomic::Ordering::SeqCst);
}

/// Whether the VM is currently paused (the run loop is holding outside KVM_RUN).
pub fn is_paused() -> bool {
    PAUSED.load(std::sync::atomic::Ordering::SeqCst)
}

/// Whether a SIGTERM/SIGINT has requested shutdown (used by the daemon's serve loop).
pub fn is_shutdown() -> bool {
    SHUTDOWN.load(std::sync::atomic::Ordering::SeqCst)
}

pub fn install_signal_handlers() {
    SHUTDOWN.store(false, std::sync::atomic::Ordering::SeqCst);
    PAUSED.store(false, std::sync::atomic::Ordering::SeqCst);
    // SAFETY: `sa` is a zeroed, fully-initialized sigaction for SIGTERM/SIGINT; sigaction reads it for
    // the duration of the call only. The handler is async-signal-safe (atomic store + pthread_kill).
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = sigterm_handler as usize;
        sa.sa_flags = 0;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_copy_preserves_holes() {
        use std::io::{Seek, SeekFrom, Write};
        let dir = std::env::temp_dir().join(format!("ee-sparse-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("src.img");
        let dst = dir.join("dst.img");
        // 8 MiB apparent, data only in two 4 KiB islands -> tiny allocated size.
        {
            let mut f = std::fs::File::create(&src).unwrap();
            f.set_len(8 << 20).unwrap();
            f.seek(SeekFrom::Start(0)).unwrap();
            f.write_all(&[0xAA; 4096]).unwrap();
            f.seek(SeekFrom::Start(4 << 20)).unwrap();
            f.write_all(&[0xBB; 4096]).unwrap();
            f.sync_all().unwrap();
        }
        sparse_copy(&src, &dst).unwrap();
        // Same length.
        assert_eq!(std::fs::metadata(&dst).unwrap().len(), 8 << 20);
        // Contents at the data islands are preserved.
        let mut buf = [0u8; 8];
        use std::os::unix::fs::FileExt;
        let f = std::fs::File::open(&dst).unwrap();
        f.read_exact_at(&mut buf, 0).unwrap();
        assert_eq!(buf, [0xAA; 8]);
        f.read_exact_at(&mut buf, 4 << 20).unwrap();
        assert_eq!(buf, [0xBB; 8]);
        // The hole in between reads back as zeros (not left stale).
        f.read_exact_at(&mut buf, 2 << 20).unwrap();
        assert_eq!(buf, [0; 8]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_and_derive_mac() {
        assert_eq!(
            parse_mac("52:54:00:56:4d:01"),
            Some([0x52, 0x54, 0x00, 0x56, 0x4d, 0x01])
        );
        assert_eq!(parse_mac("52:54:00:56:4d"), None);
        assert_eq!(parse_mac("zz:54:00:56:4d:01"), None);
        // derived MACs are stable and distinct per tap name, and locally administered (0x52 first byte)
        let a1 = derive_mac("ee-0");
        let a2 = derive_mac("ee-0");
        let b = derive_mac("ee-1");
        assert_eq!(a1, a2, "deterministic per name");
        assert_ne!(a1, b, "distinct names -> distinct MACs");
        assert_eq!(a1[0], 0x52, "locally administered unicast prefix");
        assert_eq!(format_mac(&a1).split(':').count(), 6);
    }

    #[test]
    fn gdt_code_descriptor() {
        // 64-bit code: flags 0xa09b -> access 0x9b, flags 0xa (L=1, G=1).
        let e = gdt_entry(0xa09b, 0, 0xfffff);
        assert_eq!(e & 0xffff, 0xffff); // limit low
        assert_eq!((e >> 40) & 0xff, 0x9b); // access
    }

    #[test]
    fn e820_fills_entries() {
        let mut p = linux_loader::loader::bootparam::boot_params::default();
        add_e820(&mut p, 0, 0x9fc00, 1).unwrap();
        add_e820(&mut p, 0x100000, 0x1000, 1).unwrap();
        assert_eq!(p.e820_entries, 2);
        // `boot_params` is a packed struct: read the field through a raw pointer rather than forming
        // an unaligned reference (E0793).
        // SAFETY: `e820_table` is a fixed-size array inside the packed `boot_params`; `as_ptr().add(1)`
        // stays within it, and `read_unaligned` reads a u64 without forming a reference to a misaligned
        // packed field.
        let addr = unsafe {
            let base = p.e820_table.as_ptr().add(1) as *const u8;
            (base as *const u64).read_unaligned()
        };
        assert_eq!(addr, 0x100000);
    }

    // ---- CPU model contract (qemu Skylake-Client-v4) ----------------------------------------
    // These pin the model against qemu target/i386/cpu.c so a regression in the CPUID transform is a
    // red test, not a guest-specific runtime discovery.

    fn ent(
        f: u32,
        i: u32,
        eax: u32,
        ebx: u32,
        ecx: u32,
        edx: u32,
    ) -> kvm_bindings::kvm_cpuid_entry2 {
        kvm_bindings::kvm_cpuid_entry2 {
            function: f,
            index: i,
            flags: 0,
            eax,
            ebx,
            ecx,
            edx,
            padding: [0; 3],
        }
    }
    fn find(
        es: &[kvm_bindings::kvm_cpuid_entry2],
        f: u32,
        i: u32,
    ) -> kvm_bindings::kvm_cpuid_entry2 {
        *es.iter()
            .find(|e| e.function == f && e.index == i)
            .expect("leaf present")
    }

    fn host_like() -> Vec<kvm_bindings::kvm_cpuid_entry2> {
        // A host that reports LA57, a 32-core topology, and leaves above the model.
        vec![
            ent(0x0, 0, 0x1f, 0x756e6547, 0x6c65746e, 0x49656e69),
            ent(0x1, 0, 0x000a0655, 0x80080000, 0x7ffafbff, 0xbfebfbff),
            ent(0x4, 0, 0xfc004121, 0x02c0003f, 0x0000003f, 0),
            ent(0x6, 0, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff),
            ent(
                0x7, 0, 0x00000000, 0xffffffff, 0x00000010, /*LA57*/
                0xffffffff,
            ),
            ent(0x7, 1, 0x00000001, 0, 0, 0), // SGX subleaf
            ent(0xb, 0, 0x10, 0x7f, 0x00000101, 0x0),
            ent(0x1f, 0, 0x10, 0x7f, 0x00000101, 0x0),
            // KVM exposes the TSC leaves on this host (FreeBSD read them); the fixture includes them.
            ent(0x15, 0, 0x02, 0x00c0, 0x18, 0x0),
            ent(0x16, 0, 0x08fc, 0x08fc, 0x64, 0x0),
            ent(0x80000000, 0, 0x8000001f, 0, 0, 0),
            ent(
                0x80000005, 0, 0x11111111, 0x22222222, 0x33333333, 0x44444444,
            ),
            ent(
                0x80000006, 0, 0x55555555, 0x66666666, 0x77777777, 0x88888888,
            ),
            ent(
                0x80000007, 0, 0x99999999, 0xaaaaaaaa, 0xbbbbbbbb, 0xcccccccc,
            ),
            ent(0x80000008, 0, 0x00003030, 0, 0, 0),
            ent(0x8000001e, 0, 1, 2, 3, 4),
            ent(0x40000000, 0, 0x40000001, 0, 0, 0), // KVM signature
            ent(0x40000001, 0, 0, 0, 0, 0),          // KVM features
            // A leaf ABOVE the model bounds that the host might expose (must be zeroed).
            ent(0x1a, 0, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef),
            ent(0x80000020, 0, 9, 9, 9, 9),
        ]
    }

    #[test]
    fn cpu_model_identity_is_skylake_client_v4() {
        let mut es = host_like();
        apply_cpu_model(&mut es, true);
        let l1 = find(&es, 1, 0);
        assert_eq!(l1.eax, 0x0005_06e3, "family6/model0x5e/stepping3");
        // EBX: logical processors = 1, initial APIC id = 0.
        assert_eq!((l1.ebx >> 16) & 0xff, 1, "1 logical processor");
        assert_eq!((l1.ebx >> 24) & 0xff, 0, "APIC id 0");
    }

    #[test]
    fn cpu_model_max_leaf_is_0x16() {
        let mut es = host_like();
        apply_cpu_model(&mut es, true);
        assert_eq!(find(&es, 0x0, 0).eax, 0x16);
    }

    #[test]
    fn cpu_model_zeroes_la57_and_leaf7_upper() {
        let mut es = host_like();
        apply_cpu_model(&mut es, true);
        let l7 = find(&es, 7, 0);
        assert_eq!(l7.ecx & (1 << 16), 0, "LA57 must be cleared");
        assert_eq!(l7.ecx, 0, "leaf7 ECX fully zeroed");
        assert_eq!(l7.edx, 0, "leaf7 EDX fully zeroed");
        // EBX masked to the Skylake v4 set (no HLE bit4 / RTM bit11).
        assert_eq!(l7.ebx & (1 << 4), 0, "no HLE");
        assert_eq!(l7.ebx & (1 << 11), 0, "no RTM");
        // subleaf 1 (SGX) zeroed.
        let l7s1 = find(&es, 7, 1);
        assert_eq!(l7s1.eax | l7s1.ebx | l7s1.ecx | l7s1.edx, 0);
    }

    #[test]
    fn cpu_model_topology_is_single_cpu() {
        let mut es = host_like();
        apply_cpu_model(&mut es, true);
        // leaf 4: sharing fields zero (one logical processor per cache).
        let l4 = find(&es, 4, 0);
        assert_eq!((l4.eax >> 14) & 0xfff, 0, "sharing-1 = 0");
        assert_eq!((l4.eax >> 26) & 0x3f, 0, "cores-1 = 0");
        // leaf 0xb/0x1f: single level, 1 logical processor.
        let lb = find(&es, 0xb, 0);
        assert_eq!(lb.ebx, 1, "1 logical processor at the SMT level");
        // 0x80000008: NC=0 (no extra cores).
        let l8 = find(&es, 0x8000_0008, 0);
        assert_eq!(l8.ecx, 0, "NC=0");
        // AMD topology leaf zeroed.
        let l1e = find(&es, 0x8000_001e, 0);
        assert_eq!(l1e.eax | l1e.ebx | l1e.ecx | l1e.edx, 0);
    }

    #[test]
    fn cpu_model_supplies_tsc_leaves() {
        let mut es = host_like();
        apply_cpu_model(&mut es, true);
        let l15 = find(&es, 0x15, 0);
        assert!(
            l15.eax != 0 && l15.ebx != 0,
            "leaf 0x15 numerator/denominator present"
        );
        let l16 = find(&es, 0x16, 0);
        assert!(l16.eax != 0, "leaf 0x16 base MHz present");
    }

    #[test]
    fn cpu_model_host_leak_guard_zeroes_out_of_bounds() {
        let mut es = host_like();
        apply_cpu_model(&mut es, true);
        // 0x1a is within basic bounds? No - model max basic is 0x16, so 0x1a must be zeroed.
        let above = find(&es, 0x1a, 0);
        assert_eq!(
            above.eax | above.ebx | above.ecx | above.edx,
            0,
            "leaf above 0x16 zeroed"
        );
        // 0x80000020 is above ext max 0x80000008 -> zeroed.
        let ext = find(&es, 0x8000_0020, 0);
        assert_eq!(
            ext.eax | ext.ebx | ext.ecx | ext.edx,
            0,
            "ext leaf above 0x80000008 zeroed"
        );
        // KVM hypervisor leaves are preserved (still present / non-crashing).
        let _ = find(&es, 0x4000_0000, 0);
    }

    #[test]
    fn cpu_model_sets_arat_and_clears_thermal() {
        let mut es = host_like();
        apply_cpu_model(&mut es, true);
        let l6 = find(&es, 6, 0);
        assert_eq!(l6.eax & 0x04, 0x04, "ARAT (always-running APIC timer) set");
        assert_eq!(
            l6.ebx | l6.ecx | l6.edx,
            0,
            "no digital thermal / power fields"
        );
        assert_eq!(l6.eax, 0x04, "exactly ARAT, nothing else");
    }

    #[test]
    fn cpu_model_zeroes_amd_cache_leaves() {
        let mut es = host_like();
        apply_cpu_model(&mut es, true);
        for f in [0x8000_0005u32, 0x8000_0006, 0x8000_0007] {
            let e = find(&es, f, 0);
            assert_eq!(
                e.eax | e.ebx | e.ecx | e.edx,
                0,
                "AMD leaf {f:#x} must be zeroed"
            );
        }
    }

    #[test]
    fn cpu_model_clears_tsc_deadline_when_unavailable() {
        let mut es = host_like();
        apply_cpu_model(&mut es, false); // cap unavailable
        let l1 = find(&es, 1, 0);
        assert_eq!(
            l1.ecx & (1 << 24),
            0,
            "TSC_DEADLINE bit must be clear when cap unavailable"
        );
        let mut es2 = host_like();
        apply_cpu_model(&mut es2, true);
        assert_ne!(find(&es2, 1, 0).ecx & (1 << 24), 0, "set when available");
    }

    #[test]
    fn tsc_timing_leaf_added_with_tsc_khz_and_bus() {
        let mut es = host_like();
        // The fixture's KVM signature leaf reports only 0x40000001.
        assert_eq!(find(&es, 0x4000_0000, 0).eax, 0x4000_0001);
        add_tsc_timing_leaf(&mut es, 2_700_000);
        // Leaf 0x40000010 exists with EAX=TSC kHz, EBX=APIC bus (1GHz).
        let t = find(&es, 0x4000_0010, 0);
        assert_eq!(t.eax, 2_700_000, "EAX = TSC kHz");
        assert_eq!(t.ebx, 1_000_000, "EBX = APIC bus 1GHz");
        // Signature max raised so the guest probes it.
        assert!(find(&es, 0x4000_0000, 0).eax >= 0x4000_0010);
        // Idempotent: a second call updates in place, does not duplicate.
        let before = es.len();
        add_tsc_timing_leaf(&mut es, 2_800_000);
        assert_eq!(es.len(), before, "no duplicate leaf");
        assert_eq!(find(&es, 0x4000_0010, 0).eax, 2_800_000, "updated in place");
    }
}
