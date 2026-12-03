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
pub mod virtio_blk;

use std::io::Write;
use std::sync::Arc;

use kvm_ioctls::{Kvm, VcpuExit};
use vm_memory::{Bytes, GuestAddress, GuestMemoryBackend, GuestMemoryMmap};

use easyemu_config::{MachineConfig, MachineKind};
use virtio_blk::VirtioBlkMmio;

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

// virtio-mmio transport region and its IRQ (a GSI above the legacy lines).
const VIRTIO_MMIO_ADDR: u64 = 0xD000_0000;
const VIRTIO_MMIO_LEN: u64 = 0x200;
const VIRTIO_GSI: u32 = 5;
const IOAPIC_GSI_BASE: u32 = 0;

// control-register / EFER bits for long mode.
const X86_CR0_PE: u64 = 1 << 0;
const X86_CR0_PG: u64 = 1 << 31;
const X86_CR4_PAE: u64 = 1 << 5;
const EFER_LME: u64 = 1 << 8;
const EFER_LMA: u64 = 1 << 10;

/// Guest memory. 512 MiB is enough for a kernel + a desktop root disk mounted read/write.
const MEM_SIZE: u64 = 512 << 20;

#[derive(Debug, thiserror::Error)]
pub enum VmmError {
    #[error("KVM is not available: {0}")]
    Kvm(String),
    #[error("only the microvm machine boots via the Linux boot protocol; {0:?} is a UEFI/q35 machine")]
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

pub struct MicroVm {
    _kvm: Kvm,
    vm: kvm_ioctls::VmFd,
    memory: Arc<GuestMemoryMmap>,
    serial: Option<std::fs::File>,
    /// The virtio-blk device behind the mmio transport, if a disk was given.
    blk: Option<VirtioBlkMmio>,
    /// The console log path, so the paced-PIT thread can wait until systemd is up before pulsing.
    serial_path_for_tick: Option<String>,
    /// The eventfd registered on the virtio GSI; writing it raises the virtio IRQ (KVM_IRQFD).
    blk_irqfd: Option<vmm_sys_util::eventfd::EventFd>,
    /// Bytes typed into COM1 (a fifo/file read by a background thread). Guest reads RBR (0x3F8) from it.
    serial_rx: Arc<std::sync::Mutex<std::collections::VecDeque<u8>>>,
}

fn kvm_segment_from_gdt(entry: u64, table_index: u8) -> kvm_bindings::kvm_segment {
    let get = |v: u64, shift: u64, mask: u64| ((v & mask) >> shift) as u32;
    let base: u64 = ((entry & 0xFF00_0000_0000_0000) >> 32)
        | ((entry & 0x0000_00FF_0000_0000) >> 16)
        | ((entry & 0x0000_0000_FFFF_0000) >> 16);
    let mut limit = (((entry & 0x000F_0000_0000_0000) >> 32) | (entry & 0xFFFF)) as u32;
    let g = ((entry >> 55) & 1) as u8;
    if g == 1 { limit = (limit << 12) | 0xFFF; }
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

impl MicroVm {
    /// Build the VM and load+boot-prep the kernel for a `microvm`. q35 is rejected — it is a UEFI
    /// machine that grows its own constructor.
    pub fn create(config: &MachineConfig) -> Result<Self, VmmError> {
        if config.machine != MachineKind::Microvm {
            return Err(VmmError::NotMicrovm(config.machine.clone()));
        }
        let kernel = config
            .kernel
            .as_ref()
            .ok_or_else(|| VmmError::Load("microvm needs a kernel".into()))?;

        let mem = Arc::new(
            GuestMemoryMmap::from_ranges(&[(GuestAddress(0), MEM_SIZE as usize)])
                .map_err(|e| VmmError::Memory(e.to_string()))?,
        );

        let kvm = Kvm::new().map_err(|e| VmmError::Kvm(e.to_string()))?;
        let vm = kvm.create_vm().map_err(|e| VmmError::Kvm(e.to_string()))?;
        // in-kernel irqchip + IOAPIC + PIT. THE PIT IS NOT OPTIONAL: MEASURED, without it the kernel
        // stalls at `tsc: Unable to calibrate against PIT` / `No reference (HPET/PMTIMER) available`
        // and never reaches userspace - it needs a timer to calibrate the TSC.
        if std::env::var("EASYEMU_IRQCHIP").ok().as_deref() != Some("0") {
            vm.create_irq_chip().map_err(|e| VmmError::Kvm(e.to_string()))?;
            // = MODERN x2APIC ONLY: no legacy xAPIC/MMIO path =============================
            // easyemu targets only the modern interrupt model. Enable KVM's x2APIC API with 32-bit
            // IDs so the guest's `x2apic enabled` mode is fully supported, and pin the max APIC id
            // to our single vCPU (id 0) so CPUID, MADT and the vCPUs all agree.
            {
                let mut cap: kvm_bindings::kvm_enable_cap = Default::default();
                cap.cap = kvm_bindings::KVM_CAP_X2APIC_API;
                // KVM_X2APIC_API_USE_32BIT_IDS (1<<0) | KVM_X2APIC_API_DISABLE_BROADCAST_QUIRK (1<<1)
                cap.args[0] = 0b11;
                match vm.enable_cap(&cap) {
                    Ok(()) => tracing::info!("KVM_CAP_X2APIC_API enabled"),
                    Err(e) => tracing::warn!("KVM_CAP_X2APIC_API NOT enabled: {e}"),
                }
                let mut cap2: kvm_bindings::kvm_enable_cap = Default::default();
                cap2.cap = kvm_bindings::KVM_CAP_MAX_VCPU_ID;
                cap2.args[0] = 1;
                let _ = vm.enable_cap(&cap2);
                // TSC-DEADLINE TIMER is the modern per-vCPU clock event on x2apic + TSC guests. MEASURED:
                // leaf1 ECX bit24 (TSC_DEADLINE) was 0, so the guest fell back to a LAPIC tick that
                // never fired. Enabling the cap + advertising the bit lets the kernel program
                // MSR_IA32_TSCDEADLINE, which KVM arms precisely - an idle vCPU then wakes exactly when
                // the next timer is due.
                let mut cap3: kvm_bindings::kvm_enable_cap = Default::default();
                cap3.cap = kvm_bindings::KVM_CAP_TSC_DEADLINE_TIMER;
                match vm.enable_cap(&cap3) {
                    Ok(()) => { tracing::info!("KVM_CAP_TSC_DEADLINE_TIMER enabled"); TSC_DEADLINE_OK.store(true, std::sync::atomic::Ordering::Relaxed); }
                    Err(e) => { tracing::warn!("TSC_DEADLINE cap NOT available: {e}"); }
                }
            }
            // PIT is optional; gate it so we can test with and without.
            if std::env::var("EASYEMU_PIT").ok().as_deref() != Some("0") {
                // KVM_PIT_SPEAKER_DUMMY: port 0x61 (the PC speaker control) is written by the kernel
                // during timer setup; without this flag that write becomes a VM exit we must handle,
                // and the timer calibration stalls. Firecracker sets exactly this.
                let mut pit = kvm_bindings::kvm_pit_config::default();
                pit.flags = kvm_bindings::KVM_PIT_SPEAKER_DUMMY;
                vm.create_pit2(pit).map_err(|e| VmmError::Kvm(e.to_string()))?;
            }
            // GSI routing (needed with in-kernel irqchip so GSI0/1/2 and the IOAPIC pins are wired):
            // qemu installs this; without it a GSI may have no route and IRQFD/IRQ_LINE go nowhere.
            {
                const PIC_MASTER: u32 = 0; const PIC_SLAVE: u32 = 1; const IOAPIC: u32 = 2;
                let mut routes: Vec<(u32,u32,u32)> = Vec::new();
                for i in 0..8u32 { if i != 2 { routes.push((i, PIC_MASTER, i)); } }
                for i in 8..16u32 { routes.push((i, PIC_SLAVE, i - 8)); }
                for i in 0..24u32 { if i == 0 { routes.push((i, IOAPIC, 2)); } else if i != 2 { routes.push((i, IOAPIC, i)); } }
                let mut routing = kvm_bindings::KvmIrqRouting::new(routes.len()).map_err(|e| VmmError::Kvm(e.to_string()))?;
                for (slot, &(gsi, chip, pin)) in routing.as_mut_slice().iter_mut().zip(routes.iter()) {
                    slot.gsi = gsi;
                    slot.type_ = kvm_bindings::KVM_IRQ_ROUTING_IRQCHIP;
                    slot.flags = 0;
                    slot.u = kvm_bindings::kvm_irq_routing_entry__bindgen_ty_1 {
                        irqchip: kvm_bindings::kvm_irq_routing_irqchip { irqchip: chip, pin },
                    };
                }
                vm.set_gsi_routing(&routing).map_err(|e| VmmError::Kvm(format!("set_gsi_routing: {e}")))?;
                tracing::info!(count = routes.len(), "gsi routing installed");
            }
        }
        let region = kvm_bindings::kvm_userspace_memory_region {
            slot: 0,
            guest_phys_addr: 0,
            memory_size: MEM_SIZE,
            userspace_addr: mem.get_host_address(GuestAddress(0)).unwrap() as u64,
            flags: 0,
        };
        unsafe { vm.set_user_memory_region(region).map_err(|e| VmmError::Kvm(e.to_string()))? };

        // 1. load the bzImage; it returns the parsed setup header.
        let mut image = std::fs::File::open(kernel)
            .map_err(|e| VmmError::Load(format!("open {kernel}: {e}")))?;
        use linux_loader::loader::KernelLoader;
        let loaded = linux_loader::loader::BzImage::load(
            &*mem,
            Some(GuestAddress(KERNEL_LOAD_ADDR)),
            &mut image,
            Some(GuestAddress(0)),
        )
        .map_err(|e| VmmError::Load(format!("{e:?}")))?;
        let setup_header = loaded.setup_header.ok_or_else(|| {
            VmmError::Load("bzImage did not return a setup header".into())
        })?;

        // virtio-blk over the first disk, described in ACPI so the guest finds it (no CMDLINE_DEVICES).
        let mut blk: Option<VirtioBlkMmio> = None;
        let mut mmio_devs: Vec<acpi::MmioDev> = Vec::new();
        if let Some(d) = config.disks.first() {
            let file = std::fs::OpenOptions::new().read(true).write(true).open(&d.path)
                .map_err(|e| VmmError::Load(format!("open disk {}: {e}", d.path)))?;
            blk = Some(VirtioBlkMmio::new(file, VIRTIO_GSI)
                .map_err(|e| VmmError::Load(format!("virtio-blk: {e}")))?);
            mmio_devs.push(acpi::MmioDev {
                uid: 0, addr: VIRTIO_MMIO_ADDR, len: VIRTIO_MMIO_LEN, gsi: VIRTIO_GSI,
            });
        }
        // Build + place ACPI (RSDP at 0xE0000, tables at 0xE1000). The kernel finds RSDP by scanning.
        if std::env::var("EASYEMU_ACPI").ok().as_deref() != Some("0") {
            let acpi = acpi::build(config.vcpus, IOAPIC_GSI_BASE, &mmio_devs);
            mem.write_slice(&acpi.rsdp, GuestAddress(acpi::RSDP_ADDR))
                .map_err(|e| VmmError::Memory(e.to_string()))?;
            mem.write_slice(&acpi.tables, GuestAddress(acpi::TABLES_ADDR))
                .map_err(|e| VmmError::Memory(e.to_string()))?;
        }

        // 2. zero page (boot_params) at 0x7000: setup header + loader tag + e820.
        let mut params = linux_loader::loader::bootparam::boot_params {
            hdr: setup_header,
            ..Default::default()
        };
        params.hdr.type_of_loader = 0xff; // "no assigned bootloader id"
        params.hdr.cmd_line_ptr = CMDLINE_ADDR as u32;
        params.hdr.boot_flag = 0xAA55;
        // Point the kernel straight at our RSDP (Firecracker sets this too); the guest otherwise has
        // to scan 0xE0000..0xFFFFF for it.
        params.acpi_rsdp_addr = acpi::RSDP_ADDR;
        // e820: low RAM (0..640 KiB) and high RAM from 1 MiB to the top of guest memory.
        add_e820(&mut params, 0, 0x9_FC00, 1)?;
        add_e820(&mut params, KERNEL_LOAD_ADDR, MEM_SIZE - KERNEL_LOAD_ADDR, 1)?;
        mem.write_obj(params, GuestAddress(ZERO_PAGE_START))
            .map_err(|e| VmmError::Memory(e.to_string()))?;

        // 3. command line at 0x20000, NUL-terminated.
        let cmdline = config.cmdline.clone().unwrap_or_default();
        if !cmdline.is_empty() {
            mem.write_slice(cmdline.as_bytes(), GuestAddress(CMDLINE_ADDR))
                .map_err(|e| VmmError::Memory(e.to_string()))?;
            mem.write_obj(0u8, GuestAddress(CMDLINE_ADDR + cmdline.len() as u64))
                .map_err(|e| VmmError::Memory(e.to_string()))?;
        }

        let serial = config
            .serial_log
            .as_ref()
            .and_then(|p| std::fs::File::create(p).ok());

        // COM1 RX: if a serial_in path is given, a background thread tails it into a queue the IoIn
        // handler drains. This is how a person (or a test) types into the guest console.
        let serial_rx = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::<u8>::new()));
        if let Some(path) = config.serial_in.as_ref() {
            match std::fs::OpenOptions::new().read(true).write(true).create(true).open(path) {
                Ok(mut f) => {
                    let q = serial_rx.clone();
                    std::thread::spawn(move || {
                        use std::io::Read;
                        let mut buf = [0u8; 256];
                        loop {
                            match f.read(&mut buf) {
                                Ok(0) => std::thread::sleep(std::time::Duration::from_millis(50)),
                                Ok(n) => {
                                    let mut g = q.lock().unwrap();
                                    for &b in &buf[..n] { g.push_back(b); }
                                }
                                Err(_) => std::thread::sleep(std::time::Duration::from_millis(50)),
                            }
                        }
                    });
                }
                Err(e) => tracing::warn!("could not open serial_in {path}: {e}"),
            }
        }
        Ok(MicroVm { _kvm: kvm, vm, memory: mem, serial, blk, serial_rx,
            serial_path_for_tick: config.serial_log.clone(), blk_irqfd: None })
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

    /// Run until the guest halts/shuts down, forwarding COM1 output to the serial log.
    pub fn run(&mut self) -> Result<(), VmmError> {
        let mut vcpu = self.vm.create_vcpu(0)?;
        // Match qemu: pin the TSC frequency to the host's so the guest's TSC-deadline timer arms
        // against a correct rate. MEASURED: qemu does KVM_GET_TSC_KHZ/KVM_SET_TSC_KHZ; without a
        // sane TSC rate the deadline timer mis-arms.
        if let Ok(khz) = vcpu.get_tsc_khz() {
            if khz > 0 { let _ = vcpu.set_tsc_khz(khz); }
        }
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
        let raw_cpuid = std::env::var("EASYEMU_RAW_CPUID").is_ok();
        // Always present the hypervisor bit (leaf1 ECX bit31); KVM's supported cpuid already sets it
        // for -cpu host, but be explicit so kvm-clock never silently disables.
        for e in entries.iter_mut() { if e.function == 1 && e.index == 0 { e.ecx |= 1 << 31; } }
        if !raw_cpuid {
        let mut have_sig = false;
        for e in entries.iter_mut() {
            // CPUID leaf 1 ECX bit 31 = "hypervisor present". Without it the Linux guest does not
            // believe it runs under a hypervisor and SKIPS kvm-clock entirely - MEASURED: the clock
            // then freezes and systemd's coldplug hangs.
            if e.function == 1 && e.index == 0 {
                e.ecx |= 1 << 31;
            }
            if e.function == KVM_CPUID_SIGNATURE && e.index == 0 {
                have_sig = true;
                // max basic leaf at least 0x40000001 so the guest reads the features leaf.
                if e.eax < KVM_CPUID_FEATURES {
                    e.eax = KVM_CPUID_FEATURES;
                }
            }
            if e.function == KVM_CPUID_FEATURES && e.index == 0 {
                e.eax |= (1 << 0) | (1 << 3) | (1 << 24);
            }
            // x2APIC topology leaves: EDX is the x2APIC ID. Our MADT declares LAPIC id 0, so every
            // topology sub-leaf must report 0 too, or the guest logs
            // `APIC ID mismatch. CPUID: 0x11 APIC: 0x0` and interrupt delivery goes wrong.
            if e.function == 0x0B || e.function == 0x1F {
                e.edx = 0;
            }
            // LEAF 1 EBX[31:24] = initial APIC ID. Force it to 0 so it agrees with the MADT.
            if e.function == 1 && e.index == 0 {
                if TSC_DEADLINE_OK.load(std::sync::atomic::Ordering::Relaxed) { e.ecx |= 1 << 24; }
                e.ebx = (e.ebx & 0x00ff_ffff) | (0u32 << 24);
                if std::env::var("EASYEMU_DUMP_CPUID").is_ok() {
                    tracing::info!(ecx = format!("{:#x}", e.ecx),
                        apic = e.ecx & (1<<9) != 0,
                        tsc_deadline = e.ecx & (1<<24) != 0, "leaf1");
                }
            }
        }
        if !have_sig {
            tracing::warn!("KVM signature CPUID leaf missing; kvm-clock may not arm");
        }
        } // end !raw_cpuid
        vcpu.set_cpuid2(&cpuid)
            .map_err(|e| VmmError::Kvm(format!("set_cpuid2: {e}")))?;
        // = INITIALIZE FPU / XSAVE / XCRS LIKE QEMU DOES ====================================
        // MEASURED (ioctl dump): qemu issues KVM_SET_XSAVE twice before RUN and we never do. A vCPU
        // whose XSAVE/XCR0 is unset can fault the guest's early FPU/AVX init. We round-trip the reset
        // state and set XCR0 to the architectural x87|SSE|AVX set the CPUID advertises, so FPU init
        // never faults.
        {
            if let Ok(xsave) = vcpu.get_xsave() {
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
            let e = |index: u32, data: u64| kvm_msr_entry { index, reserved: 0, data };
            let entries = [
                e(0xFE, 0x508),               // MTRRcap: 8 variable ranges, fixed, WC
                e(0x8b, 0xd00042100000000),   // IA32_BIOS_SIGN_ID (microcode signature)
                e(0x10a, 0xc02a0eb),          // IA32_ARCH_CAPABILITIES
                e(0x1a0, 1),                  // MISC_ENABLE: fast-string
                e(0x2ff, (1 << 11) | 0x6),    // MTRRdefType: E=1, default write-back
                e(0x345, 0x2000),             // PERF_CTL (qemu sets this)
                e(0x6e0, 0),                  // TSC_DEADLINE cleared (qemu clears it)
            ];
            if let Ok(mut msrs) = Msrs::new(entries.len()) {
                for (slot, ent) in msrs.as_mut_slice().iter_mut().zip(entries.iter()) { *slot = *ent; }
                match vcpu.set_msrs(&msrs) {
                    Ok(n) => tracing::info!(written = n, "boot MSRs (qemu acpi=off parity)"),
                    Err(er) => tracing::warn!("boot msrs: {er}"),
                }
            }
        }
        self.setup_long_mode(&vcpu, KERNEL_LOAD_ADDR + 0x200)?;
        // DIAG: read MSR_IA32_APICBASE (0x1B) back to confirm the LAPIC is enabled (bit 11) and in
        // x2apic mode (bit 10). If bit 11 is clear, no APIC timer can fire.
        {
            use kvm_bindings::{kvm_msr_entry, Msrs};
            if let Ok(mut m) = Msrs::new(1) {
                m.as_mut_slice()[0] = kvm_msr_entry { index: 0x1B, reserved: 0, data: 0 };
                if vcpu.get_msrs(&mut m).is_ok() {
                    let v = m.as_slice()[0].data;
                    tracing::info!(apicbase = format!("{:#x}", v),
                        enabled = v & (1<<11) != 0, x2apic = v & (1<<10) != 0, "APICBASE readback");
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
                        Ok(()) => { tracing::info!(gsi, "irqfd registered"); Some(efd) }
                        Err(e) => { tracing::warn!(gsi, "register_irqfd failed: {e}"); None }
                    },
                    Err(e) => { tracing::warn!("eventfd: {e}"); None }
                }
            };
            // Timer tick on GSI0. Wait until systemd is up (guest IDT ready) before writing, so we
            // never inject IRQ0 into an unready guest; then tick ~1kHz so the timer wheel advances.
            if let (Some(tickfd), Some(cpath)) = (mk(0), self.serial_path_for_tick.clone()) {
                std::thread::spawn(move || {
                    loop {
                        if let Ok(t) = std::fs::read_to_string(&cpath) {
                            if t.contains("Coldplug") || t.contains("Reached target") { break; }
                        }
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                    loop {
                        let _ = tickfd.write(1);
                        std::thread::sleep(std::time::Duration::from_micros(1000));
                    }
                });
            }
            // COM1 RX on GSI4: write when bytes are queued for the guest.
            if let Some(rxfd) = mk(4) {
                let rx = self.serial_rx.clone();
                std::thread::spawn(move || loop {
                    if !rx.lock().unwrap().is_empty() { let _ = rxfd.write(1); }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                });
            }
            // virtio completion on its GSI.
            if let Some(vfd) = mk(VIRTIO_GSI) {
                self.blk_irqfd = Some(vfd);
            }
        }
        // = LAPIC WATCHDOG (diagnostic) =====================================================
        // After 3s of wall clock, read the guest's real in-kernel LAPIC state from a dup'd vCPU fd
        // to decide whether the guest ever armed the LAPIC timer (LVT_TIMER), what the TPR/ISR are,
        // and whether the current timer count is running. This distinguishes "guest never programmed
        // a timer" from "guest programmed it but KVM does not deliver".
        if std::env::var("EASYEMU_LAPIC_WATCH").is_ok() {
            use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
            let raw = vcpu.as_raw_fd();
            let dupfd = unsafe { libc::dup(raw) };
            if dupfd >= 0 {
                std::thread::spawn(move || {
                    let fd = unsafe { OwnedFd::from_raw_fd(dupfd) };
                    // Sample the guest LAPIC every 500ms so we can see whether the one-shot timer is
                    // actually decrementing or frozen, and whether the vCPU is HALTED (MP_STATE).
                    const KVM_GET_LAPIC: libc::c_ulong = 0x8400_ae8e;
                    const KVM_GET_MP_STATE: libc::c_ulong = 0x8000_ae98;
                    for i in 0..10 {
                        std::thread::sleep(std::time::Duration::from_millis(500));
                        let mut regs = [0u8; 1024];
                        let rc = unsafe { libc::ioctl(fd.as_raw_fd(), KVM_GET_LAPIC, regs.as_mut_ptr()) };
                        if rc < 0 { tracing::warn!("LAPIC_GET failed"); return; }
                        let rd = |off: usize| u32::from_le_bytes([regs[off], regs[off+1], regs[off+2], regs[off+3]]);
                        let mut mp: u32 = 0;
                        let mprc = unsafe { libc::ioctl(fd.as_raw_fd(), KVM_GET_MP_STATE, &mut mp as *mut u32) };
                        tracing::info!(
                            i, mp_ok = mprc == 0, mp_state = mp,
                            tpr = format!("{:#x}", rd(0x80)),
                            isr = format!("{:#x}", rd(0x100)),
                            irr = format!("{:#x}", rd(0x200)),
                            lvt_timer = format!("{:#x}", rd(0x320)),
                            tmict = format!("{:#x}", rd(0x380)),
                            tmcct = format!("{:#x}", rd(0x390)),
                            tdcr = format!("{:#x}", rd(0x3e0)),
                            "LAPIC WATCHDOG"
                        );
                    }
                });
            }
        }
        // = EXIT PROFILER (diagnostic) ========================================================
        let profile = std::env::var("EASYEMU_PROFILE").is_ok();
        let mut cnt = [0u64; 8];
        let mut last_report = std::time::Instant::now();
        let mut mpstate = String::new();
        loop {
            let ex = vcpu.run()?;
            let kind = if profile {
                Some(match &ex {
                    VcpuExit::IoOut(..) => 0, VcpuExit::IoIn(..) => 1,
                    VcpuExit::MmioRead(..) => 2, VcpuExit::MmioWrite(..) => 3,
                    VcpuExit::Hlt => 4, VcpuExit::Shutdown => 5,
                    VcpuExit::Intr => 6, _ => 7,
                })
            } else { None };
            match ex {
                VcpuExit::IoOut(0x3f8, data) => {
                    if let Some(f) = self.serial.as_mut() {
                        let _ = f.write_all(data);
                        let _ = f.flush();
                    }
                }
                VcpuExit::IoOut(_addr, _data) => {
                    // Most port writes are absorbed by the in-kernel PIT/PIC/serial stubs; unhandled
                    // ones are ignored (reads return 0xff via IoIn below).
                }
                VcpuExit::IoIn(addr, data) => {
                    // A GUEST THAT READS AN UNMAPPED PORT LOOPS FOREVER. MEASURED: the decompressor
                    // polled port 0x1021 two million times because we returned nothing. A minimal
                    // 8250 UART answers "transmitter empty" so its putc makes progress; every other
                    // port reads 0xFF (nothing there), which is the honest value of an absent device.
                    let v = match addr {
                        0x3f8 => {
                            // RBR: hand over one queued input byte, or 0.
                            self.serial_rx.lock().unwrap().pop_front().unwrap_or(0)
                        }
                        0x3fd => {
                            // LSR: 0x60 = THR empty + transmitter empty; bit0 (DR) set when input pending.
                            let dr = if self.serial_rx.lock().unwrap().is_empty() { 0u8 } else { 1 };
                            0x60 | dr
                        }
                        0x3f8..=0x3ff => 0x60,
                        _ => 0xff,
                    };
                    for b in data.iter_mut() {
                        *b = v;
                    }
                }
                VcpuExit::MmioRead(addr, data) => {
                    let off = addr.wrapping_sub(VIRTIO_MMIO_ADDR);
                    if std::env::var("EASYEMU_MMIO_LOG").is_ok() && off < VIRTIO_MMIO_LEN {
                        tracing::info!(off = format!("{:#x}", off), "MMIO READ");
                    }
                    if off < VIRTIO_MMIO_LEN {
                        if let Some(blk) = self.blk.as_ref() {
                            blk.read(off, data);
                        } else {
                            for b in data.iter_mut() { *b = 0; }
                        }
                    } else {
                        for b in data.iter_mut() { *b = 0xff; }
                    }
                }
                VcpuExit::MmioWrite(addr, data) => {
                    let off = addr.wrapping_sub(VIRTIO_MMIO_ADDR);
                    if std::env::var("EASYEMU_MMIO_LOG").is_ok() && off < VIRTIO_MMIO_LEN {
                        let v = if data.len()>=4 { u32::from_le_bytes([data[0],data[1],data[2],data[3]]) } else { 0 };
                        tracing::info!(off = format!("{:#x}", off), val = format!("{:#x}", v), "MMIO WRITE");
                    }
                    if off < VIRTIO_MMIO_LEN {
                        let kick = match self.blk.as_mut() {
                            Some(blk) => blk.write(off, data, &self.memory),
                            None => false,
                        };
                        if off == 0x050 && kick { tracing::info!("QUEUE_NOTIFY kick"); }
                        if off == 0x030 { tracing::info!(?data, "QUEUE_SEL write"); }
                        // LEVEL-TRIGGERED IRQ. MEASURED: a pulse (assert then immediately deassert)
                        // is missed for a level device, so udev's blocking IO waits forever. We keep
                        // the line asserted while the device has an unacknowledged completion, and
                        // lower it only when the guest writes INTERRUPT_ACK (device sets `deassert`).
                        let _ = kick;
                    }
                }
                VcpuExit::Shutdown => {
                    tracing::info!("guest shutdown");
                    return Ok(());
                }
                VcpuExit::Hlt => {
                    // with an in-kernel irqchip KVM should block inside KVM_RUN on HLT, not return;
                    // if it returns here, the guest HLT'd and needs a wakeup interrupt.
                    tracing::info!("guest HLT (waiting for an interrupt)");
                    return Ok(());
                }
                VcpuExit::IrqWindowOpen => {
                    tracing::debug!("irq window open");
                }
                VcpuExit::Intr => {
                    tracing::debug!("guest interrupt window");
                }
                other => {
                    tracing::warn!(?other, "unhandled KVM exit");
                }
            }
            if let Some(idx) = kind {
                cnt[idx] += 1;
                if last_report.elapsed().as_secs() >= 1 {
                    if let Ok(s) = vcpu.get_mp_state() { mpstate = format!("{:?}", s.mp_state); }
                    tracing::info!(
                        ioout=cnt[0], ioin=cnt[1], mmior=cnt[2], mmiow=cnt[3],
                        hlt=cnt[4], shutdown=cnt[5], intr=cnt[6], other=cnt[7],
                        mp = %mpstate, "EXIT PROFILE"
                    );
                    cnt = [0u64; 8]; last_report = std::time::Instant::now();
                }
            }
            // drive the level-triggered virtio IRQ line from the device state each iteration.
            if let Some(blk) = self.blk.as_mut() {
                if std::mem::take(&mut blk.deassert) {
                    let _ = self.vm.set_irq_line(VIRTIO_GSI, false);
                } else if blk.irq_pending {
                    let _ = self.vm.set_irq_line(VIRTIO_GSI, true);
                }
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;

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
        let addr = unsafe {
            let base = p.e820_table.as_ptr().add(1) as *const u8;
            (base as *const u64).read_unaligned()
        };
        assert_eq!(addr, 0x100000);
    }
}
