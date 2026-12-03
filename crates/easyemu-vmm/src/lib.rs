//! The KVM-backed machine.
//!
//! THIS CRATE IS THE CORE OF easyemu AND IS DELIBERATELY BORING AT M0: it defines the machine
//! configuration and the boot lifecycle, and leaves the KVM wiring (`kvm-ioctls`) to M1 so the
//! scaffold compiles and its tests run without a `/dev/kvm` in CI. The types here are the contract the
//! rest of the daemon builds on.
//!
//! TWO MACHINE FAMILIES, because the guests differ at the bus level:
//!
//!   MicroVm   virtio-MMIO, no PCIe, no UEFI - a Linux desktop booted with `-kernel`. This is the
//!             fast path that keeps the current easyvm advantage.
//!   Q35       a real PCIe host bridge, ACPI, UEFI (OVMF) - what Windows and macOS/OpenCore need.
//!
//! A LINUX MICROVM CANNOT BE BOOTED ON A Q35 MACHINE AND VICE VERSA: the kernel finds its disk on
//! MMIO for microvm and behind PCIe for q35, and the firmware that drives a q35 boot is OVMF, which a
//! `-kernel` boot does not load. So the machine type is a first-class choice, not a flag.

use std::path::PathBuf;

/// Which machine a `launch` builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachineType {
    /// virtio-MMIO, `-kernel` direct boot. Linux desktops and minimal guests.
    MicroVm,
    /// Full PCIe + ACPI + UEFI. Windows and macOS (via OpenCore).
    Q35,
}

/// The disk a machine boots from, and how the guest's writes are kept off the published base.
#[derive(Debug, Clone)]
pub struct DiskConfig {
    /// The base image the guest reads.
    pub path: PathBuf,
    /// A throwaway qcow2 diff in front of the base, so a running guest never dirties the published
    /// disk. `Some(dir)` puts the diff in `dir`; `None` writes straight to the base (installs).
    pub overlay_dir: Option<PathBuf>,
}

impl DiskConfig {
    pub fn read_only_base(path: impl Into<PathBuf>, overlay_dir: impl Into<PathBuf>) -> Self {
        DiskConfig { path: path.into(), overlay_dir: Some(overlay_dir.into()) }
    }
    pub fn direct(path: impl Into<PathBuf>) -> Self {
        DiskConfig { path: path.into(), overlay_dir: None }
    }
}

/// The whole request to build a machine.
#[derive(Debug, Clone)]
pub struct MachineConfig {
    pub machine: MachineType,
    /// Memory in MiB (the guests here use 1536-2048).
    pub memory_mib: u32,
    pub vcpus: u8,
    pub disk: Option<DiskConfig>,
    /// The kernel to boot directly (microvm only). `None` for a UEFI boot.
    pub kernel: Option<PathBuf>,
    /// Raw kernel command line (microvm only).
    pub cmdline: Option<String>,
    /// UEFI firmware code + vars (q35 only). `None` for a `-kernel` boot.
    pub firmware: Option<Firmware>,
    /// The scratch directory: the socket, the serial log, the overlay.
    pub work_dir: PathBuf,
}

/// The OVMF pair a UEFI boot loads. Both are PREBUILT EDK2 blobs (`/usr/share/OVMF/*.fd`); easyemu
/// executes them, it does not implement EDK2.
#[derive(Debug, Clone)]
pub struct Firmware {
    pub code: PathBuf,
    pub vars: PathBuf,
}

/// A machine that has been configured but not yet booted.
#[derive(Debug)]
pub struct Machine {
    pub config: MachineConfig,
}

impl Machine {
    pub fn new(config: MachineConfig) -> Self {
        Machine { config }
    }

    /// Boot the guest. M0 is a stub: M1 grows the KVM wiring (`kvm-ioctls`, `vm-memory`, the
    /// `KVM_RUN` loop) behind this exact signature, so callers do not change.
    pub fn boot(&mut self) -> anyhow::Result<()> {
        tracing::info!(
            machine = ?self.config.machine,
            memory_mib = self.config.memory_mib,
            vcpus = self.config.vcpus,
            "boot requested (M0 stub - no KVM yet)"
        );
        anyhow::bail!("machine boot is not wired until M1")
    }
}

/// Whether this build environment can actually run KVM. Used by the daemon to fail fast with a
/// clear message instead of a confusing `KVM_RUN` error later.
pub fn kvm_available() -> bool {
    std::path::Path::new("/dev/kvm").exists()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_base_has_an_overlay() {
        let d = DiskConfig::read_only_base("/disks/x.raw", "/work");
        assert!(d.overlay_dir.is_some());
    }

    #[test]
    fn direct_has_no_overlay() {
        let d = DiskConfig::direct("/disks/x.raw");
        assert!(d.overlay_dir.is_none());
    }

    #[test]
    fn boot_is_a_stub_that_says_so() {
        let cfg = MachineConfig {
            machine: MachineType::MicroVm,
            memory_mib: 1536,
            vcpus: 4,
            disk: None,
            kernel: None,
            cmdline: None,
            firmware: None,
            work_dir: PathBuf::from("/tmp/easyemu"),
        };
        let mut m = Machine::new(cfg);
        assert!(m.boot().is_err());
    }
}
