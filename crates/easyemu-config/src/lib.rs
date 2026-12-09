//! easyemu's OWN machine configuration.
//!
//! THIS IS NOT QEMU'S `-drive file=...,if=none,id=tgt` STRING LANGUAGE. easyemu is a standalone VMM
//! backend with its own typed, structured config (TOML or flags), so nothing here is a reimplementation
//! of qemu's parser. The shape is chosen to describe the two machine families this daemon owns:
//!
//!   microvm   virtio-MMIO, direct `-kernel`-style boot, Linux desktops/minimal guests.
//!   pc        PCIe + ACPI + UEFI (OVMF), Windows and macOS/OpenCore.
//!
//! A config is validated up front (`MachineConfig::validate`) so a missing kernel, a microvm that
//! names firmware, or a pc machine that names `-kernel` fails with a sentence rather than deep inside KVM.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MachineKind {
    /// virtio-MMIO, direct kernel boot.
    Microvm,
    /// PCIe + ACPI + UEFI (OVMF). Windows / macOS. Named `pc`, not the Intel "q35" chipset: this is
    /// a modern UEFI machine, built from scratch with only the modern pipeline, not an ICH9 replica.
    Pc,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Firmware {
    pub code: String,
    #[serde(default)]
    pub vars: String,
    /// Firmware kind: "uefi" (default, OVMF split code+vars at the top 4 MiB) or "bios" (a flat
    /// legacy BIOS image such as SeaBIOS `bios-256k.bin`, loaded at the top 256 KiB, so a BIOS/MBR-only
    /// guest like NetBSD's published disk can boot). Unknown values fall back to "uefi".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

impl Firmware {
    /// True when this is a flat legacy-BIOS image (not split UEFI code+vars).
    pub fn is_bios(&self) -> bool {
        matches!(self.kind.as_deref(), Some("bios") | Some("BIOS") | Some("seabios"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Disk {
    /// The base image the guest reads.
    pub path: String,
    /// Put a throwaway qcow2 diff in front of the base so the guest never dirties the published disk.
    #[serde(default)]
    pub overlay: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Net {
    /// The tap interface name on the host (e.g. `qemutap0`). easyemu creates and configures it.
    /// MUST be unique per instance when many VMs share one network namespace (density mode B).
    pub tap: String,
    /// The NIC MAC (e.g. `52:54:00:56:4d:01`). MUST be unique per instance on a shared L2 segment,
    /// or ARP collides. Empty => a deterministic address derived from the tap name.
    #[serde(default)]
    pub mac: String,
    /// When true, attach a REAL host TAP backend: open `/dev/net/tun` for `tap`, pass frames to the
    /// host bridge (qemu `-netdev tap`). When false/absent, the device is the in-process loopback that
    /// answers DHCP/ARP so a guest comes up with no host privileges (but no real connectivity).
    #[serde(default)]
    pub up: bool,
    /// The host bridge the tap is attached to (informational for density mode B: the deploy script
    /// names the bridge; the VMM only sees the tap). Absent = the script's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge: Option<String>,
    /// Guest subnet (CIDR) for the slirp-like loopback responder (tap mode uses the real bridge's
    /// DHCP/DNS instead). Default keeps qemu's `10.0.2.0/24`. Present so density mode B can give each
    /// instance a distinct /24 without a code change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subnet: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metrics {
    /// Where the metrics/status HTTP endpoint listens (e.g. `127.0.0.1:9100`).
    pub listen: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Share {
    /// Where the HTTP share listens (e.g. `172.30.0.1:8080`, the bridge address the guest routes to).
    pub listen: String,
    /// The host directory served under `/shared/`.
    pub dir: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Display {
    /// The VNC listen address easyemu's BUILT-IN VNC server binds (e.g. `127.0.0.1:5900`).
    pub vnc: String,
    #[serde(default = "default_width")]
    pub width: u32,
    #[serde(default = "default_height")]
    pub height: u32,
}

fn default_width() -> u32 {
    1024
}
fn default_height() -> u32 {
    768
}

/// Which interrupt-controller model the machine builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Irqchip {
    /// KVM's in-kernel PIC/IOAPIC/PIT.
    Kernel,
    /// KVM_CAP_SPLIT_IRQCHIP: in-kernel LAPIC, userspace PIC/IOAPIC/PIT. This is qemu's `-M microvm`
    /// default (`default_kernel_irqchip_split=true`) and Cloud Hypervisor's only mode, so easyemu
    /// defaults to it to match the reference behaviour for microvm guests.
    #[default]
    Split,
}

/// The whole machine description.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineConfig {
    pub machine: MachineKind,
    #[serde(default = "default_memory")]
    pub memory_mib: u32,
    #[serde(default = "default_vcpus")]
    pub vcpus: u8,

    // --- machine shape (these used to be EASYEMU_* env vars; now config) ------------
    /// Build ACPI tables (RSDP/XSDT/FADT/MADT/DSDT) and describe devices in the DSDT. Off = the
    /// acpi=off layout (MP table + virtio on GSI 5.., for BSD/MICROVM kernels). Default true.
    #[serde(default = "default_true")]
    pub acpi: bool,
    /// Emit a legacy Intel MP table (for non-ACPI BSD kernels). Default true (harmless to Linux).
    #[serde(default = "default_true")]
    pub mptable: bool,
    /// Create the in-kernel 8254 PIT (required for TSC calibration on the in-kernel irqchip path).
    #[serde(default = "default_true")]
    pub pit: bool,
    /// Answer legacy PCI config-address (0xCF8) reads with the latched address so a kernel built
    /// WITHOUT MMCONFIG support (e.g. the Android-x86/BlissOS kernel) discovers PCI devices via
    /// mechanism #1. Default false: some Linux kernels (Waydroid's Debian initramfs) misbehave when
    /// 0xCF8 read-back is present, so this is opt-in per machine. See lib.rs PCI legacy config read.
    #[serde(default)]
    pub legacy_pci_config: bool,
    /// Interrupt-controller model. `kernel` (default) or `split`.
    #[serde(default)]
    pub irqchip: Irqchip,
    /// Bring up secondary vCPUs (APIC INIT/SIPI). Effective default is true when `vcpus > 1`
    /// (inferred in `from_toml`), matching qemu's `-smp N`.
    #[serde(default)]
    pub smp: bool,
    /// Expose a PCIe host bridge (ECAM/MCFG) — needed by the q35/UEFI devices and virtio-pci.
    #[serde(default)]
    pub pci: bool,
    /// Attach an NVMe controller (implies `pci`). Default false.
    #[serde(default)]
    pub nvme: bool,
    /// Attach an AHCI (SATA) controller (implies `pci`). Default false.
    #[serde(default)]
    pub ahci: bool,
    /// Expose virtio-input keyboard + tablet (over virtio-mmio) fed by the VNC backend. Default false
    /// because the guest kernel needs CONFIG_VIRTIO_INPUT to bind them.
    #[serde(default)]
    pub input: bool,
    /// Expose virtio-balloon (over virtio-mmio) for dynamic guest-memory reclaim. Default false.
    #[serde(default)]
    pub balloon: bool,
    /// Expose a TPM 2.0 (TPM TIS interface over MMIO) backed by an external `swtpm` socket, matching
    /// qemu's `-tpmdev emulator -device tpm-tis`. The VMM relays the guest's TPM command/response bytes
    /// to the socket; the TPM implementation itself lives in swtpm (not embedded). Default false.
    #[serde(default)]
    pub tpm: bool,
    /// Reserve a spare virtio-mmio slot (slot 6) in the ACPI DSDT so a block device can be HOT-ADDED at
    /// runtime via `MicroVm::hotplug_disk` (the guest's virtio-mmio driver binds when the device appears).
    #[serde(default)]
    pub hotplug: bool,
    // --- microvm: direct boot -------------------------------------------------------
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initrd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmdline: Option<String>,

    // --- pc: UEFI -------------------------------------------------------------------
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firmware: Option<Firmware>,

    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disks: Vec<Disk>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net: Option<Net>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<Display>,

    /// Host-side HTTP file share, serving a directory to the guest over `/shared/` (curl/Invoke-WebRequest,
    /// no mount). Modelled on easyvm's share; see `easyemu_vmm::share`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share: Option<Share>,

    /// Optional standalone metrics/status HTTP endpoint (`/metrics`, `/status`). Served on the same
    /// listener code as `share`; set this when you want metrics without a file share.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics: Option<Metrics>,

    /// Emit metrics to the log every N seconds (0/absent = off). Cheap periodic snapshot for a
    /// supervisor that reads logs rather than scraping HTTP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics_interval_secs: Option<u64>,

    /// Optional NoCloud cloud-init seed directory (containing `meta-data`, `user-data`,
    /// `network-config`). When set, the files are injected into the root disk's overlay under
    /// `/var/lib/cloud/seed/nocloud/`, so the image's own cloud-init generates netplan — matching how
    /// qemu boots the reference image with a seed (vs. relying on a kernel `ip=dhcp` hack).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_seed: Option<String>,

    /// The scratch directory: sockets, the serial log, the overlay, the input socket.
    pub work_dir: String,
    /// Where the guest's serial output goes (the `console.log` a watcher reads).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_log: Option<String>,
    /// A path (fifo/file) read as COM1 input, so a person or test can type into the guest console.
    /// easyemu forwards bytes read here into the guest's 8250 RX register.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_in: Option<String>,
}

fn default_true() -> bool {
    true
}
fn default_memory() -> u32 {
    1536
}
fn default_vcpus() -> u8 {
    4
}

impl MachineConfig {
    /// Fail with a sentence, not a stack trace, when the description is internally inconsistent.
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.memory_mib < 128 {
            anyhow::bail!("memory_mib={} is below the 128 MiB floor", self.memory_mib);
        }
        if self.vcpus == 0 || self.vcpus > 64 {
            anyhow::bail!("vcpus={} is outside 1..=64", self.vcpus);
        }
        match self.machine {
            MachineKind::Microvm => {
                if self.kernel.is_none() {
                    anyhow::bail!("a microvm needs `kernel` (the image it boots directly)");
                }
                if self.firmware.is_some() {
                    anyhow::bail!(
                        "a microvm boots a kernel directly; `firmware` is for the pc machine"
                    );
                }
            }
            MachineKind::Pc => {
                // The pc machine boots either via UEFI firmware (OVMF) or, for direct kernel boot (to
                // inject a cmdline / observe early boot), a bzImage. Exactly one is required.
                if self.firmware.is_none() && self.kernel.is_none() {
                    anyhow::bail!(
                        "the pc machine needs either `firmware` (OVMF) or `kernel` (direct boot)"
                    );
                }
                if self.firmware.is_some() && self.kernel.is_some() {
                    anyhow::bail!("the pc machine takes `firmware` OR `kernel`, not both");
                }
            }
        }
        if self.disks.is_empty() && self.machine == MachineKind::Pc {
            anyhow::bail!("the pc machine needs at least one disk");
        }
        if (self.nvme || self.ahci) && !self.pci {
            anyhow::bail!("nvme/ahci attach to the PCI bus; set `pci = true` as well");
        }
        Ok(())
    }

    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        let mut cfg: MachineConfig = toml::from_str(text)?;
        // vcpus>1 MEANS the caller wants SMP (qemu `-smp N`). The `smp` gate exists only as an escape
        // hatch for the pre-split-irqchip AP stall; with the default split-irqchip it is safe (and
        // required) to actually bring the APs up — otherwise the MP table/MADT advertise N CPUs while
        // only the BSP runs, and FreeBSD panics "AP #1 (PHY# 1) failed!". Infer it unless the TOML set
        // it explicitly (toml deserialize gives false==absent, so only auto-enable; never auto-disable).
        if cfg.vcpus > 1 {
            cfg.smp = true;
        }
        cfg.validate()?;
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vcpus_gt_1_infers_smp() {
        // qemu `-smp 2` -> a TOML with vcpus=2 and no smp field must bring up the APs, otherwise the
        // MP table advertises 2 CPUs while only the BSP runs (FreeBSD "AP #1 failed!").
        let toml = r#"
machine = "microvm"
memory_mib = 1024
vcpus = 2
kernel = "/k"
work_dir = "/tmp"
serial_log = "/tmp/c.log"
"#;
        let cfg = MachineConfig::from_toml(toml).unwrap();
        assert!(cfg.smp, "vcpus>1 must infer smp");
        assert_eq!(cfg.irqchip, Irqchip::Split, "microvm default irqchip is split");

        let toml1 = toml.replace("vcpus = 2", "vcpus = 1");
        let cfg1 = MachineConfig::from_toml(&toml1).unwrap();
        assert!(!cfg1.smp, "single vCPU must not force smp");
    }

    #[test]
    fn microvm_needs_kernel_and_rejects_firmware() {
        let c = MachineConfig {
            machine: MachineKind::Microvm,
            memory_mib: 1536,
            vcpus: 4,
            acpi: true,
            mptable: true,
            pit: true,
            irqchip: Irqchip::Kernel,
            smp: false,
            pci: false,
            nvme: false,
            ahci: false,
            input: false,
            balloon: false,
            tpm: false,
            hotplug: false,
            kernel: Some("/k".into()),
            initrd: None,
            cmdline: Some("console=ttyS0 root=/dev/vda rw".into()),
            firmware: None,
            disks: vec![Disk {
                path: "/d.raw".into(),
                overlay: true,
            }],
            net: None,
            display: None,
            share: None,
            metrics: None,
            metrics_interval_secs: None,
            cloud_seed: None,
            work_dir: "/work".into(),
            serial_log: Some("/work/console.log".into()),
            serial_in: None,
        };
        assert!(c.validate().is_ok());
        let mut bad = c.clone();
        bad.firmware = Some(Firmware {
            code: "a".into(),
            vars: "b".into(),
        });
        assert!(bad.validate().is_err());
    }

    #[test]
    fn pc_needs_firmware_and_disk() {
        let c = MachineConfig {
            machine: MachineKind::Pc,
            memory_mib: 2048,
            vcpus: 4,
            acpi: true,
            mptable: true,
            pit: true,
            irqchip: Irqchip::Kernel,
            smp: false,
            pci: false,
            nvme: false,
            ahci: false,
            input: false,
            balloon: false,
            tpm: false,
            hotplug: false,
            kernel: None,
            initrd: None,
            cmdline: None,
            firmware: Some(Firmware {
                code: "/OVMF_CODE.fd".into(),
                vars: "/OVMF_VARS.fd".into(),
            }),
            disks: vec![Disk {
                path: "/d.raw".into(),
                overlay: false,
            }],
            net: None,
            display: None,
            share: None,
            metrics: None,
            metrics_interval_secs: None,
            cloud_seed: None,
            work_dir: "/work".into(),
            serial_log: None,
            serial_in: None,
        };
        assert!(c.validate().is_ok());
        let mut bad = c.clone();
        bad.disks.clear();
        assert!(bad.validate().is_err());
    }

    #[test]
    fn balloon_flag_parses_before_disks() {
        let t = r#"
machine = "microvm"
kernel = "/k"
cmdline = "console=ttyS0"
work_dir = "/w"
balloon = true
[[disks]]
path = "/d.raw"
"#;
        let c = MachineConfig::from_toml(t).unwrap();
        assert!(
            c.balloon,
            "balloon = true before [[disks]] must parse into the top-level config"
        );
    }

    #[test]
    fn toml_roundtrip_with_defaults() {
        let t = r#"
machine = "microvm"
kernel = "/disks/microvm-bzImage"
cmdline = "console=ttyS0 root=/dev/vda rw"
work_dir = "/work"

[[disks]]
path = "/disks/arch.raw"
overlay = true
"#;
        let c = MachineConfig::from_toml(t).unwrap();
        assert_eq!(c.memory_mib, 1536); // default
        assert_eq!(c.vcpus, 4); // default
        assert_eq!(c.disks.len(), 1);
    }
}
