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
    pub vars: String,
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

/// The whole machine description.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineConfig {
    pub machine: MachineKind,
    #[serde(default = "default_memory")]
    pub memory_mib: u32,
    #[serde(default = "default_vcpus")]
    pub vcpus: u8,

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
                    anyhow::bail!("a microvm boots a kernel directly; `firmware` is for the pc machine");
                }
            }
            MachineKind::Pc => {
                // The pc machine boots either via UEFI firmware (OVMF) or, for direct kernel boot (to
                // inject a cmdline / observe early boot), a bzImage. Exactly one is required.
                if self.firmware.is_none() && self.kernel.is_none() {
                    anyhow::bail!("the pc machine needs either `firmware` (OVMF) or `kernel` (direct boot)");
                }
                if self.firmware.is_some() && self.kernel.is_some() {
                    anyhow::bail!("the pc machine takes `firmware` OR `kernel`, not both");
                }
            }
        }
        if self.disks.is_empty() && self.machine == MachineKind::Pc {
            anyhow::bail!("the pc machine needs at least one disk");
        }
        Ok(())
    }

    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        let cfg: MachineConfig = toml::from_str(text)?;
        cfg.validate()?;
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn microvm_needs_kernel_and_rejects_firmware() {
        let c = MachineConfig {
            machine: MachineKind::Microvm,
            memory_mib: 1536,
            vcpus: 4,
            kernel: Some("/k".into()),
            initrd: None,
            cmdline: Some("console=ttyS0 root=/dev/vda rw".into()),
            firmware: None,
            disks: vec![Disk { path: "/d.raw".into(), overlay: true }],
            net: None,
            display: None,
            share: None,
            cloud_seed: None,
            work_dir: "/work".into(),
            serial_log: Some("/work/console.log".into()),
            serial_in: None,
        };
        assert!(c.validate().is_ok());
        let mut bad = c.clone();
        bad.firmware = Some(Firmware { code: "a".into(), vars: "b".into() });
        assert!(bad.validate().is_err());
    }

    #[test]
    fn pc_needs_firmware_and_disk() {
        let c = MachineConfig {
            machine: MachineKind::Pc,
            memory_mib: 2048,
            vcpus: 4,
            kernel: None,
            initrd: None,
            cmdline: None,
            firmware: Some(Firmware { code: "/OVMF_CODE.fd".into(), vars: "/OVMF_VARS.fd".into() }),
            disks: vec![Disk { path: "/d.raw".into(), overlay: false }],
            net: None,
            display: None,
            share: None,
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
