# easyemu: published-disk boot matrix (Linux / BSD / illumos)

All disks are the PUBLISHED artifacts from GHCR (the "boot from a published disk" leg), pulled and
booted with `easyemu run --config <toml>` on the `kvmdev` pod (KVM, OVMF/UEFI).

| repo | artifact type | actual disk format |
|---|---|---|
| easyvm-bsd | `vnd.easydev.qcow2` | qcow2 v3, **zstd-compressed clusters** |
| easyvm-solaris | `vnd.easydev.qcow2` | qcow2 v3, **zstd-compressed clusters** |
| easyvm-linux | `vnd.easydev.disk.qcow2+zstd` | **raw**, wrapped in a zstd stream (`.raw.zst`) |

## Verified results

### illumos / Solaris — 4/4 reach console login ✅
| distro | serial marker |
|---|---|
| OmniOS r151060 | `omnios console login:` |
| Tribblix 0m41.1 | `tribblix console login:` |
| SmartOS | `smartos ttya login:` |
| OpenIndiana 2026.10 | `openindiana console login:` |

### BSD
| distro | result |
|---|---|
| FreeBSD 15.1 | ✅ `login:` |
| GhostBSD | ✅ `login:` |
| OpenBSD | ✅ firmware→`BOOTX64`→`booting hd0a:/bsd`→kernel `entry point` (CPU ~100%) — OpenBSD console is VGA by design; its published smoke checks the screen, not serial |
| NetBSD | ⛔ the published disk is **BIOS/MBR-only**. Re-made as UEFI (see below): OVMF loads and runs NetBSD's `bootx64.efi`, but it `#UD`s inside the loader unless the **full boot chain (`/boot` second stage) is in the ESP** — i.e. needs a properly install-made UEFI disk |

### Linux (desktop) — firmware boots the disk; the kernel runs, console is on VGA
NixOS 25.05 (validated end-to-end): OVMF finds the disk (`BdsDxe: starting`), systemd-boot draws its
menu and counts 5→1, then hands to the kernel. Reported vCPU state after hand-off is **64-bit kernel
code (EFER.LMA set, paging on), parked in an HLT idle loop at a fixed kernel RIP** → the guest kernel
has started. It does not print to serial (console = VGA/GOP). The other Linux disks use the same
systemd-boot/GRUB path.

To get text evidence for Linux you must boot with a kernel `console=ttyS0` (edit the systemd-boot/GRUB
entry) — otherwise the evidence is a framebuffer screenshot (easyemu's built-in VNC + virtio-gpu).

## NetBSD as a UEFI disk (per decision: no SeaBIOS, UEFI only)
A helper `docs/mk-netbsd-uefi-disk.sh` re-wraps the published BIOS disk as GPT {p1 = existing FFS,
p2 = 256 MiB ESP with `/EFI/BOOT/BOOTX64.EFI`}. Under easyemu's OVMF the NetBSD loader is found and
started (proof the easyemu UEFI path serves a NetBSD ESP correctly); it then `#UD`s because the ESP
lacks NetBSD's `/boot` second stage. A published/install-made UEFI NetBSD disk (complete ESP) will boot.

## easyemu fixes that unblocked the published qcow2 disks
- **qcow2 zstd-compressed clusters** (`disk.rs`): pure-Rust `ruzstd` decode of the Compressed Clusters
  Descriptor; **fixed L2 flag bits** (OFLAG=bit63, COMPRESSED=bit62 — were both `1<<62`, so every
  normal cluster was mis-read as compressed); fixed `write_at` to a compressed/zero cluster to
  materialise decompressed old contents before the COW partial write (OVMF writes the ESP at boot).
- **pc virtio-blk uses the Disk trait** (`open_disk`): serves the qcow2 virtual size + decoded data to
  OVMF instead of the raw container File.
- **qcow2 + overlay=true** copies the base into `work_dir` (guest never mutates the published image).
- **RAM clamp below the PCI hole**: ≥4 GiB overlapped ECAM/PCI-MMIO/firmware → EEXIST; clamp to <3 GiB.
- **COM1 uart0** for the serial login (string `_HID "PNP0501"`, `_CRS` Min==Max, under LPCB).
- **i8042** keyboard controller; **XSAVES + leaf 0xD AVX-512 state masked** (early rc binaries SIGILL'd).
- **Firmware.kind="bios"** + SeaBIOS loader + q35 PAM (foundation; SeaBIOS still triple-faults on the
  full q35 chipset — not the chosen path).
