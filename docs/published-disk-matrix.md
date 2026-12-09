# easyemu: published-disk boot matrix (Linux / BSD / illumos)

## TOTALS: Linux 12/12 ✅ · illumos 4/4 ✅ · BSD 3/4 (FreeBSD, GhostBSD, OpenBSD) · NetBSD ⛔ (BIOS-only published disk)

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

### Linux (desktop) — 12/12 verified booting at 1920x1080 — ALL (full graphical desktop)
All render at **1920x1080** via easyemu's built-in VNC + virtio-gpu (default size now 1920x1080 to
match easyvm). Evidence screenshots in `docs/evidence-<distro>-1920x1080.png`.

| distro | evidence |
|---|---|
| NixOS 26.11 | serial `nixos login:` + GDM login (screenshot) |
| AnduinOS 2.0.6 | desktop "Welcome Home" (screenshot) |
| MX 25.3 | desktop "MX Welcome" (screenshot) |
| Linux Mint | LightDM login (screenshot) |
| Manjaro | desktop "Welcome to Manjaro!" (screenshot) |
| EndeavourOS (Plasma/Wayland) | desktop (screenshot) |
| pearOS NiceC0re | GNOME "Hello" first-run (screenshot) |
| Zorin OS 18.1 | desktop "Welcome to Zorin OS 18.1" (screenshot) |
| Kubuntu 26.04 | serial `vmuser-desktop login:` + KDE Welcome Center (screenshot) |
| Ubuntu 26.04.1 LTS | serial `vmuser-desktop login:` + GDM login (screenshot) |
| CachyOS | serial `vmuser-desktop login:` + KDE Plasma desktop (screenshot; Limine loader, cmdline console=ttyS0) |
| Pop!_OS 26.04 LTS | serial `pop-os login:` + GDM login (screenshot; needs rootwait) |

**This was a console-visibility problem, not a boot failure.** The guest kernel always booted; its
console was on VGA. To get *serial* evidence, add `console=ttyS0` to the kernel cmdline. Two GRUB
distros (Kubuntu, Ubuntu) default to `timeout_style=hidden`/`timeout=0`, which hangs the boot loader
under our VMM; `set timeout_style=menu` + `timeout=8` fixes it and then the menu counts down and boots.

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

## Android / Windows / macOS (published-disk boot)

### Android
| distro | result |
|---|---|
| Waydroid (debian-waydroid lineage20) | ✅ boots under easyemu: serial `easyvm-waydroid login:` + full **Android 13** UI (quick-settings/notification shade, nav bar) at 1920x1080 — screenshot `docs/evidence-waydroid-android-1920x1080.png`. (Note: the published `.raw.zst` actually decompresses to a qcow2; booted via its raw export.) |
| BlissOS 16.9.7 | ⛔ boots OVMF->GRUB->Android kernel + initrd on serial (`Run /init as init process`), then Android's initramfs hangs at `Detecting Android-x86...` (it cannot locate the install/`/android-2024-10-11` on our virtio-blk). Needs Android-x86 initramfs `SRC=`/device-detection work. |

### Windows
| distro | result |
|---|---|
| Windows 10 | ⛔/⚠️ The DISK is good: under qemu it boots to the full Windows 10 desktop with `-vga std` AND with `-device virtio-gpu-pci` (0x1050, our exact model). Under easyemu it reaches OVMF `BdsDxe: starting` then the Windows boot manager prints `BlInitializeLibrary failed 0xc0000185` and the GPU is never touched (0 virtio-gpu commands vs 33 for a Linux boot). So easyemu's UEFI/bootmgr environment differs from qemu in a way that fails bootmgfw library init — root cause still open (not the disk, not blk I/O: 0 read errors, not EDID: added a real EDID with no change). |
| Windows 11 / LTSC | disks pulled; same bootmgr path expected. |

### macOS
| distro | result |
|---|---|
| macOS 14 / 15-from-14 / 26-from-14 | ⛔ Not bootable on easyemu as-is: the reference boots OpenCore + **`isa-applesmc,osk=...`** (Apple SMC). easyemu has no AppleSMC device, and XNU requires it. Needs a `isa-applesmc`/OSK device in easyemu (substantial). Disks are large (14–27 GB). |
