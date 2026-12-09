# easyemu: published-disk boot matrix (Linux / BSD / illumos)

All disks are the PUBLISHED artifacts from GHCR (the "from a published disk" leg), pulled and
booted with `easyemu run --config <toml>` on the `kvmdev` pod (KVM). Format per repo:

| repo | artifact | disk format |
|---|---|---|
| easyvm-bsd | `application/vnd.easydev.qcow2` | qcow2 v3, **zstd-compressed clusters** |
| easyvm-solaris | `application/vnd.easydev.qcow2` | qcow2 v3, **zstd-compressed clusters** |
| easyvm-linux | `application/vnd.easydev.disk.qcow2+zstd` | **raw**, wrapped in a zstd stream (`.raw.zst`) |

## Results (this session)

### illumos / Solaris — all boot to console login ✅
| distro | marker on serial |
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
| OpenBSD | ✅ firmware→BOOTX64→`booting hd0a:/bsd`→kernel `entry point` (CPU ~100%; OpenBSD console is VGA by design — its published smoke checks the screen, not serial) |
| NetBSD | ⛔ **BIOS/MBR-only disk, no ESP.** easyemu has only UEFI firmware; needs SeaBIOS + full q35 chipset (see below) |

### Linux (desktop) — firmware boots the disk, but `systemd-boot` freezes after its menu ⛔
NixOS 25.05 (validated end-to-end): OVMF finds the disk (`BdsDxe: starting`), systemd-boot draws its
menu and counts 5→1 on serial, then **clears the screen and freezes with 0 further disk reads** and the
vCPU idle. This is an OVMF BootManager hang at kernel `LoadImage`/`StartImage`, not a disk/format issue
(0 virtio-blk reads at the freeze). Affects every Linux here because they all use
systemd-boot/GRUB-loads-a-PE-kernel the same way. irqchip=kernel and RAM size make no difference.

## easyemu fixes that made the above possible

1. **qcow2 zstd-compressed clusters** (`crates/easyemu-vmm/src/disk.rs`): the published qcow2 disks
   set the COMPRESSION incompat bit with `compression_type=zstd`. Added a pure-Rust zstd decoder
   (`ruzstd`) for the Compressed Clusters Descriptor, and **fixed the L2 flag bits** — OFLAG is bit 63
   and COMPRESSED is bit 62, but both were `1<<62`, so every normal cluster was mis-read as compressed.
   Also fixed `write_at` to a compressed/zero cluster: materialise the decompressed old contents
   before the COW partial write (OVMF writes the ESP during boot; the old bug zeroed the untouched FAT
   bytes, so OVMF said "UEFI Misc Device ... Not Found").
2. **pc virtio-blk uses the Disk trait** (`open_disk`), so it serves the qcow2 VIRTUAL size and decoded
   data to OVMF, instead of the raw container File (which OVMF read as garbage).
3. **qcow2 + overlay=true** copies the base to `work_dir` so a guest never mutates the published image.
4. **RAM clamp below the PCI hole** (`crates/easyemu-vmm/src/lib.rs`): requesting ≥4096 MiB overlapped
   ECAM/PCI-MMIO/firmware in the single contiguous low map and KVM_SET_USER_MEMORY_REGION failed with
   EEXIST ("KVM is not available: File exists"). Clamp low RAM to <0xC0000000.
5. COM1 `uart0` for FreeBSD: string `_HID "PNP0501"` + `_CRS` with Min==Max inside `LPCB`, so the
   serial console (and `login:`) appears.
6. `i8042` minimal keyboard controller; `XSAVES` masked (was: early rc binaries SIGILL'd).

## NetBSD (legacy BIOS) — what is missing
NetBSD's published disk is pure MBR (type 0xA9), no GPT, no ESP, so OVMF cannot boot it. easyemu now
loads a flat SeaBIOS image (`Firmware.kind="bios"`, `bios-256k.bin` at the top of the 4 GiB space) and
exposes q35 MCH PAM registers, but **SeaBIOS triple-faults during chipset init** because easyemu's pc
machine models only the UEFI-relevant q35 subset (no full ICH9 SMM/TCO/TSEG/DRAM-controller). Booting
NetBSD needs complete legacy-BIOS chipset emulation — separate, sizable work.
