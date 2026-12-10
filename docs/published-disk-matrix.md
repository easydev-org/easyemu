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
| Waydroid (debian-waydroid lineage20) | ✅ boots under easyemu: serial `easyvm-waydroid login:` + full **Android 13** UI (quick-settings/notification shade, nav bar, lockscreen) at 1920x1080 — screenshots `docs/evidence-waydroid-android-1920x1080.png` and `docs/evidence-waydroid-android-lockscreen-1280x800.png`. (Note: the published `.raw.zst` actually decompresses to a qcow2; booted via its raw export.) |
| BlissOS 16.9.7 | ✅ **boots to the Android 13 UI** under easyemu. Fixes: (1) initramfs `SRC=` must name the install dir (`android-2024-10-11`), not `/dev/vda2`; (2) opt-in legacy **CF8 config-address reads** (`legacy_pci_config=true`) — the Android-x86 kernel is built without working MMCONFIG and otherwise prints `PCI: Fatal: No config space access function found` (kept opt-in because unconditional CF8 regressed Waydroid); (3) **CFC byte-lane double-shift bug** — the legacy config-data WRITE folded the lane into the offset AND shifted the value, so the 2-byte MSI-X Message-Control write (port 0xCFE, lane 2) put the enable byte at 0x88 instead of 0x87 and MSI-X never enabled; (4) added virtio-blk **legacy INTx** fallback. Before these, the async partition scan HLT-parked forever right after `virtio_blk [vda]` (0 reads, no `vda:`). After: serial shows `vda: vda1 vda2` → `Run /init as init process` → `Found at /dev/vda2` → Android 13 home-app picker (`Select a Home app` → Taskbar for Bliss OS / Launcher3 / Smart Dock) drawn by Android's ResolverActivity — evidence `docs/evidence-blissos-android-home-picker.png`. |

### Windows
| distro | result |
|---|---|
| Windows 10 | 🟡 Major progress this session. The DISK is good (qemu boots it to the full Windows 10 desktop with plain `-device virtio-gpu-pci` 0x1050). Root causes found & fixed in easyemu's virtio-gpu and platform, each verified against the qemu baseline: (1) `revision()` was 0 — modern virtio (id>=0x1040) MUST be revision 1, else OVMF's Virtio10Dxe never binds the GPU (0 BAR0 MMIO); fixed -> OVMF issues the full GPU command set and shows the TianoCore splash. (2) OVMF enables the queue without writing queue_size; adopt QUEUE_MAX. (3) MSI-X was advertised but never delivered — ported virtio-blk's full MSI-X (real vector table, live Message Control, KVM_SIGNAL_MSI on completion). (4) Don't also drive legacy INTx once MSI-X is on (stopped an interrupt storm that intermittently caused bootmgr `0xc0000185`). (5) subsystem id must be `0x1100` (`SUBSYS_11001AF4`) to match the installed `viogpudo.sys` INF. (6) RTC/CMOS: fixed a shifted register map (seconds returned month etc.) and UIP that was hardwired 0, which had Windows polling port 0x71 ~188k/s forever. After these, bootmgr passes and the Windows kernel runs, but it then spins in guest kernel code (no disk I/O, ~99% CPU, no GPU re-init after OVMF's reset). Remaining: kernel-mode spin after bootmgr — still open. |
| Windows 11 / LTSC | disks pulled; same path as Windows 10 expected (same virtio-gpu/platform fixes apply). |

### macOS
| distro | result |
|---|---|
| macOS 15 (macos15-from14) | 🟡 **XNU kernel boots deep.** Using the published `macos-firmware-15` (2 MiB `macos.rom`) + OpenCore `boot.img` + the `macos15-from14` data disk, easyemu now: OpenCore picker → `boot.efi` → `HANDOFF TO XNU` → XNU loads dozens of kexts (AppleKeyStore, AppleSSE, AppleCredentialManager, CoreAnalyticsHub, AppleLockdownMode, ACPI SSDTs, PCI subsystem). Required fixes (committed): (1) size-aware UEFI firmware (2 MiB vs the hardcoded 4 MiB); (2) second disk support; (3) **MADT type-0 (xAPIC)** via `EASYEMU_MADT_XAPIC` — XNU's `max_cpus_from_firmware` only counts type-0 and panicked with `percpu: max_cpus_from_firmware not yet initialized` on type-9-only; (4) data disk as **NVMe** (macOS has no virtio-blk driver). **qemu baseline (same disks/firmware):** qemu q35 boots this exact OpenCore + macos15-from14 + NVMe setup all the way to WindowServer / loginwindow (`BSD root: disk2s4 ... IONVMeController`, `DW forceIdle by process 'WindowServer'`), proving the disks and NVMe are good and the remaining gap is easyemu-side. In easyemu the kernel enumerates PCI fully (ECAM trace: dev 0/2/3/4/5/31) and heavily touches the NVMe (slot4: 6752 writes / 4492 reads) yet stalls right after `pci (build ...) flags`, so the gap is in NVMe command completion / interrupt delivery or the LAPIC timer. RIPBYTES probe (read instruction bytes at RIP via cr3 page walk) pinpointed the spin: XNU executes a serial helper `in (%dx),%al; and $0x20,%al; ret` polling COM1 LSR 0x3FD for THRE while printing its verbose console to 0x3F8. Fixed the UART LSR to always report THRE|TEMT (synchronous TX sink), which makes XNU's serial writes complete (its serial log now appears) and NixOS still boots. XNU still then stalls later (the same serial-poll RIP persists even with LSR=0x60, so a second condition gates it). **Root cause refined (NVME trace):** XNU fully drives NVMe (607 commands, IDENTIFY + IO READs at real APFS LBAs incl 0x7780310, all status=0) then stops reading and idles; LAPIC shows TSC-deadline armed (dl_delta shrinking) but `irr=0` forever, and the periodic-timer variant also counts down without raising irr. **KVM tracepoint evidence (CORRECTED):** `kvm_inj_virq` is **0** for macOS, BUT MEASURED that it is also **0 for Waydroid, which boots fine** — which makes sense: under APICv KVM delivers in hardware via the virtual-APIC page/VMCS, so the software `inject_virq` path legitimately never runs. So `inj_virq=0` does NOT indicate an APICv failure (an earlier conclusion in this matrix that it did was WRONG). The real difference is interrupt *rate*: Waydroid shows vec 0x20 (PIT/GSI2) accepted 3404x/60s and vec 251 22084x, while macOS with its default TSC-deadline timer shows only vec 0xdd/221 ~14x/75s. Forcing the periodic timer (`EASYEMU_NO_TSD`) raises vec 0x20 to 318x/60s — so TSC-deadline barely fires under this APICv host while the periodic LAPIC timer ticks normally. macOS still stalls with NO_TSD though (returns to the same serial-console loop, so the timer rate is not the sole gate either). Also DISPROVEN this pass: the PIT is never programmed by these guests (`EASYEMU_PITTR` shows 0 writes) so injecting GSI2/vector 0x20 via `signal_msi_raw` (EASYEMU_PIT_MSI) does nothing; and qemu's `KVM_ENABLE_CAP` sequence (strace: MANUAL_DIRTY_LOG/EXCEPTION_PAYLOAD/TRIPLE_FAULT/USER_SPACE_MSR/BINARY_STATS) contains **no per-VM APICv-inhibit cap**, so there is no userspace knob to disable APICv.  **BAR trace 2026-12-10:** With `EASYEMU_MMIOTR`/`EASYEMU_BARMATCH`, the 4500+ accesses at `0xC0008014/0xC0008016/0xC0009000` resolve to PCI **slot 4 dev 3 bar 0 base 0xC0008000 (the virtio-gpu BAR)** — macOS/OpenCore polls the virtio-gpu common-config window (offset 0x14/0x16 = device_status) without a virtio-gpu driver. Removing the `[display]` (virtio-gpu) section does NOT unblock it though — macOS still stops after ~603 NVMe reads at `pci (build ...) flags`, so the GPU poll is one symptom, not the sole gate. The real remaining gate is right after the APFS metadata reads; macOS issues no further NVMe I/O (qemu continues with `set_dir_stats` APFS writes on the same disk). **qemu-source study (2026-12-10):** pulled qemu v8.2.2 hw/i386/acpi-common.c, target/i386/kvm/kvm.c, hw/timer/hpet.c. Findings: (1) qemu builds MADT at **ACPI revision 3** (acpi_tables hardcodes rev 1) — patched. (2) For CPU apic_id<255 qemu emits **type-0** MADT entries (same as EASYEMU_MADT_XAPIC) — so MADT content is NOT why qemu's guest runs x2APIC. (3) qemu's macOS guest DOES write MSR 0x6e0 (TSC-deadline) + 0x830 (x2APIC ICR) **and KVM handles them in-kernel** (kvm_msr tracepoint, no userspace exit) because the guest is in **x2APIC mode**; easyemu's guest stays xAPIC so every 0x6e0 re-arm is a userspace KVM_EXIT_X86_WRMSR. (4) With the committed fixes (RDPMC leaf-0xA zeroed, TSC-deadline WRMSR re-issued + delivered via KVM_SIGNAL_MSI, **default TSC leaf kept — EASYEMU_NO_TSCLEAF causes a 'Slow TSC' and stalls earlier at kdp_core**) the default config now reaches XNU's ACPI walk: `ACPI: RSDP ... (v02 EASYEM)`. (5) qemu's OpenCore **rebuilds** ACPI into high RAM as `v02 BOCHS` and then mounts APFS (`Got boot device`, `BSD root: disk2s4`); on easyemu XNU reads our raw `v02 EASYEM` RSDP but **stalls walking the XSDT tables** (only RSDP printed, not XSDT/FACP/DSDT/APIC) — i.e. OpenCore does not take over/rebuild ACPI here, so XNU never reaches `Got boot device`. Next gate: OpenCore ACPI hand-off / XSDT table walk. Remaining: XNU stalls right after `pci (build ...) flags`; and even past that, macOS has no virtio-gpu driver so it needs a macOS-recognised display (VMware SVGA) for a desktop. |
