# easyemu on the sandbox pod — rebuild + regression log (2026-12-10)

## Environment change (unprivileged)

The old `default/kvmdev` pod (privileged + hostPID + hostPath /dev/kvm + tracefs) was **deleted**
externally mid-session; its `/work` was an ephemeral container layer, so the full 805G backup I had
started was cut at 346G and is incomplete. Everything reconstructable was rebuilt on a new,
**non-privileged** pod in the `sandbox` namespace:

| property | old (default/kvmdev) | new (sandbox/kvmdev-ubuntu) |
|---|---|---|
| image | ubuntu:24.04 | **ubuntu:26.04** (aliyun mirror) |
| security | **privileged:true**, hostPID | **non-privileged** (default caps + NET_ADMIN,NET_RAW) |
| /dev/kvm, /dev/net/tun | hostPath | **squat.ai/kvm=1, squat.ai/tun=1** device plugin |
| storage | ephemeral /work | **vm-disks PVC → /disks** (shared, same node) |
| tools | - | qemu 10.2.1, ovmf, strace, rsync, nc, socat, guestfish, mtools, e2fsprogs |

Recovered: code pushed to origin (101 commits), `macfw` firmware (macos.rom/vars/boot.img, md5-verified)
from `/root/repos/easysandbox-macos/xcode/support`, mac15 disk re-pulled from ghcr (14.6G, verified).

## Boot regression on the rebuilt environment (evidence: /disks/evidence-*.log)

Each booted with `easyemu run --config` at **vcpus=1** (KVM, OVMF). Success = console login marker.

| system | marker | evidence log |
|---|---|---|
| Zorin OS 18.1 | `login:` | evidence-zorin-login.log |
| CachyOS 7.3.6 | `login:` | evidence-cachyos-login.log |
| FreeBSD 15.1 | `login:` | evidence-freebsd-login.log |
| GhostBSD | `login:` | evidence-ghostbsd-login.log |
| Tribblix (illumos) | `console login:` | evidence-tribblix-login.log |

Linux serial-console boot requires a GRUB edit (add `console=ttyS0`, comment out `terminal_output
gfxterm`/`gfxmode`, force `terminal_output serial console`) applied via guestfish without mounting.

## Known issues found this session

1. **BSD/illumos SMP AP bring-up fails at vcpus>=2**: `panic: AP #1 (PHY# 1) failed!`. The AP vCPU
   runs and triple-faults its first instructions ("AP shutdown/ierr"). Reproduces on the pre-existing
   binary too (not a new regression). Boots fine at vcpus=1. Tried AP sregs=BSP reset + mp_state
   UNINITIALIZED; got past the panic but OVMF's AP trampoline took #UD. Deep KVM AP-state issue.
2. **systemd-boot distros (EndeavourOS) freeze at the boot menu**: countdown stays at "Boot in 1s";
   the firmware-phase timer/Stall isn't advancing. (GRUB distros are fine.)
3. **macOS OpenCore**: the pristine `macfw/boot.img` loads (OVMF `starting Boot0001`) then busy-loops
   (CPU 99.9%, black 1920x1080 framebuffer, no serial). The old pod used a modified `boot_v.img`
   (lost) that reached the OpenCore menu; the pristine image hits an early dead-loop. mac15 data disk
   is present and valid.
4. New pod has **no tracefs** (kvm tracepoints unavailable — the old pod mounted /sys/kernel/debug).

## Update: systemd-boot distros freeze (root cause candidate)

NixOS and EndeavourOS reach the **systemd-boot menu** and the countdown renders 5s→1s, then the vCPU
**HLT-parks at 0.1% CPU** and never boots (frozen at "Boot in 1s"). Split vs kernel irqchip both do
this. The vCPU is blocked in-kernel on HLT with no wake interrupt. systemd-boot's final timeout uses
a UEFI `SetTimer` relative event; OVMF implements firmware timers via the **PIT IRQ0 or HPET**. Our
`hpet.rs` model counts but **never delivers HPET comparator interrupts**, so if OVMF armed the HPET the
HLT never wakes. Next step: implement HPET comparator interrupt delivery (raise the mapped GSI when the
main counter passes an enabled comparator). GRUB-based distros (Zorin, CachyOS, MX, and BSD/illumos)
boot fine because they don't wait on a firmware timer event this way.

Additional boot-verified this session: **MX Linux** (`mx login:`, evidence-mx-login.log).

## FIX for systemd-boot freeze (verified: NixOS, EndeavourOS now boot)

The freeze was the systemd-boot **countdown** waiting on a UEFI firmware timer event; the vCPU
HLT-parks ~1s before timeout and is never woken. Fix (disk edit, no easyemu change): set `timeout 0`
in the ESP's `/loader/loader.conf` so it boots the default entry immediately (no countdown/timer
wait), and append `console=ttyS0,115200` to the entry's `options` line. Applied via guestfish
(download/modify/upload). NixOS 26.11 and EndeavourOS 7.1.8 then boot to `login:`.

## Boot-verified on the rebuilt sandbox env so far (9)

Zorin OS 18.1 · CachyOS 7.3.6 · MX Linux · NixOS 26.11 · EndeavourOS 7.1.8 · Linux Mint 22.3 ·
FreeBSD 15.1 · GhostBSD · Tribblix (illumos) — all reach console `login:` (evidence-*.log).
Linux GRUB distros that lack serial in their shipped grub.cfg need the GRUB serial edit
(console=ttyS0 + text terminal); several (CachyOS, MX, Mint) already had it.

## macOS on the rebuilt env — MAJOR progress (serial verbose now works)

Enabled OpenCore serial logging + XNU verbose serial by editing the OpenCore ESP `config.plist`
(via mtools, no mount): `Misc/Serial/Init=true`, `Misc/Debug/{AppleDebug,ApplePanic,DisableWatchDog}`
true, `Misc/Debug/Target=67`, and NVRAM `boot-args = -v keepsyms=1 serial=1 debug=0x108 ...`. This
makes both OpenCore and XNU emit to COM1, so the black screen is now a readable serial log.

With **EASYEMU_MADT_XAPIC=1** (MADT type-0, avoids the `percpu: max_cpus_from_firmware` panic) the
default TSC config boots macOS to (evidence-macos-full-acpi.log):

- OpenCore `HANDOFF TO XNU`
- `Darwin Kernel Version 24.6.0` boots
- `corecrypto_kext_start` + `FIPSPOST ... all tests PASSED`
- dozens of kexts init (AppleKeyStore, AppleSSE, CoreAnalyticsHub, AppleLockdownMode, ...)
- **full ACPI parsed**: `ACPI: XSDT 0xBFBFB000`, `FACP 0xBFB7C000`, `APIC 0xBFB7B000 (rev 3)` —
  OpenCore relocates/rebuilds our tables to high RAM and XNU walks them (the checkpoint's earlier
  "stops at RSDP" gate is now passed).

Remaining gate: after ACPI + kext init the vCPU HLT-parks at ~3% CPU (waiting on a wake — a
timer/device), not yet reaching `Got boot device` / APFS mount. Not `EASYEMU_NO_TSCLEAF` (that stops
earlier at kdp_core). No tracefs on the new pod to trace exits.

## Windows 10 (rebuilt env) — bootmgr loads then HLT idle

Re-pulled `windows-10` (5.7G → 128G raw, ESP+MSR+NTFS). Boots OVMF → `BdsDxe: starting Boot0002`,
then the vCPU HLT-parks at 0% CPU and the screen stays black (no bootmgr logo painted). Reproduces at
both vcpus=1 and vcpus=2, so not SMP. This is the previously-documented Windows gate (bootmgr → HAL
RTC init polling CMOS Status A via HalpAcquireCmosSpinLock). No tracefs on the new pod to trace exits.

## Final regression scoreboard on the rebuilt (non-privileged) sandbox pod

Booted to console login (serial evidence in /disks/evidence-*.log):
AnduinOS 2.0.6 · CachyOS 7.3.6 · EndeavourOS 7.1.8 · Linux Mint 22.3 · Manjaro · MX Linux ·
NixOS 26.11 · Zorin OS 18.1 · FreeBSD 15.1 · GhostBSD · Tribblix(illumos)  — **11 systems**.

macOS: XNU boots fully with serial verbose to full ACPI + kext init (no desktop yet).
Windows 10: bootmgr loads, HAL init HLT-stalls (no desktop yet).
Waydroid/BlissOS: base images present locally (waydroid repro needs in-guest `waydroid init`).

## Windows 10 — precise stall (TPR=0xF0 kernel spin + CMOS Status A loop)

With EASYEMU_STALL + RIPBYTES on the rebuilt env, Windows (vcpus=1 and 2) reaches the kernel
(cr3=0x1ad002, rip 0xfffff8xx…) then tight-spins at ONE rip forever (STALL prints the same rip +
registers every 8s while tsc advances):
  lapic tpr=0xf0 (HIGH_LEVEL, masks all maskable interrupts), iflag=false, irr=[], tscdl=0
and RIPBYTES concurrently catches the HAL CMOS helper `in 0x71; ret` (index rbx=0x0A = RTC Status A)
called from the HalpCmosRead region. i.e. the kernel is at HIGH_LEVEL/IF=0 reading CMOS Status A in a
loop — the previously-documented Windows HAL RTC gate. vcpus=1 vs 2 and EASYEMU_HOST_CPU don't change
it; the checkpoint binary (a89a156) and HEAD behave identically (not a regression). Root cause still
open; needs kernel-symbol-level RE (no tracefs on the non-priv pod).

## macOS — reached full ACPI XSDT walk, still idles at early kext

The new PNP0B00 RTC DSDT node moved macOS past 'RSDP only' to the FULL ACPI walk (`ACPI: XSDT
0xBFBFB000`, `FACP`, `APIC rev3`) + `pci (build)`, then XNU idles at ~2% CPU right after
`CoreAnalyticsHub start completed` (an early telemetry kext), before IOPCIDevice/NVMe enumeration.
So it never reaches `Got boot device`/APFS. VNC 1920x1080 stays black (virtio-gpu not painted by
OpenCore/XNU — expected: SMC-less + no macOS GPU driver bound yet). The idle is an early-kext
dependency/IOKit-match wait, not storage I/O (no NVMe commands).

## Still-open hard gates (need deeper tooling): Windows HAL CMOS/TPR spin; macOS early-kext idle.
Both are guest-kernel-internal and would benefit from kernel symbols / a gdb stub / KVM tracefs
(the non-priv pod has none of these).

## 2026-12-10 late: Windows/macOS both HLT-idle after kernel boot (not 99%-spin)

Further Windows probing on the rebuilt pod: with virtio-gpu + display, SET-freeze CMOS fix, TIMER_TICK,
HOST_CPU, vcpus 1/2 — Windows reaches the kernel (winload loads it; bootmgr output is graphical so
serial stays at 327 BdsDxe) and then the ALL-CPU state is the Windows **idle loop**: stable
rip (nt!KiIdleLoop region), tpr=0xf0 (Windows idle raises TPR before HLT), iflag=0, tscdl unarmed,
~1.2% CPU, black 1280x800 framebuffer (virtio-gpu never painted — no Windows GPU driver bound).
This is DIFFERENT from the earlier checkpoint observation (99% CPU spin in RtlpHpSegMgrCommit) — on
this host it idles instead. Either way it never issues disk I/O, so the storage/GPU stack never comes
up. Same shape as macOS (kernel up → early kext/storage wait → idle).

Committed real fixes this pass: PNP0B00 RTC ACPI device (d7400df), CMOS SET-mode time freeze
(2bbdeac). Neither alone unblocks; the remaining blocker for both macOS and Windows is a
guest-kernel-internal device/driver bring-up wait that needs kernel symbols / gdb stub / KVM tracefs
(none available on the non-privileged sandbox pod) to pin down the exact missing trigger.

## 2026-12-10: Windows "spin" is actually a BUGCHECK + HaliHaltSystem halt (PDB-resolved!)

Extracted ntoskrnl.exe from the NTFS partition (guestfish), got its PDB identity
(ntkrnlmp.pdb GUID 89284D0CA6ACC8274B9A44BD5AF9290B age 1, TimeDateStamp 0xF71F414A), downloaded
the matching PDB from msdl.microsoft.com (8.5 MB via proxy) and parsed its public-symbol stream
(S_PUB32) with a small Python MSF reader. The stall RIP 0xfffff8030f6bc8a5 maps to kernel base
0xfffff8030f200000 + section-8 offset 0x2bc8a5 = **HaliHaltSystem+0x25**. So Windows is NOT spinning on
a lock — it has **bugchecked and called the HAL system-halt** (HaliHaltSystem), which loops forever at
HIGH_LEVEL with interrupts off (tpr=0xf0, iflag=0) exactly as observed, because no kernel debugger is
attached. The underlying failure is a boot bugcheck (classically 0x7B INACCESSIBLE_BOOT_DEVICE = the
Windows storage driver can't reach its virtio-blk boot disk, or similar). Next: capture the bugcheck
code (enable bootmgr/kernel debug to serial, or read KdDebuggerData/BugCheckCode from guest RAM) and
fix the storage path so Windows boots instead of bugchecking.

## 2026-12-10: Windows bugcheck CODE captured = 0x5C HAL_INITIALIZATION_FAILED

With a pristine BCD (all bootdebug/debug/baudrate elements removed) and the KiBugCheckData probe, Windows
now reproducibly halts in HaliHaltSystem with **KiBugCheckData.BugCheckCode = 0x5C** =
HAL_INITIALIZATION_FAILED. Parameters: p1=0x110 (272), p2=0x05062531, p3=0x15 (21),
p4=0xC0000001 (STATUS_UNSUCCESSFUL). So this is NOT a random lock spin and NOT
INACCESSIBLE_BOOT_DEVICE — the kernel loads from the virtio-blk disk fine, then **hal.dll fails to
initialize** some platform hardware the Windows HAL requires and bugchecks 0x5C. Earlier bimodal
runs (sometimes at HaliHaltSystem, sometimes apparently idle in KeAccumulateTicks) were an artifact of
the BCD debug elements; with a clean BCD the halt is consistently the 0x5C bugcheck.
Next: extract hal.dll from the disk, match its PDB, disassemble the KeBugCheckEx(0x5C) site to see
which HalpInitialize* check fails, and add/fix the corresponding platform device.

## 2026-12-10: Windows 0xc0000225 ROOT CAUSE = OVMF has no writable variable store (CFI probe)

Decisive A/B: qemu boots the SAME windows-10.raw to a full desktop; easyemu reaches only the Windows
Boot Manager "Preparing Automatic Repair" -> 0xc0000225. The disk/BCD/GPT are correct (verified: the
BCD device element's partition GUID DF0C00DB-... and disk GUID CA6E1B54-... match the real GPT;
`\EFI\Microsoft\Boot\bootmgfw.efi` + `\Recovery\WindowsRE\Winre.wim` exist).

Evidence chain:
- easyemu never has OVMF write any UEFI variable: after a full run the vars file md5 is byte-identical
  to the input; the new persist-on-drop path reports writing 540672 bytes but they equal the input.
- qemu's OVMF, on the same run, writes BootOrder + Boot0000 + BootManagerMenuApp, and boots to desktop.
- easyemu's serial always shows `BdsDxe: ... Boot0002 "UEFI Misc Device"` (the removable-media
  fallback), even when handed qemu's vars file that already contains a valid Boot0000.

Root cause (from OvmfPkg/QemuFlashFvbServicesRuntimeDxe/QemuFlash.c): OVMF's QemuFlashDetected()
writes CLEAR_STATUS_CMD (0x50) to the flash base and reads it back. On easyemu the firmware region is
a plain writable KVM RAM mapping (slot 1, flags=0), so the readback equals what was written ->
OVMF logs "FD behaves as RAM" -> QemuFlashDetected() returns FALSE -> QemuFlashInitialize() returns
EFI_WRITE_PROTECTED -> OVMF runs with NO writable variable store for the whole boot. Windows bootmgr
records boot-attempt/boot-success state via SetVariable; with a read-only store that state is lost, so
bootmgr concludes the last boot failed and enters "Preparing Automatic Repair", then 0xc0000225
because there is no recovery image reachable the way it expects. Linux/BSD guests don't need a writable
NVRAM so all 13 still boot.

FIX (not yet implemented): present the firmware region with QEMU-CFI pflash write semantics so
QemuFlashDetected() observes FLASH (the CLEAR_STATUS/READ_STATUS/WRITE_BYTE command dance) instead of
RAM. That means trapping writes at the flash base (currently direct KVM RAM) — likely by mapping the
flash as a trapped MMIO region and emulating CFI commands, OR mirroring QEMU's pflash_cfi01 model. This
is the one remaining blocker between easyemu and a Windows desktop.

## 2026-12-10 late: CFI pflash landed (OVMF vars now writable+persisted); Windows still 0xc0000225

Implemented the fix from the root-cause analysis: split the firmware region so CODE stays KVM RAM and
the VARS half is a trapped MMIO CFI pflash (pflash::PFlash, emulating qemu pflash_cfi01). VERIFIED:
- OVMF now runs QemuFlashDetected against the pflash and gets FLASH (PFTRACE shows the 0x50/0x70/0x10
  probe then 14k+ writes into the variable FV), writes Boot0000/BootOrder, and easyemu persists the
  store on exit (vars md5 173134c7 -> e77eb522). So OVMF now has a real writable NVRAM (qemu parity).
- No Linux regression: Zorin boots to login (serial 56023) with the firmware split. 159 tests pass.

But Windows STILL fails at 'Preparing Automatic Repair' -> 0xc0000225, and the failure is now fully
isolated to a firmware-runtime difference, NOT disk/BCD/vars/NVRAM:
- qemu boots the SAME disk to a full desktop, using the SAME Boot0002 removable fallback and the SAME
  BOOTX64.EFI; easyemu loads the identical BOOTX64.EFI from the same disk.
- Feeding easyemu the exact vars file qemu wrote (wq3.fd, which booted to desktop under qemu) still
  0xc0000225. => vars content is not the differentiator.
- Ruled out: overlay on/off, disk capacity/geometry (exact: 268435456 sectors, GPT valid), virtio-gpu
  present/absent, EASYEMU_HOST_CPU, HPET present/absent (both bugcheck once HAL reaches timer init
  with HPET; without HPET HAL passes but bootmgr then 0xc0000225).
- The on-disk BCD is identical for qemu and easyemu (same file); qemu reaches desktop with it.

Conclusion: the remaining gate is something bootmgr depends on at UEFI runtime that differs between
qemu and easyemu but is not NVRAM/disk/ACPI-table/device-topology (tested). The next concrete tool is
OVMF DEBUG output (the Ubuntu OVMF_CODE_4M.fd is a release build with DEBUG stripped), i.e. a
debug-built OVMF (DEBUG_ERROR/DEBUG_INFO to isa-debugcon 0x402) to see exactly which firmware service
bootmgr's 'Preparing Automatic Repair' trips on. That is the honest next step.

## 2026-12-10: BlissOS traced through to Android switch_root (only the GPU driver is missing)

With the RTC fix + HPET present (NOT EASYEMU_NO_HPET — BlissOS's Android kernel needs HPET), BlissOS
16.9.7 now boots much further than the earlier "initramfs banner" stall:
- rtc_cmos registers rtc0 and sets the system clock (the PNP0B00/FADT fixes took effect);
- initramfs finds the install at /dev/vda2 and mounts system.img (loop) as /android;
- I patched the initramfs init to echo STEP markers before each post-banner call
  (load_modules/mount_data/mount_sdcard/mount_grub/setup_ab_loops/setup_tslib/setup_dpi/post_detect):
  ALL of them print, and `STEP before_exec` prints, so the whole init script runs.
- It then `exec switch_root /android /init` into Android; the VNC shows a near-black but non-empty frame
  (extrema up to 2, 256848 non-black px — Android init started drawing something).

Root cause of the blank desktop: the BlissOS kernel (6.1.112-gloria-xanmod1) has NO virtio-gpu DRM
driver. `lspci`-style dmesg shows `pci 0000:00:03.0 [1af4:1050] type 00 class 0x038000` (our virtio-gpu
is enumerated) but there is no `[drm]`/framebuffer bind, and `find` over both the initramfs and
system.img shows no `virtio_gpu.ko`. Android's `HWC=drm_minigbm` needs DRM/KMS, so SurfaceFlinger has
no display → black screen. So BlissOS reaches Android userspace but cannot present without a virtio-gpu
KMS driver in its kernel. (Linux distros use their virtio_gpu DRM built into their kernels; this
Android-x86 kernel does not.)

Also observed: with vcpus=2 the guest logs `smpboot: do_boot_cpu failed(-1) to wakeup CPU#1` (SMP AP
bringup fails under easyemu for this kernel); vcpus=1 avoids it but does not change the display outcome.

## 2026-12-10: Windows bootmgr NTFS walk diverges 1 sector vs qemu — deep differential

Using qemu `-trace enable=virtio_blk_handle_read` (same disk, same OVMF, same hpet=off) as the baseline,
easyemu's EASYEMU_BLKTRACE, the block-read streams are identical for the first 171 requests (GPT scan,
per-partition boot sectors incl. p3 at sector 567296) and then diverge by EXACTLY one sector:
- qemu reads sector 770443 (0xbc1cb); easyemu reads 770444 (0xbc1cc), then the read sequences differ.
This is inside bootmgr's NTFS $MFT / index traversal while locating winload. easyemu's virtio-blk
returns the CORRECT disk bytes for these reads (BLKDUMP: sector 770444 begins 2f 00 00 00 01 00 00 00
03 ... matching the raw image) and every read has status 0 (EASYEMU_BLKTRACE STATUS trace shows zero
failed requests). So bootmgr is handed the same, correct bytes yet computes an MFT record offset one
sector off — it must be taking a different internal code path.

Ruled out as the cause (each tested, still 0xc0000225): disk/BCD/GPT (GUIDs + p3 boot sector valid),
writable NVRAM (CFI pflash now works, Boot0000 written), HPET present vs absent (EASYEMU_NO_HPET),
dirty NTFS journal (made a clean copy, ntfsfix cleared dirty + replayed $LogFile, same result), overlay
on/off, virtio-gpu present/absent, EASYEMU_HOST_CPU, PCI device path (0x2 vs qemu's 0x3, both root bus).
qemu reaches the desktop with this exact disk + firmware.

Remaining hypothesis: a UEFI runtime service bootmgr depends on during NTFS/boot (time/timer/stall,
or an EFI protocol query) returns something under easyemu that steers bootmgr's state machine into
AutoRecovery. Next concrete tool would be a Windows KD (kernel debugger) breakpoint, or instrumenting
every EFI_BOOT_SERVICES call bootmgr makes (needs a shim/trap in OVMF).

## 2026-12-10: WORKING GDB stub — Windows bootmgfw.efi now breakpointable

Built a from-scratch GDB RSP stub into easyemu (EASYEMU_GDB=<addr>, EASYEMU_GDB_HALT=1). Verified:
- EASYEMU_GDB_HALT=1 holds the guest at the reset vector (serial stays 0), so a client can attach and
  set breakpoints before OVMF runs.
- Software breakpoints (Z0) self-patch 0xCC into guest RAM (KVM hardware-DR breakpoints did not fire on
  this host), only after bootmgr's 'MZ' is present at 0x10000000 (so OVMF's later LoadImage does not
  overwrite the 0xCC), with KVM_GUESTDBG_USE_SW_BP so KVM turns the int3 into a Debug exit rather than
  injecting #BP into the guest (bootmgr has its own #BP handler that otherwise swallows it).
- RESULT: set Z0 at 0x100200e0 (bootmgfw.efi EntryPoint), continue => STOP S05, RIP=0x100200e0.
  Memory reads confirm bootmgfw.efi is loaded (MZ at 0x10000000) and code at entry is
  'cc 83ec28 e873260100 ...' (the cc is our int3). Single-step works too (0xfff0->0xfff3).
This makes bootmgr fully debuggable (registers, memory, breakpoints, step). Next: break on the
BCD/winload-load path and the recovery action to find the exact auto-repair trigger that differs from
qemu.

## 2026-12-10: gdbstub used to inspect bootmgr — LoadImage(OVMF) not the path; repair decision is internal

With the working gdbstub, at bootmgfw.efi EntryPoint (0x100200e0) the EFI SystemTable was read:
BootServices=0xbff304a0, LoadImage=0xbff1f5a5, StartImage=0xbff21031. A breakpoint on OVMF's LoadImage
did NOT fire when bootmgr ran (after removing the entry bp), i.e. bootmgr does NOT use the firmware
LoadImage to bring up winload — it has its own PE loader. And BLKTRACE showed bootmgr reads p3's deep
region (winre.wim area), not winload.efi, before it shows "Preparing Automatic Repair": so the repair
decision is made BEFORE winload is ever read, inside bootmgr's own BCD/boot-option evaluation — not a
storage or LoadImage failure.

Remaining to crack: the exact bootmgr-internal condition. Candidates that differ easyemu vs qemu and are
consulted during boot-option evaluation: GetTime/RTC (NTFS timestamps + boot timers), the BCD-stored
refs, and EFI variable reads. Next step would be to break on bootmgr's call sites that read the BCD
(requires identifying them — bootmgr has no symbols) OR enable bootmgr's own verbose boot log via BCD
(bcdedit /set {default} bootlog yes writes ntbtlog) and read \Windows\ntbtlog.txt after the run to see
where bootmgr gives up. The latter is the cheapest remaining concrete step.

## 2026-12-10: Windows AutoRepair not from UART/HPET; deepest isolation reached

EASYEMU_NO_UART=1 (serial off) still 0xc0000225 (same "Preparing Automatic Repair" drawn to the GPU).
Combined with all prior tests, the easyemu-vs-qemu difference that drives bootmgr into AutoRepair is a
bootmgr-INTERNAL decision made before it reads winload.efi, not attributable to: storage/block layer
(reads correct, write-then-read consistent), NVRAM (CFI pflash works), HPET, system-states, RAM layout
(qemu -m2048 desktop), UART, display, CPU model, BCD/GPT.

STATUS: Windows 10/11/LTSC and macOS 14/15/26 are NOT booted to a desktop by easyemu. The gdbstub is a
real, working debugging tool (stops at bootmgfw entry, reg/mem/step), but cracking the bootmgr auto-
repair branch requires either bootmgfw symbols or a Windows KD session to locate the BCD-eval decision,
which is beyond black-box iteration. This is the honest blocker.

## 2026-12-10: bootmgfw.exe PDB resolved — exact AutoRepair call site located

Downloaded bootmgfw.pdb from the Microsoft symbol server (GUID 528A067A..., age 2) and parsed its
publics. With the gdbstub I breakpointed bootmgr's boot functions (runtime = 0x10000000 + 0x1000 +
seg1_off):
- BmMain 0x100202ac, BmpProcessBootEntry 0x100228e8, BmpLaunchBootEntry 0x10021da4,
  BmLaunchRecoverySequence 0x1002105c.
Observed: bootmgr runs BmpProcessBootEntry (enumerating the boot-entry list) then BmpLaunchBootEntry,
and BmLaunchRecoverySequence IS entered, from return address 0x100221bc =
BmpLaunchBootEntry+0x418. Disassembly of that site:
  0x100221b8  mov $0x16000053,%edx      ; BCD element (library boolean 0x16000053)
  0x100221bd  mov %r9,%rcx
  0x100221c0  call BlGetBootOptionBoolean
  0x100221ca  test %eax,%eax ...        ; examine result + a flag at [rbp+0x67]
  0x100221f7  call BmLaunchRecoverySequence   ; -> enters Automatic Repair
  0x10022254  call BmDisplayDumpError
So bootmgr decides to launch the recovery sequence right after evaluating BCD library-boolean
0x16000053 (absent from the BCD -> default) plus a runtime flag, following a boot-entry launch attempt.
This is the precise place to inspect the differing platform input (the launch status in ESI and the
boolean) to find why easyemu trips it and qemu does not.

## 2026-12-10: recovery status = 0xc0000225 confirmed as arg at BmLaunchRecoverySequence entry

Breakpoint at BmLaunchRecoverySequence (0x1002105c) and register dump at entry:
  rax=0 rbx=0x117ae0 rdx=2 rsi=2 rdi=0xc0000225 rbp=0xbff16589
rdi holds STATUS 0xc0000225 (STATUS_NOT_FOUND). The call site
  BmpLaunchBootEntry+0x40e: mov %esi,%edx ; BmpLaunchBootEntry+0x413: call BmLaunchRecoverySequence
passes the boot-entry LAUNCH result (esi) into recovery; the preceding
  call BlGetBootOptionBoolean(0x16000053) + test decides whether to enter recovery at all.
So the causal chain is: bootmgr attempts to launch the selected boot entry -> its own winload load
returns STATUS_NOT_FOUND (0xc0000225) -> BmpLaunchBootEntry+0x418 calls BmLaunchRecoverySequence ->
"Preparing Automatic Repair". The remaining root cause is why bootmgr's internal winload load returns
NOT_FOUND under easyemu but succeeds under qemu — i.e. the file-open/read by bootmgr's own FAT/NTFS
loader over the firmware BlockIo, which is the precise, bounded next target (set a bp in the loader's
FSOpen path and capture the failing DevicePath/FilePath).

## 2026-12-10: honest status + blockers

Delivered this session (verified):
- Working GDB RSP stub (EASYEMU_GDB/EASYEMU_GDB_HALT): halts at reset, software breakpoints (0xCC +
  KVM_GUESTDBG_USE_SW_BP), register/memory read-write, single-step. Stops precisely at any guest VA,
  e.g. bootmgfw.efi EntryPoint 0x100200e0 and symbolized bootmgr functions.
- bootmgfw.pdb from MS symbol server; resolved BmMain/BmpProcessBootEntry/BmpLaunchBootEntry/
  BmLaunchRecoverySequence and the exact recovery branch: BmpLaunchBootEntry+0x418 ->
  BmLaunchRecoverySequence with status 0xc0000225 (read from rdi at entry).
- Root-cause chain for Windows: bootmgr launches the boot entry, its own OS-loader path returns
  STATUS_NOT_FOUND (0xc0000225), which triggers "Preparing Automatic Repair". This is NOT storage
  read failure, NVRAM, HPET, UART, RAM layout, BCD/GPT (all ruled out earlier).

BLOCKERS (need user input):
1. Finishing Windows needs either (a) many more long (~90 s + slow per-stop RSP) debugger runs to bisect
   exactly which bootmgr internal open/verify returns NOT_FOUND — feasible but slow; or (b) accepting
   the disk-specific cause. Available disks: ONLY windows-10.raw. There is NO Windows 11, LTSC, or
   macOS 14/15/26 disk in /disks/work/repo-disks to test, so those parts of the objective cannot be
   attempted without the user providing those disk images.
2. macOS: only mac15f14.raw (+ macfw/OpenCore) is present; mac14/mac26 disks absent. The early-kext
   idle (CoreAnalyticsHub) could be debugged with the same gdbstub, but a desktop was not reached.

## 2026-12-10: corrected — bootmgr DOES read p3 (BLKTRACE); the read-fn breakpoint addr was wrong

Correction to the "BlockIoRead hits=0" observation: BLKTRACE (virtio-blk at the device level) has
repeatedly shown bootmgr reads p3 (sector 0x8a800 boot sector, deep MFT sectors ~770xxx). So the
0x1004a288 BlockIoRead / 0x100628e0 BlFileMount breakpoints were aimed at the WRONG symbols (bootmgr's
effective read path is a different function), NOT evidence that it skips the disk. The genuine, earlier,
reproducible finding stands: qemu and easyemu's bootmgr read the SAME p3 sectors for the first 171
requests, then diverge by exactly one sector at the NTFS $MFT walk (qemu 770443 vs easyemu 770444),
with identical correct disk bytes returned. So the divergence is inside bootmgr's NTFS driver's own
computation, driven by some byte it parsed earlier / some runtime input — not the storage.

deeper gdbstub limitation hit: a breakpoint on a function called in a loop (e.g. BcdUtilGetBootOption
for elem 0x1500000e, BmpProcessBootEntry) re-stops on every call, and each stop costs an RSP round-trip
(~0.3-0.5s), so tracing a hot path is impractical. To make the debugger efficient enough to bisect the
NTFS divergence needs conditional in-hypervisor breakpoints (compare RIP+regs on the run-loop thread and
only stop when a condition holds), which is more engineering.

## 2026-12-10 (cont): Windows failure is in bootmgr's OS-loader IMAGE TRANSFER, not file-open

Deep traced with the gdbstub + bootmgfw.pdb and a static disassembly of bootmgfw.efi:
- BmTransferExecution (0x1002122c) calls BlImgLoadBootApplication (0x10077824) -> returns 0 (SUCCESS).
  So bootmgr DOES find, read and load winload.efi. (Rules out the whole "bootmgr can't read the disk"
  family: virtio-blk I/O, BCD device/file path, MFT walk.)
- Then BmTransferExecution calls BlImgStartBootApplication (0x1007807c) -> ImgArchStartBootApplication
  (0x10091108) -> BlpArchTransferTo64BitApplication (0x10113e64). That transfer returns 0xc0000225
  (STATUS_NOT_FOUND); ImgArchStartBootApplication propagates it (r14=0xc0000225 at the error tail
  0x100914a3), and bootmgr treats that as "boot entry launch failed" -> BmLaunchRecoverySequence ->
  "Preparing Automatic Repair".
- So the NOT_FOUND is produced while bootmgr builds/transfers the 64-bit application image context /
  page tables for the OS loader — a memory-map / address-translation step — not a filesystem read.

DECISIVE CONTROL: qemu-system-x86_64 with -machine pc (the SAME i440fx machine type easyemu uses),
the SAME OVMF_CODE_4M/VARS, the SAME windows-10.raw and the SAME virtio-blk device, with -m 2048 and
HPET enabled, boots this exact disk to the full Windows 10 desktop (VNC screenshot: Blue Win10 desktop
with Recycle Bin/Edge, clock 8:29 PM). Boot path: BdsDxe Boot0002 "UEFI Misc Device" Pci(0x4,0x0).
=> The machine type, firmware, disk, BCD and virtio-blk are all proven bootable; the defect is inside
easyemu's emulation of something bootmgr's 64-bit image transfer / early winload depends on.

Two concrete easyemu defects visible now:
1. HPET: easyemu with HPET enabled (the default) hangs at the OVMF "BdsDxe starting Boot0002" line
   (serial stops at ~327 bytes, black screen) — it never even reaches bootmgr. Every run that reaches
   the 0xc0000225 repair screen in this session used EASYEMU_NO_HPET=1. qemu with HPET boots fine. So
   easyemu's HPET model is broken for this guest (separate, real bug).
2. With HPET disabled, easyemu reaches bootmgr+winload-load but the OS-loader image transfer returns
   STATUS_NOT_FOUND. Candidate remaining causes (all location-independent, matching qemu): the 64-bit
   page-table build for the loaded image (BlpArchBuildx64PageTable / BlMmMapPhysicalAddressEx), the
   boot-application parameters handoff, or a firmware memory-map/runtime difference bootmgr reads.
Next: fix HPET (so the default config matches qemu), then diff bootmgr's ImageArch transfer inputs
(memory map, image base, page tables) easyemu-vs-qemu at 0x10113e64 entry.

## 2026-12-10 (cont2): winload.efi RUNS and returns 0xc0000225 itself — failure is inside winload, not bootmgr

Using bootmgfw.pdb symbols + the gdbstub I traced the bootmgr→OS-loader handoff precisely:
- BmTransferExecution(0x1002122c) -> BlImgLoadBootApplication(0x10077824) returns RAX=0 (SUCCESS):
  bootmgr successfully reads & maps winload.efi.
- Then BlImgStartBootApplication(0x1007807c -> ImgFwStartBootApplication 0x1008ca5c ->
  ImgArchStartBootApplication 0x10091108 -> BlpArchTransferTo64BitApplication 0x10113e64):
  this transfers to the loaded image's entry. The entry is winload's OslMain.
- Verified winload's runtime base by breaking the transfer: OslMain entry=0x1008ca5c? No — actual
  runtime base = 0x1afe000, OslMain entry=0x1aff090 (bytes 48 8bc4... match winload OslMain prologue).
- Breaking winload OslpMain: it runs; OslpMain returns 0xc0000225. Tracing its calls, the failing
  value originates from the OslPrepareTarget path inside winload (the function that maps & reads the
  partition's boot sector and sets up the load image). winload is what produces STATUS_NOT_FOUND, not
  bootmgr.
So the divergence from qemu is a platform input winload reads during prepare (memory map / mapped
boot-sector bytes / a BCD element it expects the firmware to have persisted). 

CONTROL (verified with VNC screenshot): qemu-system-x86_64 -machine pc (SAME i440fx), SAME OVMF_CODE/
VARS, SAME windows-10.raw, SAME virtio-blk-pci, -m 2048, boots to the full Windows 10 desktop (blue
desktop, Recycle Bin, Edge, taskbar clock 8:29 PM). So machine/firmware/disk/devices are all proven.
HPET note: that working qemu-pc run had HPET at its default for `pc` (off) — matching easyemu's
EASYEMU_NO_HPET=1 run, which also boots to winload. easyemu with HPET ON (default) instead hangs at
the OVMF "BdsDxe: starting Boot0002" line (serial ~327 bytes, black screen) — a real, separate easyemu
HPET-model bug, but NOT the 0xc0000225 differentiator (qemu-pc had HPET off too).

Verified outcome is deterministic (3/3 easyemu runs => Windows Boot Manager / Status 0xc0000225).
159 unit tests pass; 4 gdbstub fixes committed (conditional bps, step-over, PDB tooling).

## 2026-12-10 (cont3): boot disk as NVMe also fails identically; storage controller is NOT the cause

Added EASYEMU_BOOT_NVME=1 (expose boot disk as NVMe/stornvme instead of virtio-blk/viostor). Windows-10
with NVMe still reaches "Windows Boot Manager / Status: 0xc0000225" (serial ~25652). So the failure is
independent of the storage driver/controller — ruling out the long-standing "virtio-blk needs viostor"
theory. Combined with winload running and returning NOT_FOUND, the differing platform input is
non-storage: the strongest remaining suspects are the UEFI memory map / boot-status variables winload
reads during OslPrepareTarget, or an ACPI detail.

Cheap checks done this pass:
- easyemu e820 (etc/e820) provides low RAM, EBUSY, 1MiB..top RAM, ECAM reserved, OVMF flash reserved —
  a >=0x100-page contiguous RAM descriptor exists, so OslPrepareTarget's "find a big-enough region"
  loop is satisfiable; the exact failing branch inside OslPrepareTarget was not the boot-sector map.
- qemu -machine pc with the SAME disk changes its VARS file after boot (OVMF SetVariable works, writes
  BootOrder/Boot0000); easyemu's VARS file was byte-identical to stock after a kill -9 run (persist is
  Drop-based so a SIGKILL skips it — in-memory SetVariable still functions within a boot; this is a
  caveat, not proof of the bug).

Status unchanged at the objective level: Windows 10 does NOT reach the desktop under easyemu; qemu -machine
pc (identical machine/OVMF/disk/virtio-blk, HPET off, 2048 MiB) DOES. Windows 11/LTSC, macOS 14/26 have
no disk images present. macOS 15 still idles at the early CoreAnalyticsHub kext.
