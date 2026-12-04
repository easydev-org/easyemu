# easyemu

A KVM-backed virtual machine monitor for **x86_64 on x86_64, Linux only** — built on the
[rust-vmm](https://github.com/rust-vmm) ecosystem, with **desktop interaction as a first-class
citizen**.

Unlike bhyve and Firecracker, which are headless, easyemu is built to *show* and *drive* a desktop:
a `virtio-gpu` framebuffer served over noVNC, and keyboard/mouse/pointer input injected into the
guest. It also boots the **UEFI** guests that a Linux `-kernel` microvm cannot: **Windows** (OVMF +
q35 + TPM) and **macOS** (OpenCore + AppleSMC).

## Status

The `microvm` machine **boots real guests on KVM with no firmware**: a bzImage kernel via the Linux
64-bit boot protocol, and ELF/PVH kernels (NetBSD, FreeBSD) via the x86/HVM direct boot ABI. It
serves a `virtio-mmio` block device, synthesizes its own ACPI (RSDP/XSDT/FADT/MADT/DSDT) for Linux
and an Intel MP table for the non-ACPI BSD kernels, and presents a fixed **Skylake-Client-v4** CPU
model.

**Multi-vCPU (SMP):** 1 vCPU boots fully to `login:`. 2 vCPUs also boot to `login:` (verified against
the published `microvm-bzImage` + Debian rootfs): the AP forwards its device IO to the BSP, which owns
the real devices — Cloud Hypervisor's shared-bus property, done by forwarding. The 2-vCPU path is not
yet deterministic: a timing-sensitive race in very early SMP bring-up (`io scheduler ... registered`,
≈0.14 s) makes it stall in roughly 1 in 4 runs at `RUST_LOG=warn` (rarely at `info`). See
`docs/architecture.md` § "最新进展".

## Machine configuration

The machine shape is described entirely in the TOML config — there are no `EASYEMU_*` environment
variables. See `examples/net-tap.toml` for a complete file. The knobs:

| key | default | meaning |
|---|---|---|
| `acpi` | `true` | build ACPI (RSDP/XSDT/FADT/MADT/DSDT); `false` = acpi=off MP-table layout for BSD kernels |
| `mptable` | `true` | also emit a legacy Intel MP table |
| `pit` | `true` | in-kernel 8254 PIT (TSC calibration on the in-kernel irqchip) |
| `irqchip` | `"kernel"` | `"kernel"` (in-kernel PIC/IOAPIC/PIT) or `"split"` (userspace PIC/IOAPIC, qemu microvm default) |
| `smp` | `false` | bring up secondary vCPUs (APIC INIT/SIPI) |
| `pci` | `false` | PCIe host bridge (ECAM/MCFG) |
| `nvme` / `ahci` | `false` | NVMe / SATA controllers (imply `pci = true`) |
| `input` | `false` | virtio-input keyboard+tablet over virtio-mmio (guest needs `CONFIG_VIRTIO_INPUT`) |

`[net]` / `[share]` / `[display]` describe the TAP, host HTTP share and VNC; see `docs/network.md`.

Measured boot depth (this checkout):

| Guest | Kernel format | Reaches |
|---|---|---|
| Linux | bzImage | `Run /sbin/init`, systemd to multi-user, `serial-getty@ttyS0`, virtio-blk `vda` |
| NetBSD 11 (MICROVM) | ELF/PVH | `mainbus0: Intel MP Specification`, `ioapic0`, `virtio0 at pv0`, `root on ld0a` |
| FreeBSD 15 (FIRECRACKER) | ELF/PVH | `FreeBSD 15.1-RELEASE`, `kvmclock`+`TSC` timecounters, `virtio_mmio0`/`vtblk0`, mounts root, reaches **`login:`** |

FreeBSD boots fully to the `login:` prompt on a UFS1 root filesystem built with
`scripts/build-freebsd-ufs1-rootfs.sh` (Debian `makefs -o version=1`, the CI path): it mounts
`/dev/vtbd0`, runs `/etc/rc`, and presents `FreeBSD/amd64 (easyemu-fbsd) (ttyu0) login:`. An earlier
hand-made UFS2 test image failed only because its superblock sat at `fs_sblockloc 0x2000` instead of
`SBLOCK_UFS2 0x10000` — a disk artifact, not a VMM issue.

The desktop layer (virtio-gpu + VNC + input) and the `q35`/UEFI path (Windows/macOS) are next.

## It is one static binary (no apt package, no libc dependency)

```sh
scripts/build-static.sh        # -> dist/easyemu  (~1.8 MiB, static-pie, stripped)
scp dist/easyemu host:/usr/local/bin/easyemu   # copy to ANY x86_64 Linux, run it
```

`dist/easyemu` is **statically linked against musl** — a `static-pie` ELF with **zero shared-library
dependencies** (no `libc.so.6`, no `libgcc_s`, no dynamic loader). The same file runs on Debian,
Arch, Alpine, a distroless container, etc. There is no `.deb`/apt package and nothing to install.

What it *does* need is **kernel** interfaces, checked at runtime with a clear error, not libraries:

| needs | when | error if missing |
|---|---|---|
| `/dev/kvm` | always (it is a KVM VMM) | "KVM is not available (/dev/kvm missing)" |
| `/dev/net/tun` | `[net].up = true` (a real TAP) | names `/dev/net/tun` and the fix |
| `CAP_NET_ADMIN` | the TAP / `scripts/net-up.sh` | names `CAP_NET_ADMIN` |

You also supply the guest artifacts (a kernel `bzImage`, a root disk, and for the pc machine OVMF) —
easyemu is the VMM, not the images. The static binary is the whole program: machine model, ACPI/MP
tables, virtio-blk/net/gpu/input, NVMe/AHCI, the built-in VNC server, the host HTTP share and the
guest-agent client all live in it.

## Reference parity

easyemu follows **qemu as the reference implementation**. The rule that keeps it honest: the device
and CPU surfaces a guest sees are a **closed, declared model**, not the host passed through, and any
gap is either modeled or *loud* (a throttled warning), never a silent constant.

What is pinned by unit tests (`cargo test`, 30 tests):

- **CPU (Skylake-Client-v4)** — identity (family 6 / model 0x5e / stepping 3, 1 logical processor),
  max basic leaf 0x16, feature masks (leaf 1/7), leaf 4 single-CPU cache topology, leaf 0x6 ARAT,
  TSC leaves 0x15/0x16, AMD leaves zeroed, and a **host-leak guard** that zeroes any CPUID leaf above
  the model bounds (the class of bug that leaked LA57 to FreeBSD). Leaf 0xD is passed through
  because it must match KVM's real XSAVE area.
- **UART (16550A)** — reset state copied value-for-value from `qemu hw/char/serial.c`
  (IIR=0x01, LSR=0x60, MSR=0xB0, MCR=0x04, divider 0x0C), DLAB banking, FIFO/IIR, loopback MSR bit
  math, THR=console. Replaces the old "0xFF for the whole bank" that made FreeBSD's probe spin.
- **virtio-mmio** — magic/version(2)/device-id, `VIRTIO_F_VERSION_1`, `QueueReady=0` full queue
  reset (spec 4.2.3.4), `STATUS=0` device reset, `INTERRUPT_ACK`.

These bugs were each only discoverable by a guest that *probes* the chip (FreeBSD), which is exactly
why the model is tested against the reference instead of "works for Linux".

## Machine families

| Machine | Boot | For |
|---|---|---|
| `microvm` | `-kernel` + virtio-MMIO | Linux desktops, minimal guests (the fast path) |
| `q35` | OVMF (UEFI) + PCIe + ACPI | Windows, macOS (via OpenCore) |

## Workspace

| crate | what it is |
|---|---|
| `easyemu-protocol` | the `Request`/`Response`/`State` JSON contract — a drop-in for the Go daemon's `internal/protocol` |
| `easyemu-vmm` | the KVM machine: memory, vCPU threads, `microvm`/`q35` machine types |
| `easyemu-cli` | the daemon binary: `easyemu serve --work DIR --http :8080` |

## Build

```sh
cargo build
cargo test
```

## License

Apache-2.0.
