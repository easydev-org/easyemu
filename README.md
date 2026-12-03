# easyemu

A KVM-backed virtual machine monitor for **x86_64 on x86_64, Linux only** — built on the
[rust-vmm](https://github.com/rust-vmm) ecosystem, with **desktop interaction as a first-class
citizen**.

Unlike bhyve and Firecracker, which are headless, easyemu is built to *show* and *drive* a desktop:
a `virtio-gpu` framebuffer served over noVNC, and keyboard/mouse/pointer input injected into the
guest. It also boots the **UEFI** guests that a Linux `-kernel` microvm cannot: **Windows** (OVMF +
q35 + TPM) and **macOS** (OpenCore + AppleSMC).

## Status

Early **M0** scaffold. The workspace builds and the wire protocol round-trips; the KVM wiring and
the HTTP surface land next (see `docs/architecture.md` for the full plan).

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
