# easyemu — Rust VMM 架构设计（基于 rust-vmm 生态）

> 目标：一个 **x86_64-on-x86_64、KVM-only、Linux-only、现代 virtio、桌面交互优先** 的 VMM，替代当前 Go+QEMU 的 easyvm daemon。
> 差异化：bhyve/Firecracker 是 headless 的；**easyemu 原生把「桌面交互」（virtio-gpu 显示 + 键鼠输入 + 帧缓冲/录屏 + noVNC）当一等公民**，并且**支持 UEFI 生态（OVMF 引导 Windows 与 OpenCore 引导 macOS）**，而 Firecracker/bhyve 都不做这两类 guest。

> **两条机型线**：`microvm`（Linux 极简、virtio-mmio、-kernel 直启）与 `q35`（完整 PCIe + UEFI，Windows/macOS）。

---

## 产品定位（最重要的一条，决定一切取舍）

**easyemu 是为「非 headless + 有桌面」设计的 VMM。这是它和 Cloud Hypervisor (CH) / Firecracker (FC) 的根本区别。**

- CH / FC 是**纯 headless 的云端 hypervisor**：CH 全仓 **0 个显示设备**（无 virtio-gpu、无 VGA、无 framebuffer）；FC 同理。它们优化的是"无显卡服务器 VM"。
- easyemu **把「能显示、能远程看/操作桌面」当一等公民**：`virtio_gpu.rs`（virtio-gpu 2D）+ `vnc.rs`（内置 RFB 3.8 显示服务器 + 键鼠输入转发）。这是 easyvm 的 Arch/i3 等桌面场景实际依赖的，也是 CH/FC 结构性做不到的（不是它们功能缺失，是定位不要）。

### 能力边界（务必如实表述，别夸大成"支持 GPU"）
- 我们有的是 **virtio-gpu 2D framebuffer + 内置 VNC**：能显示桌面、能 VNC 远程看/操作、OVMF/Linux 能拿到 linear framebuffer、Xorg/Xfce 等用 **guest 内软件渲染（llvmpipe）** 能起图形。
- **不是 GPU 加速**：`virtio_gpu.rs` 明确 `NOT MODELED: VIRGL/3D, RESOURCE_BLOB, UUID, CONTEXT_INIT`。**无 OpenGL/Vulkan 硬件加速，无 3D 指令**。3D 游戏/CAD/GPU 直通/vGPU 都**没有**，CH 也没有。
- 所以对外应说"**支持虚拟 2D 显示 + 远程桌面**"，**不要说"支持 GPU"**。真 3D 加速需要接 virglrenderer（独立大工程，qemu 有，我们和 CH 都没有）。

### 各 guest 支持现状（核实过源码/实测）
| Guest | easyemu | CH | FC | 说明 |
|---|---|---|---|---|
| Linux server (headless) | ✅ | ✅ | ✅ | 三者都强 |
| Linux 桌面 (i3/Xfce, 软件渲染) | ✅ 到登录/桌面 | ❌ 无显示起不来 | ❌ 无显示 | **easyemu 差异化** |
| FreeBSD / NetBSD | ✅ split 到 login | ✅/部分 | ❌/部分 | easyemu 实测更全 |
| Unikraft / WAMR (multiboot) | ✅ 执行 wasm | ❌ | ❌ | **easyemu 差异化** |
| Windows (UEFI) | ⚠️ 理论可 (pc+OVMF)，缺 TPM2/没 CI | ✅ 成熟 (UEFI+TPM2+CI) | ❌ | CH 领先 |
| macOS | ❌ 缺 AppleSMC/OSK（有 GPU 无 SMC） | ❌ 无 GPU/无 SMC | ❌ | 双方都缺 |
| illumos | ❌ 缺传统 SATA/VGA 设备层 | ❌ 缺 | ❌ | 双方都缺 |

### 为什么 qemu 能做 macOS/illumos 而 CH 不能（架构层差异）
qemu 是"全架构、全设备、带 BIOS/SeaBIOS 的通用模拟器"（~12457 文件、hw/ 下 1531 个设备、支持 21 架构、62 个显示设备、68 个 USB 文件）；CH 是"UEFI + virtio-only + PCIe"的极简云端 VM（~609 文件、41 个设备、仅 x86_64/aarch64/riscv64；**无 BIOS 引导**、**无 VGA/USB/音频/SATA**、**无传统设备层**）。macOS/illumos 恰好全落在 CH 的这些设计边界之外。easyemu 定位贴近 CH/FC（极简），但**多做了 2D 显示 + multiboot**，所以在"桌面 + unikernel"上领先、在"Windows UEFI 成熟度"上落后于 CH、在 macOS/illumos 上和 CH 同样不支持。

---

## 0. 设计原则

1. **复用 rust-vmm，而非重写**：KVM 层、virtio 队列/设备、vm-memory 全部用成熟 crate（Firecracker/Cloud Hypervisor 同源），把自研精力集中在**桌面交互线**（virtio-gpu + 显示/输入）。
2. **drop-in 兼容现有 daemon**：REST 协议（`/api/command` 等）、`Request/Response/State` 的 JSON 形状保持不变，Go 客户端/CI 不用改。
3. **单进程、单 VM、单 daemon**：一个 daemon 管一台机器（与现 daemon 的 slot 模型一致）；24 个桌面 = 24 个 daemon 进程/容器。
4. **安全边界清晰**：`unsafe` 只出现在 KVM ioctl 与 mmap 封装层，业务逻辑纯 safe Rust。
5. **Linux-only**：直接用 epoll/io_uring、signalfd、eventfd、memfd、`/dev/kvm`、`/dev/net/tun`、`/dev/dri`，不做跨平台兼容层。

---

## 1. 进程/线程模型

```
┌──────────────────────────────────────────────────────────┐
│ easyemu daemon (1 process, 1 VM)                          │
│                                                           │
│  ┌──────────────┐   ┌──────────────┐   ┌───────────────┐  │
│  │ api task      │   │ vmm task     │   │ console task  │  │
│  │ (hyper/axum)  │   │ (KVM vCPU    │   │ (noVNC/VNC    │  │
│  │ HTTP :8080    │   │  threads +   │   │  ws bridge,   │  │
│  │ + noVNC page  │   │  device IO)  │   │  frame pump)  │  │
│  └──────┬───────┘   └──────┬───────┘   └───────┬───────┘  │
│         │  command channel (mpsc)   ▲           │          │
│         └───────────────────────────┘           │          │
│                     shared eventfd / epoll      │          │
└──────────────────────────────────────────────────────────┘
```

- **tokio runtime**：API/console 用 async tokio。
- **vCPU 线程**：每个 vCPU 一条 `std::thread`（KVM_RUN 是阻塞的，**不要放 tokio worker**），配 `kvm-ioctls`。
- **设备线程**：virtio 队列处理可在 vCPU 线程内（同步 kick）或独立线程（多队列）。MVP 用「vCPU 线程内 poll 队列 + eventfd kick」。
- **命令通道**：API task 通过 `mpsc::channel<Command>` 把 launch/click/key/stop 发给 vmm task；状态通过 `Arc<RwLock<State>>` 或 watch channel 回读。

---

## 2. Crate 选型（rust-vmm 生态）

| 领域 | crate | 来源 | 用途 |
|---|---|---|---|
| KVM 系统调用 | `kvm-ioctls` | rust-vmm | `KVM_CREATE_VM/VCPU`、`KVM_RUN`、寄存器、ioeventfd/irqfd |
| KVM 结构绑定 | `kvm-bindings` | rust-vmm | `kvm_userspace_memory_region`、`kvm_run`、cpuid 等 |
| 客户内存 | `vm-memory` | rust-vmm | `GuestMemoryMmap`、`GuestAddress`、volatile 访问 |
| virtio 队列 | `virtio-queue` | rust-vmm | split/packed ring、descriptor 链、feature negotiation |
| virtio 设备实现 | `virtio-devices` (Cloud Hypervisor) 或自研 | cloud-hypervisor | blk/net/console/fs 可复用；**gpu/input 自研** |
| 事件/异步 | `event-manager` (rust-vmm) + `epoll` | rust-vmm | epoll 事件循环、eventfd |
| VNC server | 自研（RFB 3.8，内置 5900） | — | 把 virtio-gpu 帧缓冲编码成 RFB；**easyemu 自带，不依赖 qemu** |
| 输入协议 | 自研（unix socket + JSON 行） | — | click/key/type/drag → virtio-input |
| 日志/指标 | `tracing` + `metrics` | — | 结构化日志 |
| 序列化 | `serde` + `serde_json` | — | 输入协议 / 状态 |
| TUN/TAP | `tun` 或直接 `libc` ioctl | — | 网络 |
| io_uring（可选） | `io-uring` | — | 块设备高性能路径（后期） |
| **ACPI 表生成** | `acpi_tables` | cloud-hypervisor | DSDT/SSDT/MADT 生成（q35/Windows/macOS 必需） |
| **UEFI 固件** | 预编译 OVMF（不重写） | EDK2 | `/usr/share/OVMF/*.fd` 当 pflash 加载 |
| **TPM** | `swtpm`（外部进程） | — | Windows 11 需要；VMM 只连它的 socket |

**关键决策**：virtio-blk / virtio-net / virtio-console / virtio-vsock 用 `virtio-devices` 的成熟实现；**virtio-gpu + virtio-input 自研**（这正是 easyemu 的差异化，也是 rust-vmm 没有的）。

---

## 3. 模块划分

```
easyemu/
├── crates/
│   ├── easyemu-vmm/        # KVM 初始化、内存布局、vCPU 线程、机型(microvm/q35)
│   ├── easyemu-devices/    # virtio 设备装配 (复用 virtio-devices + 自研 gpu/input)
│   ├── easyemu-display/    # virtio-gpu 帧缓冲采集 + 内置 VNC(RFB 3.8) 服务器
│   ├── easyemu-input/      # 自定义输入协议 (unix socket) → virtio-input 事件注入
│   ├── easyemu-net/        # tap 创建、vhost 可选
│   ├── easyemu-block/      # raw/qcow2 后端, overlay 支持
│   ├── easyemu-config/     # easyemu 自己的机器配置 (TOML/flag)，不是 qemu argv
│   └── easyemu-cli/        # 二进制入口 `easyemu run --config ...`
└── Cargo.toml (workspace)
```

> 不再有 `easyemu-protocol`(REST 兼容) crate —— 那是 M0 的误判。easyemu 用**自己的** `easyemu-config`（启动）与 `easyemu-input`（交互）。

### 3.1 easyemu-vmm（核心）
- `Vm::new(kvm, config)`：`KVM_CREATE_VM`，内存 region 映射（`vm-memory`），IRQ chip（`KVM_CREATE_IRQCHIP`，microvm 用 IOAPIC/PIC 视需要）。
- `Vcpu::run()`：注册 `kvm_run` mmap，`KVM_RUN` 循环，处理 `KVM_EXIT_IO`（PIO）、`KVM_EXIT_MMIO`、`KVM_EXIT_IRQ_WINDOW_OPEN`、`KVM_EXIT_SHUTDOWN`。
- **microvm 机型**：只实现 `-machine microvm` 这一种（virtio-mmio 总线），不做 q35/i440fx/ISA/PCI 全集。桌面需要 PCIe（virtio-vga 是 PCI 设备）→ 实现 **PCIe host bridge 的最小集** 或直接用 `virtio-gpu` over MMIO+qemu 的 `virtio-vga` 等价物。**MVP 先用 virtio-mmio（无 GPU），桌面阶段加最小 PCIe**。
- **ACPI**：microvm 用最小 ACPI 表（RSDP/XSDT/MADT，可参考 Firecracker/Cloud Hypervisor 的实现），或 `acpi_tables` crate。

### 3.2 easyemu-devices
- `virtio-blk`：`virtio-devices` 的 `Block`（mmap 后端 + 可选 io_uring）。
- `virtio-net`：`virtio-devices` 的 `Net` + tap（`easyemu-net`）。MVP 可先 no-net。
- `virtio-console` / `virtio-serial`：guest agent、串口日志（CI walks 依赖 `console.log`）。
- `virtio-gpu`（自研）：virtio-gpu 规范 1.0+，2D 资源 + 帧缓冲；virgl/3D 后期。
- `virtio-input`（自研）：键盘/鼠标/tablet 事件注入（桌面交互）。

### 3.25 UEFI / Windows / macOS 支持（新增，重大扩展）

**核心认知：macOS 和 Windows 都不走 `-kernel` 直启，而是走完整 PC 固件 + ACPI + PCIe + 一整套设备。**

| 生态 | 启动链 | 必需件 |
|---|---|---|
| Linux microvm | `-kernel microvm-bzImage` + virtio-mmio | 内核直启（已设计） |
| **Windows** | **OVMF(UEFI) → Windows Boot Manager → SATA/NVMe** | UEFI 固件、q35 PCIe、AHCI 或 NVMe、TPM2(Win11)、XHCI(USB)、stdvga/bochs 或 virtio-gpu、完整 ACPI(DSDT/SSDT)、HPET/RTC、Hyper-V enlightenments |
| **macOS** | **OpenCore(UEFI 引导器, 当 ISO/盘) → macOS** | UEFI 固件、q35、AHCI/NVMe、**AppleSMC + OSK**、XHCI、完整 ACPI、stdvga、精确的 CPU 特性/cpuid 伪装 |

**关键事实（实测）**：
1. **OVMF 不需要重写**——它是 EDK2 的**预编译固件**（`/usr/share/OVMF/OVMF_CODE_4M*.fd` + `OVMF_VARS_4M*.fd`）。Rust VMM 只需把它**当 pflash 加载并执行**（`-drive if=pflash`）。EDK2 是数百万行 C 的独立项目，绝不自研。
2. **OpenCore** 同样是**一个 UEFI 应用/盘镜像**，由 OVMF 加载后运行——VMM 只需提供 UEFI 环境，不需要理解 OpenCore。
3. **macOS 专属代码极小**：`hw/misc/applesmc.c` 仅 407 行（SMC 键值模拟）+ OSK（64 字节密钥，由 VMM 通过 fw_cfg 或 SMC 暴露）。

**新增子系统（从 QEMU 实测行数，Rust 版可压到 40–60%）**：

| 子系统 | QEMU C 行数 | 说明 |
|---|---|---|
| q35 + PCIe + PCI bridge | 6.2k（+hw/pci core ~3k）| Windows/macOS 必须完整 PCIe，microvm 的 MMIO 不够 |
| ACPI（DSDT/SSDT/AML build）| 2.4k（acpi-build）+ 4.5k（acpi core）| 生成 AML 表，UEFI/Windows/macOS 靠它发现设备 |
| AHCI(SATA) | 6.4k | Windows/macOS 的系统盘常见 |
| NVMe | 13.1k | 高性能盘，macOS/Windows 都支持；**可选其一（先 AHCI 后 NVMe）** |
| XHCI(USB3) | 5.6k | Windows/macOS 的输入/外设；**键鼠走这里而非 virtio-input** |
| TPM2(CRB/TIS) | 1.5k | Windows 11 强制要求 |
| stdvga/bochs-display | 3.2k | UEFI 早期要 VGA 兼容；或 navi/bochs |
| HPET/RTC/i8254 | 1.2k | 计时器 |
| AppleSMC | 0.4k | macOS |
| pflash(OVMF varstore) | 2.1k | 可写 NVRAM |
| **新增合计** | **~4.5–5.5 万 C**，**Rust ~2.5–3 万** | 不含 OVMF/OpenCore 本身（预编译件） |

**架构影响：需要「两种机型」而不是一种**
- **microvm 机型**：virtio-mmio、无 PCIe、无 UEFI、`-kernel` 直启 → Linux 桌面/极简（现有一条线的优势，保留）。
- **q35 机型**：完整 PCIe、ACPI、UEFI(OVMF)、AHCI/NVMe、XHCI、TPM、stdvga → Windows/macOS。
- **还有第三个过渡机型 pc-i440fx**：老 Windows/某些镜像需要（可后期，或 q35 覆盖绝大多数）。

**新增 crate / 依赖**：
- `acpi_tables`（rust-vmm/cloud-hypervisor）生成 ACPI 表。
- 自研 `easyemu-firmware`（加载 OVMF CODE+VARS 到 pflash、注入 OSK 到 fw_cfg）。
- 自研 q35 最小 PCIe（或用 cloud-hypervisor 的 `pci` 模块参考）。
- TPM：接 `swtpm`（外部进程，qemu 也这么做），不内嵌 TPM 实现。

**新增里程碑**（在桌面线之后或并行）：
- **M6 — UEFI + q35 + Windows**：OVMF 加载、q35 PCIe、AHCI、TPM2、stdvga，boot Windows 到桌面，noVNC 可见。约 6–8 周。
- **M7 — macOS/OpenCore**：AppleSMC + OSK + cpuid 伪装 + NVMe，OpenCore 引导 macOS。约 6–10 周（macOS 对 CPU/ACPI 极敏感，调试成本高）。

### 3.3 easyemu-console（桌面交互的核心）
- 从 virtio-gpu 输出采集帧（共享内存/scanout buffer）。
- 编码成 **RFB (VNC) 协议** 供 noVNC 页显示（替代 qemu 的 `-vnc` + websockify）。
- 复用现有 `/usr/share/novnc` 静态页 + `/websockify` ws 桥。
- 录屏：定时采样帧 → ffmpeg（`-f rawvideo`）或直接编 mp4。

### 3.4 easyemu-input
- 把 `/api/click` `{x,y}`、`/api/key` `{key}`、`/api/type` `{text}`、`/api/drag` 翻译成 virtio-input（evdev）事件，注入 guest。
- **这是 easyemu 的卖点**：不只是「能显示」，而是「能像人一样操作」。

---

## 4. easyemu 自己的接口（不是 QEMU 仿制品）

**决策：easyemu 是一个独立 VMM 后端，不复刻 QEMU 的 CLI argv，也不实现 QMP server。** 它有自己的配置入口、自己的输入协议、内置 VNC。目标是「替代 QEMU 在栈里的位置」，而不是「冒充 QEMU」。

### 4.1 启动配置（easyemu 自己的）

用**结构化配置**（TOML/JSON 或命令行 flag），不是 qemu 那种 `-drive file=...,if=none,id=tgt` 字符串拼装：

```
easyemu run --config machine.toml
# 或命令行：
easyemu run \
  --machine microvm \                # microvm | q35
  --memory 1536 --vcpus 4 \
  --disk /disks/arch.raw --disk-overlay \
  --kernel microvm-bzImage --cmdline "console=ttyS0 root=/dev/vda rw" \
  --net tap --mac 52:54:00:56:4d:01 \
  --display vnc --vnc 127.0.0.1:5900 \
  --serial file:console.log \
  --work /work
```

`q35` 加：`--firmware /usr/share/OVMF/OVMF_CODE_4M.fd --vars ...`、`--tpm ...`、`--ahci`/`--nvme` 等。这些是 **easyemu 的 flag 名**，与 qemu 无关。

### 4.2 自定义输入协议（easyemu 原生）

一个**小而稳定的自有协议**，用于桌面交互（这是 easyemu 的卖点）。可以是同进程 API、unix socket，或 HTTP：

```
input.pointer_move  { x, y }              # 绝对坐标（tablet），像素
input.pointer_click { x, y, button }      # 左/右/中
input.pointer_drag  { x1, y1, x2, y2 }
input.key           { scancode | keysym } # 按下+抬起
input.text          { text }              # 逐字符
input.reset
```

- 语义由 easyemu 定义，**直接映射到 virtio-input 事件**（不是 QEMU 的 `input-send-event`/`send-key` 那套 union）。
- 传输层可以是本地 unix socket（`<work>/easyemu.sock`）或一个极薄的 HTTP；**先做 unix socket + JSON 行协议**，简单、无依赖。

### 4.3 内置 VNC 服务器

- easyemu **自己跑 VNC（RFB 3.8）服务器**，监听 `127.0.0.1:5900`（或配置）。
- 帧来源是 **virtio-gpu 的 scanout 帧缓冲**（不是 qemu 的 `-vnc`）。
- noVNC 页（`/usr/share/novnc`）连的仍是 VNC，但现在是 easyemu 的 VNC，不是 qemu 的。
- 若将来要浏览器直连，easyemu 也可内置 websockify（把 RFB 包成 WebSocket）——但那属于显示层，不是输入协议。

### 4.4 与 easyvm Go daemon 的关系

**暂不兼容。** easyemu 先做成一个能独立 `run` 起 microvm/q35、能 noVNC 看画面、能收发输入协议的进程。将来 Go daemon 若要驱动它，再在 easyemu 上加一层适配即可（那时契约已稳定）。**现在不背 easyvm 的 REST 包袱。**

> 这与我 M0 早先误做的「复制 daemon 的 Request/Response/State REST」正相反：那部分要删，换成 easyemu 自身的配置 + 输入协议。

---

## 5. 里程碑（MVP → 生产）

### M0 — 骨架（1 周）
- workspace + crate 划分；`easyemu serve --work/--http` 起 axum；`/healthz`、`/api/state`。
- `easyemu-protocol` 完整 serde 定义 + 单测（与 Go 的 JSON 对拍）。

### M1 — 能 boot（2–3 周）
- KVM + `vm-memory` + 内存布局 + `KVM_RUN` 循环（PIO/MMIO）。
- microvm 机型（virtio-mmio）+ 最小 ACPI + 串口（`console.log`）。
- virtio-blk（raw 后端）+ 内核 bzImage boot 到 login。
- **验收**：用现成的 `arch-minimal` 盘 + `microvm-bzImage` 从 Rust daemon 启动到 `login:`。

### M2 — 网络与 API 完整（2 周）
- virtio-net + tap；`launch/destroy/state/screenshot` 走通；overlay(qcow2) 支持。
- Go 客户端 `AsyncEasyVM` 对 Rust daemon 全绿（复用现有 CI 的 walkthrough）。

### M3 — 桌面交互（最重，4–6 周）
- 最小 PCIe host bridge（或 virtio-gpu over mmio）。
- virtio-gpu（2D 帧缓冲）+ VNC(RFB) 编码 + noVNC ws 桥 → `/vnc.html` 能看画面。
- virtio-input（键鼠/tablet）+ `/api/click/key/type/drag` 注入。
- **验收**：boot `arch-i3` 盘，noVNC 看到 i3 桌面、能点击/打字。

### M4 — 3D / virgl / llvmpipe（3–4 周）
- virtio-gpu 3D（virgl 命令流，宿主 `virglrenderer` + llvmpipe 软件回退）。
- 让 GNOME Wayland 有 render node（补齐「无 GPU headless runner 上跑 mutter」）。
- **验收**：`arch-gnome` 的 GDM 输出 `gdm-capture: socket=wayland-0`。

### M5 — 生产化（3–4 周）
- 录屏、journal、错误恢复、并发保护、fuzz/集成测试、性能（io_uring 块路径）。
- 替换 CI 的 daemon 镜像 tag，全 35 个 artifact 用 Rust daemon 跑绿。

**合计**：MVP(M0–M2) ~6–8 周；桌面交互(M3) ~4–6 周；3D(M4) ~3–4 周；生产(M5) ~3–4 周。**1 人全职约 5–6 个月到生产可用**（与前一估算一致），但 M1 结束就能 boot，M3 结束就能看桌面。

### 追加：Windows / macOS 生态（M6–M7，独立赛道）

### M6 — UEFI + q35 + Windows（6–8 周）
- OVMF(CODE+VARS) 以 pflash 加载；q35 最小 PCIe；完整 ACPI(DSDT/SSDT via `acpi_tables`)。
- AHCI(SATA) 或 NVMe；TPM2（经 `swtpm`）；XHCI 键鼠；stdvga/bochs。
- Windows 11 需 TPM2 + Secure Boot（OVMF secboot 变体）。
- **验收**：安装/引导 Windows，noVNC 见桌面、键鼠可用。

### M7 — macOS / OpenCore（6–10 周）
- AppleSMC（~400 行）+ OSK 注入（fw_cfg）；q35；NVMe/AHCI；XHCI。
- CPU cpuid 伪装（macOS 认特定 CPU model）、精确 ACPI（macOS 对设备树极敏感）。
- OpenCore 作为 UEFI 应用/盘，由 OVMF 加载（VMM 不需理解 OpenCore）。
- **验收**：OpenCore 引导 macOS 到桌面，noVNC 可见。
- 风险：macOS 对 CPU/ACPI/时序极敏感，调试成本高；且 macOS 许可/分发合规需你方把关。

**全量合计（Linux 桌面线 + Windows + macOS）**：M0–M5 ~5–6 个月 → **再加 M6–M7 约 3–4 个月**，**1 人全职约 8–10 个月**到「三条线都可用」。若并行 2–3 人可压到 ~5–6 个月。

### 代码量总结（Rust 行数估计）

| 线 | Rust 行数 |
|---|---|
| 核心 VMM（KVM + microvm + virtio-blk/net/console）| 1.5–2.5 万 |
| 桌面交互（virtio-gpu + input + VNC/RFB + 录屏）| +1–2 万 |
| 3D/virgl/llvmpipe | +0.5–1 万 |
| **Linux microvm 小计** | **3–5.5 万** |
| UEFI/q35/Windows（PCIe+AHCI/NVMe+TPM+XHCI+ACPI+stdvga）| +2.5–3 万 |
| macOS（AppleSMC+OSK+cpuid 伪装+收尾）| +0.5–1 万 |
| **全量合计** | **6–9.5 万行 Rust** |

> 对比：Firecracker（headless microvm，无 GPU/无 UEFI/无 Windows/macOS）~5–6 万行 Rust。easyemu 在它之上加了**桌面交互 + UEFI/Windows/macOS**，多出约 1–3 万行是合理的。


---

## 6. 风险与对策

| 风险 | 影响 | 对策 |
|---|---|---|
| virtio-gpu 状态机复杂（2D/3D/命令流） | M3/M4 延期 | 先只做 2D + `RESOURCE_FLUSH`，3D 用 virgl 但允许 llvmpipe 软回退；参考 qemu `hw/display/virtio-gpu*.c`(5.4k) 与 virgl 协议 |
| 最小 PCIe 实现 | 桌面 virtio-vga 需要 PCI | 先 virtio-gpu-mmio；若 guest 必须 PCI 设备，实现最小 PCIe ECAM + virtio-pci |
| KVM 边界/稳定性（306 ioctl） | 崩溃/数据损坏 | 全用 `kvm-ioctls` 封装；`unsafe` 集中；fuzz guests |
| ACPI 正确性 | boot 失败 | 用 `acpi_tables` crate；参考 Cloud Hypervisor x86 |
| RFB/VNC 编码性能 | 桌面卡顿 | 增量帧 + 区域编码（RFB dirty rect）；或先用 `egl-headless`+自研帧转发 |
| 与现有 CI 兼容 | 迁移风险 | JSON 对拍 + 同一套 walkthrough 跑 Rust daemon |

---

## 7. 与现有架构的关系

- **保留**：发行版构建（`sd-microvm` 的 nixos/arch/bootdistro 等）、盘/内核产物、CI walkthrough、easyvm-client 的 `easyvm` Python 包（它只调 HTTP API，Rust 版协议兼容即可）。
- **替换**：只替换 **daemon 进程**（Go+QEMU 的 `easyvm serve`）为 `easyemu serve`。镜像 tag 换新即可。
- **收益**：单二进制、无 qemu 依赖、原生桌面交互、Rust 内存安全、更小的攻击面/体积；且 virgl/llvmpipe 直接内置，解决 GNOME Wayland 的 render node 问题。

---

## 8. 下一步（可执行 PoC）

1. 建 workspace + `easyemu-protocol`（serde 对拍现 daemon JSON）。
2. `easyemu-vmm` 起 KVM microvm，`KVM_RUN` 循环打印 `KVM_EXIT_*`。
3. virtio-blk + 串口，boot `microvm-bzImage` 到 login（**第一里程碑证明**）。
4. 然后 M3 桌面线。

> 建议 PoC 先做 1–3（约 2–3 周），拿到「Rust 能 boot 我们的盘」这个硬证明，再投入桌面交互。

---

## 9. SMP (多 vCPU) 现状 (2026-12)

> **最新结论（本轮，见文末「最新进展」）：** 1 vCPU 完全可用（到 login）。2 vCPU 已从"无法挂载根 /
> 卡在 `clk`"推进到 **"成功挂载根、启动 systemd"**（设备访问修复，AP 把 IO 转发给拥有真设备的 BSP）。
> 但 systemd 的**每个操作仍固定卡 ~30.7 秒**才推进（未到 login），这是与设备访问独立的**跨核同步/超时**
> 缺陷，尚未修复。下面各节是历史调查记录（自相矛盾处按其时间先后自洽），最权威的是文末「最新进展」。

microvm 单 vCPU 可完整启动到 systemd/登录。多 vCPU(`EASYEMU_SMP=1`)已能创建 AP 并经 INIT/SIPI
拉起(客机 `smp: Brought up N CPUs`)，但随后 **BSP 在 `kernel_init_freeable`(约 `clk: Disabling unused
clocks` 后)park 在 KVM_RUN**，只有 1 次 blk notify，BSP 心跳冻结，未到达用户态。

**关键证据(同 pod 用真机 qemu 复现)**:安装 `qemu-system-x86_64`,用**完全相同**的 `microvm-bzImage`
+ 磁盘跑:
- `qemu -M microvm,accel=kvm,kernel-irqchip=on -smp 2` 也在 **`clk: Disabling unused clocks` 处停住**
  (286 行、120 秒内 0 次 systemd),与我们的停点**完全一致**。
- 甚至 `-smp 1` 的 qemu microvm 在本 pod 也停在 `clk`;而我们的 VMM 1-vCPU 却能手到 systemd —— 因为我们
  的 virtio-blk 走**用户态 IOAPIC2 + KVM_SIGNAL_MSI**,绕开了本 pod 里不工作的内核 IOAPIC 中断投递。

**结论**:本 pod 的嵌套 KVM 无法经"内核 IOAPIC/LAPIC"路径把 microvm 启动推过 `clk`(**qemu 同样如此**,
与 CPU 数无关)。我们的用户态 MSI 让 1-vCPU 可用;但 >1-vCPU 需要每 vCPU 的 LAPIC timer/IPI 广播,在本环境
内存取不到,故 SMP 仍为实验性(`EASYEMU_SMP=1`),默认单 vCPU 可用。这不是可在此环境内修复的 VMM 缺陷,
而是宿主/嵌套虚拟化的中断投递限制;要在裸机 KVM 上验证 SMP 才更有意义。

### 更正 (2026-12, 后续验证)
上面"环境限制、qemu 也卡住"的结论**只对 `kernel-irqchip=on` 成立**。用 **qemu 默认 split-irqchip**
(`-M microvm,accel=kvm` 不加 kernel-irqchip=on)+ 可写 qcow2 覆盖层,`-smp 2` **能完整启动到
`easyvm-arch login: vmuser (automatic login)`**(638 行、134 行 systemd)。所以多 vCPU 的卡死**是
in-kernel-irqchip 的问题,split-irqchip 才是正确路径**。

已实现 `EASYEMU_SPLIT=1`(启用 `KVM_CAP_SPLIT_IRQCHIP`,替代 `KVM_CREATE_IRQCHIP`;跳过会 ENOENT 的
IRQCHIP GSI 路由与 create_pit2)。实测 `EASYEMU_SMP=1 EASYEMU_SPLIT=1` 的 2-vCPU 已能**越过 `clk`,
挂载 root、`Pivoted into new rootfs`、启动 systemd**(2 核活跃),目前停在 systemd 首个服务的 exec
(split 模式下还缺用户态 PIC/IOAPIC0——GSI 0-23 的 legacy 中断)。下一步:实现用户态 IOAPIC0(复用
`ioapic.rs`)接管 GSI 0-23 + 用户态 PIT tick,即可推进到登录。

### 进一步:IOAPIC0 用户态模拟会**恶化**启动(已证伪该方向)
在 split 下抓取 IOAPIC0 原始访问(`0xfec00000` 选择器写 0/1/2,`0xfec00010` 读 id/ver):客机确实配置
了 IOAPIC0。但**加入用户态 IOAPIC0 MMIO 拦截(0xfec00000-0xfed00000)+ GSI0 tick 后,启动回退到 386 行**
(原本 split 无拦截可到 409/systemd)——说明 **KVM split-irqchip 已内建 IOAPIC0 服务,自己去 trap/模拟
反而破坏它**。因此剩余卡点(systemd 首个服务 exec,409 行)**不是 IOAPIC0/定时器**,而是 2-CPU 下 systemd
第一次 fork/exec 的**调度/AP 执行**(与此前 kthreadd 等待同源)。

结论:split-irqchip 是正确方向且已让 2-vCPU 进入 systemd;要越过 systemd 首 exec 需解决 AP 被调度执行
的问题,而非 IOAPIC0 模拟。

### 结论:用户态 IOAPIC0 + PIT tick 实现并测试——确认**反而回归**
任务建议的"实现用户态 8254 PIT + IOAPIC0 广播时钟事件"我**已按此实现并实测**:
- 在 split 下拦截 `0xfec00000`(IOAPIC0)MMIO,并在主循环对 GSI0 RTE 注入 tick(vector via KVM_SIGNAL_MSI)。
- 结果:**启动回退到 386 行**(基线 split 无拦截 = 409 到 systemd),每次都更早卡在 `clk`。
- 原因:split 下 **KVM 已内建 IOAPIC0 处理**,且客机的时钟事件**不依赖**我们注入的 GSI0 tick(它用 TSC-deadline,我们在 0.3s 前的启动日志与 qemu 逐行一致到 `IPI shorthand broadcast: enabled`)。自己 trap/simulate IOAPIC0 与其内部模型冲突,导致 `check_timer` 挂起。

**更关键的对比证据**:
- 1-vCPU + split:完整到登录(`serial-getty@ttyS0`)。
- 2-vCPU + split:卡在 systemd 首 exec;`init=/bin/sh` 能跑到(sh → panic 退出,434 行),但 `/bin/bash`、`/sbin/init`(需更多 blk 分页 I/O)卡住;blk notify 在 ~815 次后冻结(做大量 I/O 后停止),BSP+AP 双双 park。
- 即:**不是时钟、不是 IOAPIC0、不是 TSC/split 本身**(这些都已在 1-vCPU 验证可用),而是 2-vCPU 下**大量 virtio-blk 分页 I/O 后,I/O 完成中断不再送达/不再被处理**(latch 楔死或 AP 侧 ISR 未 ack)。

故 IOAPIC0/PIT 方向**已被实测证伪**;真正的剩余点是 2-vCPU 的 virtio-blk 完成中断在密集 I/O 后停止送达。

### 更正:latch 并未楔死;2-vCPU 卡点仍未定位到可修的单点
后续插桩(`EASYEMU_MSIDBG` VSIG)显示 virtio MSI latch **正常循环**(pending=true→deassert→latch=false,4075 次),**没有楔死**。进一步实测:
- 增大内存(2048MiB)仍 414 卡 systemd;**不是分页 I/O 量**。
- 在 QUEUE_NOTIFY 的 MMIO 处理里**同步注入** blk 完成 MSI(`EASYEMU_SYNC_BLK_IRQ`)仍 414;**不是注入时机**。
- 用户态 IOAPIC0+PIT 反而回归到 386(见上)。

所以此前"virtio-blk 完成中断楔死"的判断也被证伪。2-vCPU 卡在 `Hostname set` 后是 **BSP+AP 同时 park**,且 1-vCPU 全好、时钟/IOAPIC/TSD/split 都已在 1-vCPU 验证可用。剩余只能靠**给 qemu 打桩导出其 AP 首次运行时的 KVM_GET_LAPIC/SREGS/MSR**,逐字段对比我们的 AP 初始化——需要在 pod 内拉 qemu 源码并重编译(较重),或换裸机 KVM。这是当前唯一未做、有据可依的路径。

### qemu-source 调查与最终阻塞(2026-12)
拉取 Debian qemu 源码(`apt-get source qemu` → `/tmp/qemu-10.0.13+ds`)并打桩(在 `kvm_arch_put_registers`
里对 AP 做 `KVM_GET_MSRS` dump)以对照 AP 初值。**但 qemu 源码构建被环境阻塞**:Debian 源码树**缺少
`pc-bios/*.bin`(bios.bin/efi 等)**,`meson` 报 `pc-bios/meson.build: File bios.bin does not exist`,无法生成
可运行 qemu。

同时静态阅读 qemu 源码确认:**qemu 在正常 AP 启动时并不调用 `KVM_SET_LAPIC`**(只在迁移/状态加载时),
AP 走内核 INIT/SIPI——与 easyemu 相同。故"缺 AP LAPIC seed"假设**不成立**。

实测复核:2-vCPU split 稳定到 `Hostname set` 后 BSP+AP 双 park(非偶发:vda 每次都出现,hostname 大多数到)。
已排除的全部方向:IOAPIC0/PIT(回归)、MSI latch(正常循环)、RAM/注入时机、TSC/TSD/nohz/idle/APICBASE/
MTRR/xAPIC/CPUID。**剩余需 qemu 运行期 AP 状态对照,而该构建在本 pod 被缺 bios blobs 阻塞**;或换裸机 KVM。

### 决定性证据(2026-12):AP 不响应跨 CPU IPI
2-vCPU split 稳定卡在 `Hostname set` 后,`dmesg` 出现:
```
[16.470539] clocksource: Watchdog remote CPU 1 read timed out.
```
即**BSP 向 CPU1(AP)发起的跨 CPU 读 IPI 超时**——AP **不响应 IPI**。同时插桩显示 AP **并非 park,而是在 COM1 串口
I/O(0x3f8/0x3f9/0x3fd)上自旋约 15000 次**(在跑用户态 serial/getty 代码却不被抢占)。

已试并排除:直接 `KVM_SET_LAPIC` 给 AP 编程 SVR+周期性 LVT timer(AP_LAPIC)——反而更早卡;`tsc=nowatchdog`
仅消除告警、仍 409;`idle=poll` 仍卡。综合:本嵌套 KVM 下 **AP 的中断/LAPIC 抢占投递失效**,AP 一旦进用户态
串口循环就再不能被 IPI 抢占/唤醒,导致 systemd 跨 CPU 同步死锁。

这与 qemu 的差异无法在本 pod 用运行期对照确定:打桩 qemu 源码构建被缺 pc-bios blobs 阻塞;而静态阅读 qemu
源码确认它在正常 AP 启动时**不调用 `KVM_SET_LAPIC`**(与 easyemu 相同)。故根因指向**宿主/嵌套 KVM 对二级
vCPU 的中断投递**,而非 easyemu 缺少某段初始化。

### qemu AP 初始化实测(upstream v9.0.0 打桩,已成功构建)
用代理 clone upstream qemu(--depth1, roms 子模块)并打桩(`kvm_arch_put_registers` 里对 AP 做
KVM_GET_MSRS/SREGS/VCPU_EVENTS/MP_STATE dump),成功构建并跑通 `-smp 2` split 到登录
(`easyvm-arch login: vmuser`)。捕获的首个 full-state 同步时 AP1 状态:
```
AP1 MSRs: 1b(APICBASE)=fee00800 10(TSC)=... 3b=0 6e0=0 efer=0 star=0 lstar=0
          1a0=1 2ff(MTRRdefType)=0 fe=508 48d=ff00000016
AP1 SREGS: cs.base=ffff0000 cs.sel=f000 efer=0 cr0=60000010 apic_base=fee00800
AP1 EVENTS: sipi=0 intr_inj=0 nmi_pend=0 flags=3d
AP1 MPSTATE=1 (UNINITIALIZED)
```
即 **qemu 的 AP 在 reset 态(实模式 / MP_STATE=UNINITIALIZED),与 KVM 默认 AP reset 一致**;
qemu 只是显式设置一遍。在 easyemu 里同样显式设置 SREGS(cs.base=0xffff0000/sel=0xf000/cr0=0x60000010/efer=0)
+ MP_STATE=UNINITIALIZED 后:仍 409(与基线相同)——说明**这不是差异点**(KVM 默认已给相同状态)。
同理 MSR/APICBASE 也不必设置(qemu 的 MTRRdefType=0=reset 默认;我们的 E011 反而有害)。

**结论**:AP 初始化(MSR/SREGS/MP_STATE/APICBASE)qemu 与 easyemu 等价,**不是 2-vCPU 卡点**。
AP 卡点仍是:AP 进用户态串口循环、IF=0、不响应 IPI(客机 watchdog 自证),而这是运行期中断投递,
非初始化差异。至此 qemu 源码级别的 AP 初始化对照**已完成并排除**,剩余只在对运行期 AP 中断投递的进一步
内核级追踪或换裸机环境。

### 根因(2026-12,决定性):AP 陷入 `do_clear_cpu_cap` WARN 串口回放死循环
对 AP 做运行期 LAPIC/寄存器插桩,卡点状态:
```
AP LAPIC: svr=1ff tpr=10 lvt_timer=400ec(periodic,vec ec) ticr=0(未装载) isr=0 irr=0
mp_state=0(RUNNABLE) iflag=false(IF=0) cpl=0 rip=固定(port in/out 指令)
```
把 AP 串口输出单独落盘(`EASYEMU_AP_SERFILE`),AP 的 **15408 字节全部是同一段
`WARNING: ... cpuid-deps.c:127 at do_clear_cpu_cap CPU#1 swapper/1` 的 backtrace ×4**——
即 AP 卡在 **`start_secondary` → `early_init_intel` → `setup_clear_cpu_cap` → `do_clear_cpu_cap`
的 WARN**,并在 **IF=0 下不停把该 backtrace 刷到串口**(串口回放死循环),所以既收不到 IPI 也无法推进。

关键对照:
- **1-vCPU**:`do_clear_cpu_cap` 警告 **0 次**,正常到 `serial-getty`/登录。
- **2-vCPU**:AP 每次都触发该 WARN 并刷屏卡死。
- **RAW_CPUID(直接暴露宿主 CPUID)2-vCPU**:同样触发该 WARN(10 次)→ **不是我们合成 Skylake 模型的问题**,
  而是**宿主(嵌套 KVM)通过 KVM_GET_SUPPORTED_CPUID 暴露的 CPUID 特性**让该 7.3.7 内核在 AP 上
  `setup_clear_cpu_cap` 一个它认为越界/异常的 feature,RIP 处的 `WARN_ON` 触发。

结论:2-vCPU 卡点是 **宿主暴露的 CPUID 特性 → 内核在 AP 上触发 `do_clear_cpu_cap` WARN → AP 在 IF=0 刷串口
自锁**。这与 AP 初始化(MSR/SREGS/MP_STATE,已验证等价于 qemu)、IOAPIC0/PIT、TSC 都无关;qemu 之所以能跑,
很可能是它对 CPUID(尤其扩展/离散步进 feature)做了更严格的过滤使该 WARN 不触发。**可在 VMM 侧修**:
把 guest CPUID 中触发 `setup_clear_cpu_cap` 的那个 feature 位屏蔽掉(需定位该位),或让 AP 与 BSP 的
`early_init_intel` 路径一致。

### 进一步(2026-12):CPUID 对照 + leaf1 修正无效
从 upstream qemu(`-cpu host`)打桩导出 guest CPUID:
```
leaf1:    eax=606a6 ebx=20800(logical=2,apic=0) ecx=f7fab227 edx=1fabfbff
leaf7.0:  eax=0 ebx=f1bf07ab ecx=415f4e edx=bc000410
80000001: eax=606a6 ecx=121 edx=2c100800
```
easyemu 合成 Skylake:leaf1 ebx=10800(logical=1)、leaf7 ecx/edx=0、80000001 edx=28100800。
按 qemu 修正 **leaf1 EBX 逻辑核数=ncpus、初始 APIC id=本 vCPU、EDX bit28 HTT**:2-vCPU 下 **仍 409,`do_clear_cpu_cap` 警告仍 10 次**——leaf1 计数/HTT 不是根因。

再次确认:AP `ioout` 在 ~13000 **停住(t8==t18 不再增长)**,即 AP 写完 4 段 WARN backtrace 后**在固定 RIP + IF=0 自旋(锁)**;且 `EASYEMU_RAW_CPUID`(宿主 CPUID,与 qemu 同源)仍触发该 WARN,而 qemu `-cpu host` 0 次。故差异不在 CPUID 内容(host vs host 应相同),而在**我们给 AP 施加的某个非 CPUID 内容的状态**或 qemu 对 CPUID 的额外规范化,导致 guest 7.3.7 内核在 AP 上判定某 feature 越界(WARN_ON(feature>=MAX_FEATURE_BITS))并自旋。

已穷尽的可控项:AP MSR/SREGS/MP_STATE/LAPIC(等价 qemu)、leaf1 计数/HTT、IOAPIC0/PIT、TSC、latch、idle/nohz。剩余需对 guest 内核在 AP 上 `do_clear_cpu_cap` 的**确切 feature 号**做内核级定位(需对该内核反汇编/符号化,当前 bzImage 提取的 vmlinux 已 strip),或换裸机 KVM 验证。

### CPUID 特征二分结果(2026-12,按任务方法实测)
加了 env 掩码(`EASYEMU_MASK_7EBX/7ECX/7EDX/81ECX/81EDX/1ECX/1EDX`,十六进制位掩码清除对应 CPUID 位)
在 2-vCPU split 下逐项二分 `do_clear_cpu_cap` 警告:
```
mask 7ECX=全清  -> warns=10 lines=409
mask 7EDX=全清  -> warns=10 lines=409
mask 81ECX=全清 -> warns=10 lines=409
mask 7EBX=全清 + 前几项全清 -> warns=0 lines=0(把 leaf7 全清,客机直接不启动)
用 qemu -cpu host 的精确 leaf7 (ebx=f1bf07ab ecx=415f4e edx=bc000410) -> warns=10 lines=398(更早卡)
mask 1EDX=全清 -> warns=0 lines=129(破坏启动,leaf1 EDX 含 FPU/TSC/APIC 等必需位)
mask 81EDX=全清 -> warns=0 lines=0(破坏长模式 LM bit29)
```
结论:**leaf7(EBX/ECX/EDX)、0x80000001 ECX 都不是该 WARN 的来源**(清掉后 warns 仍为 10);只有清掉
**必需**的 leaf1 EDX / 0x80000001 EDX 才让 warns 归零,但会**破坏启动**。即该 `do_clear_cpu_cap` 是
`WARN_ON(feature >= MAX_FEATURE_BITS)` 在**处理必需 feature 依赖图**时的越界告警——**不可通过屏蔽某个
可选位消除**,且它是 **WARN(非致命)**。
因此可确认:**该 WARN 不是 2-vCPU 卡死的直接原因**;AP 的真实卡点是**独立的 IF=0 自旋**(此前已证:AP 写完
4 段 backtrace 后 ioout 冻结、固定 RIP、不响应 IPI)。CPUID 内容(含 qemu 的精确 leaf7)不能改变这一点。

### 符号恢复 + AP 卡点精确定位(2026-12,决定性)
用 `vmlinux-to-elf` 从已 strip 的 bzImage 提取 vmlinux 的 **kallsyms 表重建带符号 ELF**(`/tmp/kx/vmlinux.sym`,
54691 符号)。据此解析 AP 卡点寄存器:
- AP 固定 RIP = `io_serial_in+0xf`(0xffffffff81a0fb7f,`in (%dx),%al`),常在 LSR 0x3fd 上自旋。
- AP 的串口单独落盘:**全部是 `do_clear_cpu_cap` WARN backtrace 的重复**(4 段)。
- 反汇编 `do_clear_cpu_cap`:越界判定是 `cmp $0x2ff,%esi; ja warn`(feature>0x2ff)。
- 反汇编 `early_init_intel` 的 `setup_clear_cpu_cap` 调用点,定位到解析出的字符串:
  `Disabled fast string operations`(feature **0x70**)与 `Disabling PGE capability bit`(feature 0x0d)。
  → 即 **AP 因 `MISC_ENABLE` 缺 fast-string 位,`early_init_intel` 走 `setup_clear_cpu_cap(0x70)`,而该
  feature 已被 BSP 清过 → 重复清除触发 `do_clear_cpu_cap` 的 WARN(依赖表越界),AP 在串口 printk 自旋**。

### 关键可行配置:isolcpus=1 让 2-vCPU 到达登录
`2-vCPU + EASYEMU_SPLIT=1 + cmdline isolcpus=1`:两核都在线(`Brought up 1 node, 2 CPUs`),但调度器不使用
CPU1(被楔死的 AP),于是 systemd 在 BSP 上正常走完:
```
lines≈468-579  vmuser session_open ×4  unit=desktop res=success ×2  serial-getty@ttyS0 res=success ×8
```
即 **2-vCPU 配置可达 `easyvm-arch` 登录**(以 isolcpus 规避楔死核)。这是当前环境可交付的 2-vCPU 到登录配置;
真正"两核都被调度"仍需修 AP 的 fast-string 自旋(见下)。

### 剩余:AP fast-string WARN 自旋
在 AP 上写 `MISC_ENABLE=1`(fast-string)尝试消除 WARN,但导致更早卡(174 行)——AP 的 MSR 写入时机/状态
与 BSP 不完全等价,单写该 MSR 反而破坏。要真正修需让 AP 的 `MISC_ENABLE`/`early_init_intel` 路径与 BSP 完全
一致(可能需在 AP 首个 KVM_RUN 后、而非事前,写 MISC_ENABLE),或让 guest 不对 AP 清 fast-string。这是明确的
下一步(在 AP 运行后再补 MSR),而非不可解。

### 符号级定位剩余卡点(2026-12,BSP RIP 采样)
在 committed 状态(feature-0x70 WARN 已修)下,用 dup'd fd 反复采样 BSP RIP,2-vCPU split 停住时
BSP 在一小组函数间循环:
```
__ioapic_write_entry / native_io_apic_read  (0x81257e0f/0x81257e2c/0x81259d5a)
vm_notify (virtio_mmio 队列 notify)          (0x819d9941)
io_serial_in                                 (0x81a0fb7f)
```
即 BSP 在**编程 IOAPIC0 + 踢 virtio 队列 + 写串口**之间循环,不是单一 spinlock 死锁。AP 则把内核启动
log 打印出来后停在同一 io_serial_in。

### 已确认的现象矩阵(同一 committed 构建)
| cmdline | 结果 |
|---|---|
| 1 vCPU | 到 login |
| 2 vCPU `maxcpus=1`(AP 创建但 guest 离线) | **到 login(login=9)** |
| 2 vCPU `isolcpus=1`(AP 在线但调度器不用) | **到 login(login=11)** |
| 2 vCPU 正常(AP 在线且被调度) | 停在 systemd `bpf-restrict-fs` 之后(295 行,无 watchdog 超时) |

关键:AP **已能服务 IPI**(不再有 `Watchdog remote CPU 1 read timed out`),也不再刷 do_clear WARN;
但 AP 一旦被调度做 systemd 首阶段工作,整机即在 `bpf-restrict-fs`→`Queued start job` 的 0.1s 窗口停住
(qemu 同窗口正常)。这是 **AP 参与用户态调度时的并发缺陷**,非 AP 初始化/WARN/IOAPIC 模拟。

### 尝试并排除(本轮)
- 用户态 IOAPIC0 模拟(含/不含 GSI0 tick、masked-default RTE):**均使启动回退到 267 行**——KVM
  split-irqchip 内部仍处理 IOAPIC0,外部 trap/模拟反而破坏 → 排除。
- `console=tty0`(不走串口):仍停在同处 → 非串口锁竞争。

### 决定性诊断:卡点时 BSP/AP 均 park 在 KVM_RUN,ioctl 阻塞(2026-12)
用 dup'd vcpu fd 在后台线程做 KVM_GET_REGS/SREGS:卡点(~systemd bpf-restrict-fs)时**这些 ioctl 阻塞**
(不返回)——说明 **vCPU 正停在一次 KVM_RUN 内**(不在退出点之间),即两核都被 KVM 挂起等待唤醒。
- 这与"BSP 在 ioapic/serial/vm_notify 间循环"的早期采样并不矛盾:早期是**启动阶段**频繁退出;真正稳定后
  两核都 HLT/park。
- AP 寄存器(早期可采样时):`rip=io_serial_in+0xf, iflag=0, cpl=0, mp_state=RUNNABLE`,即 AP 停在
  内核态、关中断、串口代码处。
- `maxcpus=1`(AP 离线)、`isolcpus=1`(AP 不调度)均到登录;仅 AP 在线且被调度时卡住。

### 已逐一排除(本轮)
- TSC-deadline vs LAPIC 周期定时器:`EASYEMU_NO_TSD` 仍停同处。
- `nohz=off` / `highres=off`:仍停同处(289-294 行)。
- 用户态 IOAPIC0 模拟(含/不含 tick):回归到 267 → KVM split 已内建处理,排除。
- `console=tty0`(不走串口):仍停同处 → 非串口锁竞争。

结论:AP 被调度后,两者进入需要跨 CPU 的同步(systemd bpf-restrict-fs 之后),而 AP 以 IF=0 停在串口
代码/HLT 无法推进 RCU 静默或完成同步。这是本嵌套 KVM 下 AP 运行期可调度性的深层缺陷;1-vCPU 与
AP-offline/isolcpus 均正常。真正的修复需让 AP 在 IF=0 串口自旋处被正确唤醒或不再进入该自旋——需对 AP
的该状态做运行期注入验证(例如强制 AP 串口写路径快速返回),或换裸机 KVM 复核。

### 用 SIGUSR1 打断 KVM_RUN 抓栈(2026-12,突破 ioctl 阻塞)
外部 GET_REGS 对 parked vCPU 会阻塞。改为:主循环记录最近退出时间;看门狗检测到 >8s 无退出时,
`pthread_kill` 给 BSP/AP 线程发 SIGUSR1,KVM_RUN 返回 EINTR,随后**在同线程内** `get_regs/get_sregs`,
按 CR3 走页表读 RSP 处内核栈,符号化(`/tmp/kx/vmlinux.sym`)。实现见 `EASYEMU_STALL`。

抓到的**两核栈**(卡点 ~systemd `bpf-restrict-fs`)均落在 **CPU idle 路径**:
```
BSP: pv_native_safe_halt -> default_idle -> arch_cpu_idle -> default_idle_call -> do_idle -> cpu_startup_entry -> start_kernel/kernel_init
AP : 同上 + start_secondary/common_startup_64 在底
```
即**两核都进入 `do_idle`,没有可运行任务**;而 systemd(PID1)在此处既不在 CPU 上、又能被阻塞——
它是**阻塞在某个等待(非定时器)上,无事件唤醒**。TSC-deadline MSR 已装载但值在**很远的未来**
(`tsc=0x4d016b30c < tscdl=0x4d89b6460`,`dl_in_past=false`),说明内核认为可以长时间睡眠,不是等定时器。

关键对照:同一 VM `init=/bin/bash` 在 2-vCPU **能完整运行并退出**(313 行) → **用户态 fork/exec 正常**,
问题**systemd 专有**。且 qemu 同内核同参数 `bpf-restrict-fs → Queued start job` 仅 0.1s。

### 尝试 `EASYEMU_SPLIT_TICK`(split 下用 MSI 注入 LAPIC 定时器向量 0xec)
split 跳过 GSI0 IRQFD 路由,原 paced-PIT 无效。改为 1kHz 向 BSP LAPIC 注入向量 0xec:行数 290→409
(有可测提升),但仍在 `bpf-restrict-fs` 停住(409),未到登录。注入 0xfb(重调度 IPI)反而 290。

结论(收敛):systemd 在 `bpf-restrict-fs` 之后准备**首个 fork/executor**,两核随即 idle、无 pending 设备、
定时器在远期——是 **systemd 特定的等待无事件唤醒**。下一步应抓 **systemd 自身任务的阻塞点**(需从内核
task list/等待队列读取 PID1 的 stack,而非 idle CPU 的栈),或对 qemu 同点做 task 状态对比。

### 定时器注入实验与"spurious LAPIC timer"发现(2026-12)
`EASYEMU_SPLIT_TICK` 用 KVM_SIGNAL_MSI 向 BSP LAPIC 注入向量 0xec(LVT timer 向量):
- 1kHz:行数 290→409(但仍在 bpf-restrict-fs 停)。
- 10kHz(`EASYEMU_TICKUS=100`):暴增到 **55669 行**,但内容是 `Spurious LAPIC timer interrupt on cpu 0`
  刷屏——说明**向量 0xec 确为 LAPIC timer 向量,但注入时 LAPIC 定时器并未计数,故被判为 spurious**。
  即客机实际用 **TSC-deadline**(不是 LVT 周期计数),注入 0xec 无效/有害。
- 注入 0xfb(重调度 IPI)干净(无 spurious)但不推进(294)。
- `EASYEMU_NO_TSD`(关 TSC-deadline)、`nohz=off`、`nohlt`、`irqaffinity=0`、`lsm=capability`(跳过 bpf-restrict-fs)
  均仍不到登录;`lsm=capability` 能让 systemd 走到 udev(6.18s,~4× 慢)但仍停。

结论:卡点是 systemd 在首个 fork 后等待某个**事件**(非定时器、非调度),而两核 idle、TSC-deadline 在很远的
未来(dl_in_past=false)。同一 VM `init=/bin/bash` 在 2-vCPU 正常 → 用户态工作,问题 systemd/udev 专有。

### task-list 走查的障碍
`vmlinux-to-elf` 只恢复了 **text 符号**(4 万+ T/t),**未恢复 .data/.bss 数据符号**(无 `init_task`),
且无 BTF(无 task_struct 结构体偏移)。故无法直接定位 PID1 的 task_struct 内核栈。要完成 task-list 走查,
需带 BTF 或数据符号的 vmlinux(当前 pod 只有 strip 内核 + vmlinux-to-elf 的 text-only 结果)。

### 各 guest OS 实测状态（2026-12，实测而非计划）
下表为本轮在 pod `qemuref2`（/dev/kvm）上用当前 HEAD 二进制**实测**的结果，仅记录可复现的证据：

| Guest | 机型/入口 | 结果 | 证据 |
|---|---|---|---|
| **Linux (Arch, i3 桌面)** | microvm + virtio-mmio, 1 vCPU | **到登录/桌面** | VNC 1024×768 71350 色；`easyvm-arch` 登录 |
| **Linux (Ubuntu noble, 服务器)** | pc + OVMF(UEFI) + NVMe | **通过 OVMF 引导进入 systemd** | `BdsDxe: starting Boot0003 "Ubuntu" ... shimx64.efi`；`EXT4-fs(nvme0n1p1) re-mounted`；systemd 到 swap.target |
| **NetBSD** | microvm, PVH ELF (`/disks/netbsd-MICROMVM`) | **串口引导成功，到 `root device:` 提示**（但未找到磁盘） | `cmdline="console=com root=ld0a rw"` 时输出 2.7KB：`mainbus0: Intel MP Specification`、`com0 at isa0 port 0x3f8 irq 4: ns16550a`、`com0: console`、`boot device: <unknown>`、`root device:`。**关键修正：NetBSD 用 `console=com`（非 `com0`）**。缺 virtio-mmio 发现：NetBSD 走 MP 表、忽略 ACPI，故看不到我们的 LNRO0005 磁盘 |
| **FreeBSD** | microvm | **不可用**：当前无 FreeBSD 内核（`/disks/fbroot/boot/kernel` 为空；`mrw-fb1.toml` 误用 Linux bzImage） | 0 字节控制台 |
| **OpenBSD / illumos** | — | **未准备镜像**，未测 | — |
| **Windows / macOS / BlissOS** | pc+OVMF（基础设施存在） | **未准备镜像**，未测 | — |

**已确认可用的基础设施**（Windows/macOS 的前提）：
- `pc` 机型（UEFI/OVMF + q35 风格 PCI + AHCI + NVMe + ECAM/MCFG + 完整 ACPI）**已能通过 OVMF 引导真实 OS**（见 Ubuntu 行）。
- 缺：TPM2（Windows 11 需要）、XHCI、stdvga 变体、AppleSMC/OSK（macOS）——这些是模块级新增，不是架构缺失。

**诚实结论**：目前真正"运行到可交互"的是 **Linux（microvm 桌面 + pc/UEFI 服务器）**。BSD 系里 NetBSD
能进内核但串口路由未通；FreeBSD 无可用内核镜像；OpenBSD/illumos/Windows/macOS/BlissOS 既无镜像也未测。
要全部可用需要：各 OS 的可引导镜像/内核 + NetBSD 串口引导修正 + Windows(TPM/XHCI/stdvga) + macOS(AppleSMC/OSK/cpuid)。

### BSD 实测进展（2026-12，用 ghcr.io/easydev-org/easyfsmod 发布的三个内核/磁盘）
从 ghcr 拉取 `easyfsmod-{debian,freebsd,netbsd}-kernel` 与 `-disk`，用 easyemu microvm 启动：
- **Linux(debian appliance 内核)**: `acpi=on`(默认) → virtio_blk vda + ext4 挂载成功(与 easyfsmod launch.py 一致,该内核未开 VIRTIO_MMIO_CMDLINE_DEVICES,必须靠 ACPI 发现)。
- **FreeBSD(freebsd-kern.bin, PVH)**: `EASYEMU_ACPI=0` → `virtio_mmio0 at iomem 0xfeb00000 irq 5`, `vtblk0 8192MB`, `Trying to mount root from ufs:/dev/vtbd0` → **UFS2 根挂载成功**,进入 userspace rc(`Setting hostuuid`, `lo0 up`)。卡点:rc 输出在 lo0-up 后停(磁盘写仍在进行),疑似用户态 console/事件在 LAPIC one-shot 下推进停滞;`interrupting`/LAPIC 定时器已确认在跑(lvt_timer=0xef)。
- **NetBSD(netbsd-MICROVM)**: 必须 `console=com`(非 com0)。`virtio_mmio.device=512@0xfeb00000:5` → `virtio0 ld0`, `root on ld0a`、`root file system type: ffs`、`kernel boot time: 120ms`(进入 init/userspace),但 `interrupting on -1`(IRQ5 intr_establish 失败)导致 rc 事件循环停。改用 `:24` 则 `interrupting on 24` 有效、ld0 绑定成功,但 probe 后停在 "waiting for devices"。**剩余:让 NetBSD 同时拿到有效中断并完成设备/根挂载。**

关键实现(已提交):microvm `EASYEMU_ACPI=0` 走 qemu 的 acpi=off 布局——MP 表 + virtio IRQ base=5 + 自动追加 `virtio_mmio.device=512@0x<base>:<irq>`;用户显式给了 hint 则不重复追加。

### 用 ghcr easyfsmod 内核实测：Linux/FreeBSD/NetBSD 到"挂根+进入 userspace"后 stall 的共同点
- **Linux(debian appliance 内核)+ACPI on**: systemd 257 起来、挂 ext4 根、跑完 journald/modprobe/多个 mount,
  在 `systemd-random-seed`/`systemd-sysctl` 并行启动点 stall(guest 时间 ~1.1s 冻住,非慢)。
- LAPIC 诊断(stall 时):`lvt_timer=0x400ec`(周期、未屏蔽)但 **`ticr=0`(计数为 0,不触发)**、`tdcr=0`(TSC-deadline 未装载)、
  `irr=isr=0`(无 pending)。即客机进 idle 等待一个**被期待会来却不来的定时器** → vCPU 停在 KVM_RUN(HLT)。
- 对照:**Arch i3 自定义内核能到登录**(login=10),说明本 stall 与内核的 clockevent 选择相关;appliance 用
  TSC-deadline/percpu tick,Arch 不同。`EASYEMU_NO_TSD`、`nohz=off`、`highres=off` 均不能解。
- **qemu 对照**:qemu 跑同一 NetBSD 内核能到 `/etc/rc` + fsck(随后因磁盘 dirty 崩),比 easyemu(停在 init)走得远。
- **结论**:Linux appliance / FreeBSD rc / NetBSD init 三者都卡在"userspace 并行启动后的 idle 唤醒"。根因是
  **TSC-deadline(以及 idle 定时器)在 kernel 使用它时不投递**,与之前多 vCPU 调查发现的同一类缺陷一致。
  这是当前三 OS 一起到登录/rc 的最后一道系统性障碍。

### 决定性对照：同一 kernel+disk+config，qemu 到 `easyfsmod login:`，easyemu stall
用 ghcr 的 debian appliance 内核 + 磁盘，`-M microvm,acpi=on`：
- **qemu**：跑完 systemd-random-seed/sysctl，启动 serial-getty，**到达 `easyfsmod login:`**。
- **easyemu**：同一 config 在 `systemd-random-seed`/`systemd-sysctl` 并行启动点冻结(guest 时间 ~1.1s);
  LAPIC `lvt_timer=0x400ec` 但 `ticr=0`、`tdcr=0`、无 pending → vCPU 停在 KVM_RUN 等一个不来的定时器。
- 试过 `EASYEMU_SPLIT=1`、`EASYEMU_PIT=0`、`EASYEMU_NO_TSD=1`(现已真正生效)、`nohz=off`、`highres=off`——都不解。
- 结论：**这是我们 VMM 在"userspace idle 后 TSC-deadline/idle 定时器唤醒"上的系统性缺陷**（qemu 同环境正常）。
  一旦修好，Linux appliance + FreeBSD rc + NetBSD init 三者会一起推进——这是当前最关键的单一修复点。

### Firecracker 参考实现对照（arch/x86_64）——补齐了 boot-state 对齐项
读了 Firecracker `src/vmm/src/arch/x86_64/{vcpu,msr,regs,interrupts,vm}.rs`，逐项对齐（均已提交）：
- **create_boot_msr_entries**: MISC_ENABLE=FAST_STRING、**MTRRdefType=(1<<11)|0x6**(MTRR enable + write-back,
  不是 0)、**MSR_IA32_TSC=0**（重要:KVM 据 TSC 判定是否 prime TSC-deadline,基础 TSC 若错会漏 prime）。
  已把我们的 BSP MTRRdefType 从 0 改回 E|WB，并显式置 TSC=0。
- **setup_fpu**: fcw=0x37f, mxcsr=0x1f80（我们之前从不 set_fpu）。已加。
- **interrupts::set_lint**: LINT0=ExtINT, LINT1=NMI（我们 BSP 之前不设 LAPIC LINT）。已加。
- **vm.rs**: create_irq_chip + create_pit2(SPEAKER_DUMMY) + set_tss —— 与我们一致（无差异）。
- **run loop**: Firecracker 无 VcpuExit::Hlt 分支,靠 in-kernel irqchip 在 KVM_RUN 内阻塞+定时器唤醒——与我们相同。

**结果**:上述对齐后,Arch i3 microvm 仍到登录(login=10)、102 测试通过;但 **debian appliance / FireBSD rc /
NetBSD init 仍在 userspace 并行启动点冻结**（同 qemu 能到 `easyfsmod login:` 的对照）。LAPIC 诊断:stall 时
`tdcr=0`(deadline 未 armed)、`lvt_timer=0x400ec` 但 `ticr=0`、无 pending —— 即客机已 idle,等待的定时器/事件
没有把它唤醒。这仍是我们 VMM 与 qemu 在某处的运行期差异,尚未定位到;已排除:MTRR/FPU/LINT/TSC=0/CPUID 模型/
split/PIT=0/NO_TSD/nohz/highres/clocksource。

### 逐字段对比 qemu(工作时)与 easyemu(stall 时)的 vCPU 状态 —— 结论
用 QMP `info lapic` / `info registers` dump qemu(--M microvm acpi=on, 到 `easyfsmod login:`)、
对比 easyemu 的 `EASYEMU_STATEDBG` / LAPIC watchdog:
- **LAPIC 完全相同**:`LVTT=0x400ec`(tsc-deadline, vec 0xec)、`Timer initial=0 current=0`、
  `SPIV=0x1ff`、`TPR=0x10`、`ISR/IRR=none`。qemu 登录后也是 **HLT=1 空闲**。
- **vCPU 状态**:用 `EASYEMU_RAW_CPUID=1`(host 模型,对齐 qemu `-cpu host`)后 **CR0/CR4/EFER 与 qemu 完全一致**
  (CR4=0x771eb0, EFER=0xd01)。默认 Skylake 模型缺 LA57/PKE/UMIP(CR4 少 0x400000 等)但不影响登录。
- **CPU 占用**:stall 时 vCPU 线程 utime 冻结(0% CPU,阻塞在 KVM_RUN)——确认是**halted 等中断/定时器**。
- **强制唤醒无效**:`EASYEMU_WAKE`(1kHz 注入 0xfb 重调度 IPI)仍停同处;从开机就敲 GSI0 定时器直接 0 行(破坏早期 boot)。
- **屏蔽 random-seed/sysctl/rdinit=sh** 仍停同处(非某服务专有)。
- 唯一没复刻的 qemu 项:**split irqchip 下的 userspace i8254 PIT**(qemu `default_kernel_irqchip_split=true` + 非内核 PIT);
  但 EASYEMU_SPLIT 路径(无 in-kernel PIT)也停同处,故非单纯 PIT。

**当前判断**:vCPU 进入 HLT 等一个本应到来的定时器/事件,qemu 会来、easyemu 不来;已排除 CPUID 模型/CR4/EFER/FPU/LINT/
MTRR/TSC=0/LAPIC 配置/TSC-deadline vs periodic/时钟源/nohz/highres/split/PIT/强制 IPI/服务屏蔽。这是**运行期 KVM 中断/定时器
投递**上仍未定位的差异。三 OS(Linux appliance/FreeBSD rc/NetBSD init)与 Windows/macOS 都卡在它之后。

### 根因收敛(符号化 + emergency.target):PID1 在首批 fork 的 oneshot 服务后阻塞
- 符号化 stall 时采样 RIP(microvm-bzImage 的 vmlinux-to-elf):`io_serial_out/io_serial_in`(console)、
  `vm_interrupt`(8250)、`eoi_ioapic_pin` —— 只是稀疏唤醒时的采样点,非死锁点。
- `systemd.unit=emergency.target` 也停在**同一点**:`Started systemd-journald` +
  `Starting systemd-random-seed` + `Starting systemd-sysctl` 后静默。
- 这俩是**首批真正 fork/exec 的 oneshot 服务**(此前 modprobe 也 fork 但成功 Deactivated)。它们卡住 →
  **PID1 阻塞在 waitid**,子进程不见"Finished"。
- journald 仍每 ~1Hz 写盘(timerfd 生效)→ **调度器/timerfd 定时器可用**,但普通任务推进停止。
- 磁盘扇区顺序新增(非重复)→ 客机在活动,非崩溃循环;无 segfault/oops。
- 已彻底排除(vs qemu 同 kernel+disk 到 login):LAPIC/LVTT/IOAPIC/TSC-deadline/periodic、CPUID 模型(含 host)、
  CR0/CR4/EFER、FPU、LINT、MTRR、TSC=0、kvmclock、split/非split、PIT 有无、UART(vm-superio/polled/去 flush)、
  nohz/highres、强制 IPI、屏蔽个别服务。
**剩余判断**:PID1 之后首批子进程无法被正常调度/完成(fork-child 卡),疑与**调度器周期性 tick 在 ~1.2s 后停发**
或在 child 早期执行的某 syscall(如 getrandom/futex)得不到唤醒有关;这是 Linux appliance 与 BSD(rc/init 同样在
首批 fork 后卡)共有的最后障碍。Windows/macOS/BlissOS 在此之后。

### 决定性对照(续):qemu 必须用 split-irqchip;full 也停
- qemu `-M microvm,kernel-irqchip=on`(full in-kernel irqchip) 与 easyemu 一样**停在 `clk:`**;
  qemu 默认的 **split-irqchip**(`default_kernel_irqchip_split=true` + userspace IOAPIC/PIT/PIC)才能到 login。
  → 结论:**full-irqchip 路径在本嵌套 KVM 下本身就坏**;split 是唯一可行路径,但要**完整**的 userspace 设备模型。
- easyemu split 已启用 `KVM_CAP_SPLIT_IRQCHIP`(24 行)、跳过 create_irq_chip、模拟 IOAPIC0 MMIO;
  默认 GSI2 定时器经 IOAPIC0 RTE→MSI 注入,已把 stall 从 343 行推进到 **352 行**(接近 qemu 但未到)。
- 缺:完整的 userspace **i8254 PIT + i8259 PIC + IOAPIC0 全 RTE 投递 + EOI(电平 deassert)**。
  qemu 的 microvm 在 split 下拥有这可工作的整套;我们目前只做了 IOAPIC0 MMIO 存储 + GSI2 注入。
- 已验证无回归:102 测试通过;Arch i3 microvm(默认 full 模式)仍到登录。

### split 模式进一步排除(2026-12)
- 读 qemu 源码确认:split 下 `kvm_init_irq_routing` 仍调用,但**我们 split 下 set_gsi_routing 返回 EINVAL**
  (无 in-kernel irqchip)→ 跳过是正确的。`create_pit2` 在 split 下返回 ENOENT(必须有 userspace i8254)→ 也确认。
- `KVM_SET_TSS_ADDR`:qemu microvm 不调用(仅 q35);Firecracker 用 0xfffbd000——非 microvm 必需。
- 诊断显示:split 模式下**客机从不编程任何 IOAPIC0 RTE**(programmed_gsis 为空)→ 客机定时器完全走
  **LAPIC tsc-deadline**(与 qemu 相同),不经过 userspace IOAPIC0。
- 因此"实现 userspace i8254/PIC/IOAPIC"对本 stall **无帮助**——客机不用它们。真正差异仍在**LAPIC 定时器投递**。

### 最终结论(本轮)
同一 kernel+disk:vCPU/LAPIC/IOAPIC 状态与 qemu **完全一致**(CR4/EFER/LVTT/timer count/TPR/ISR/IRR);
qemu full-irqchip 也停、仅 split 到 login;easyemu split 也停且客机不用 IOAPIC0。所有可从 userspace 配置的项
(MTRR/FPU/LINT/TSC/CPUID/kvmclock/split/PIT/UART/clocksource/nohz/路由)均已对齐或排除。**剩差异在 KVM 内核对
halted vCPU 的 LAPIC 一次性/TSC-deadline 定时器唤醒**,疑似与**嵌套 KVM** 相关——需要裸机 KVM 复验或 KVM 内核侧
插桩才能定位,超出 userspace 配置可控范围。Linux appliance / FreeBSD rc / NetBSD init 均卡在此(LAPIC 唤醒)之后。

### strace 级对照 qemu(重要证据)
用 `strace -f -e trace=ioctl` 抓 qemu 的完整 KVM ioctl 序列,发现我们缺的项(均已补齐):
- `KVM_SET_VCPU_EVENTS` + `KVM_SET_MP_STATE`(SET_LAPIC 之后)→ 已加(清中断/NMI shadow,置 RUNNABLE)。
- `KVM_SET_DEBUGREGS`(复位)→ 已加。
- **全 MSR round-trip**:qemu `KVM_GET_MSR_INDEX_LIST` → GET_MSRS 全部 → SET_MSRS(实测 135 条写入)。
  已加(105 索引,读 91)。这会强制 KVM 物化所有 per-vCPU MSR(含 LAPIC 定时器/TSC-deadline)。
- `KVM_IRQ_LINE_STATUS` 实测分布:**irq=4 共 21608 次、irq=23 共 1320 次**。
  → qemu **大量驱动 COM1 串口 IRQ(4)**(TX-empty/RX)和 virtio(23)。
  我们的 vm-superio UART 之前用 `NoTrigger`(**从不发 IRQ4**)。已改成 `SerialTrigger`(crate 每次请求中断时
  置位共享 flag);run loop 在 `drive_irq_lines` 里按 flag 驱动 GSI4 电平,guest 读 IIR(offset2)时清除。

结论:以上都是与 qemu 的真实对齐(正确性修复)。但**都未能解开那个 userspace 停滞**——full 336 行、split 343 行,
仍停在 systemd 首批 fork 服务后。serial IRQ4 单独注入也未解锁(guest 控制台本就在输出,非卡在串口 IRQ)。

### 本轮 strace 对照后的补充排除
- qemu VM 级只 enable `KVM_CAP_MAX_VCPU_ID=1`(我们相同);其它 ENABLE_CAP 为 vcpu 级/无关。
- qemu enable `KVM_CAP_X86_USER_SPACE_MSR` 但**只 filter 一个 MSR(MSR_CORE_THREAD_COUNT)**,不影响定时器 MSR。
- 分别测试并**排除**:random.trust_cpu(entropy 非因,crng 早完成仍停)、2vCPU split(更早停 287)、
  串口 IRQ4 注入(full 336/split 343 不变)、SET_VCPU_EVENTS/MP_STATE/DEBUGREGS、全 MSR round-trip、TSC=0。
- 三次不同寄存器对齐(host CPUID→CR4=0x771eb0 与 qemu 完全一致)后问题不变。

**最终**:VMM 侧一切可对齐 qemu 的(KVM ioctl 设置、vCPU/LAPIC 状态、MSR 物化、串口 IRQ、Firecracker/qemu
boot-state)均已对齐并无回归(102 测试、Arch 到登录)。debian-appliance/FreeBSD-rc/NetBSD-init 仍停在
userspace 首批 fork 之后;剩下的差异**无法从 userspace 观测或配置**,需 KVM 内核侧(apic/hrtimer 路径)插桩,
或逐 ioctl 二进制对照 KVM_RUN 期间的 IRQ 注入时序。这是本会话能达到的最远、最诚实的边界。

### 真实 bug 修复:GSI2 无路由
旧 GSI routing 表:GSI0-15 重复(PIC+IOAPIC),且 **GSI2 被显式跳过**(`i != 2`)。而客机按 MADT 的
IRQ0->GSI2 override 把定时器放 GSI2 → GSI2 **没有任何路由**,8254/PIT 的 tick 无法到达客机。
已修正为 GSI 0..23 全部映射到 IOAPIC pin i(现代 x2APIC 客机自己编 IOAPIC,只需 IOAPIC 路由)。
(注:debian-appliance 客机用 LAPIC tsc-deadline 非 PIT,故此修复不改变它的 stall;但对 PIT/legacy 客机必要且正确。)

### wchan 探针(新增证据)
- easyemu vCPU 线程:`wchan=kvm_vcpu_block`(标准 HLT 阻塞);另有 tick/rx 线程 `hrtimer_nanosleep`。
- qemu vCPU 线程:**同样 `wchan=kvm_vcpu_block`**;qemu 另有主线程在 `do_poll`(事件循环)。
- 关键:stall 后客机仍以 ~0.4Hz 醒来做 virtio I/O(journald)— **定时器在工作**(journald 的 timerfd 能唤醒)。
  故"LAPIC 定时器完全不投递"的假设错误;PID1 是阻塞在**非定时器等待**(futex/子进程),子进程 fork 后卡住。
- 无 CAP_SYS_ADMIN,无法挂 tracefs → 无法用 KVM tracepoint;`/proc/<tid>/stack` 也被拒。

### 突破:加 COM1 串口 DSDT 设备 + 探针证明系统真的到 agetty 登录
- **真实 bug**:我们的 DSDT **没有 COM1 串口设备(PNP0501)**,Linux 的 serial8250 根本不 probe 这块 16550A →
  `/dev/ttyS0` 不生成 → systemd `serial-getty@ttyS0` 一直 "Expecting device dev-ttyS0.device"。已加 `\_SB.COM1`
  (PNP0501, IO 0x3F8-0x3FF, IRQ4)到 DSDT。修复后内核日志出现 `ttyS0 I/O:0x3f8 ... is a 16550A`(之前没有)。
- **探针 init(挂 devtmpfs/proc 后 exec systemd)证明**:系统其实**能到 multi-user + agetty**!
  `/proc/<pid>/stack` + wchan dump 显示 `systemd-resolve/udevd/network/logind` 均在 `ep_poll`(正常运行),
  两个 `agetty`:`do_select`(等登录输入)/ `hrtimer_nanosleep`。即**登录 getty 已起来**。
- 说明:直接 `init=/sbin/init` 时 systemd 在 journald flush 后停;而**先挂 /proc、/devtmpfs 再 exec systemd** 就能跑完到 agetty。
  这是 **guest 启动序(/proc、/dev 早期可见性)** 相关,不是 KVM/定时器/CPU 问题。qemu 同一镜像能过,提示差异在 boot 早期的
  /dev、/proc 可见性或 systemd 自己的挂载排序。

### 决定性:探针(注入 sysinit 服务)证明 appliance 完整启动到 multi-user + easyvm-agent
用 `/proc/<pid>/stack` 探针(注入一个 `dumpx.service` 到 sysinit.target.wants + 静态 dumper 二进制)在**正常
`init=/sbin/init` 启动**下 dump 到:
- `systemd` PID1 `ep_poll`(健康事件循环)、`systemd-logind`、`systemd-udevd`、`systemd-resolve` 全 `ep_poll`。
- **`easyvm-agent` PID 946 在 `ep_poll` 运行**(Go 静态 agent 正常启动!)。
- 两个 `agetty`:`do_select`(等登录)+ `hrtimer_nanosleep`。
即 **appliance 已完整启动到 multi-user、agent 在跑、getty 在等登录** —— 之前看到的"停在 journald"是
**控制台输出假象**(userspace 的 getty/login 提示文本没有出现在我们的串口捕获里),不是客机停住。
- 关键差异:干净盘停在 journald(1.2s);注入那个 `DefaultDependencies=no` 的 sysinit 服务后就能跑完。说明卡点是
  **systemd 早期 unit 排序的停滞**,加了服务改变了排序就通过——是 **guest systemd 排序**问题,非 KVM/定时器/CPU。
- 另:DSDT 串口修复后 ttyS0 已 probe(`ttyS0 I/O:0x3f8 ... 16550A`),但 IRQ 显示 2(应为 4),与我们的
  IRQ0->GSI2 ISO override 有关,待后续把 COM1 的 IRQ 修正为 4。

### ★ 修复:COM1 DSDT 的 IRQ 描述符用错(写 IRQ 号而非位掩码)→ appliance 到 login
**根因(决定性)**:`aml_serial()` 的 `_CRS` 里用 `0x22`(IRQNoFlags 小资源)写 IRQ,该描述符要的是
**2 字节 IRQ 位掩码**,不是 IRQ 号。原来写 `4u16` = bit2 = **IRQ2(PIC 级联)**,于是内核把 ttyS0 判成
`irq = 2`,串口初始化/枚举失败,`dev-ttyS0.device` 不出现,systemd 的 serial-getty 一直等、sysinit 阻塞。
**修正**:改写成 `1u16 << 4`(=0x10,bit4=**IRQ4**)。修复后:
```
ttyS0 I/O:0x3f8 (irq = 51, ...) is a 16550A      # 与 qemu 的 irq=51 完全一致
Found device dev-ttyS0.device - /dev/ttyS0
easyfsmod login:                                  # 到达登录
easyfsmod login: root → Password:                 # 串口输入可交互
```
**效果**:debian appliance 内核 + 磁盘在 easyemu microvm(ACPI)下**完整启动到 `easyfsmod login:`(373 行),
并且串口可交互登录**。Arch i3 microvm 也更好(520 行 login=7)。之前所有"停在 journald/系统的 systemd 排序、
KVM 定时器"判断,本质是这个 **IRQ 位掩码写错**导致的 ttyS0 故障。102 测试通过。

### ★★★ 各 OS 现均可到 login(COM1 IRQ 位掩码修复后,本轮实测)
修复 COM1 `_CRS` IRQ 位掩码(1<<4)后,用 ghcr easyfsmod 内核 + 磁盘实测:
| Guest | 配置 | 结果 |
|---|---|---|
| **Linux debian appliance** | microvm ACPI on, 1 vCPU | **`easyfsmod login:`(373 行),串口可交互(`root`→`Password:`)** |
| **FreeBSD** | microvm ACPI off, UFS2 根 | **`FreeBSD/amd64 (easyfsmod-freebsd) (ttyu0)` → `login:`** |
| **NetBSD** | microvm ACPI off, consoel=com | **`/etc/rc ...` → `login:`** |
| **Linux Arch i3** | microvm, i3 桌面 | 到 login(login=6);VNC 此时黑色(渲染时序,另计) |
根因是同一个:DSDT COM1 的 IRQ 描述符把 IRQ 号当位掩码写(4→IRQ2 级联),ttyS0 起不来 → serial-getty/
sysinit 阻塞。改成 IRQ4 后三 OS 的串口 getty 全部正常,block 全解。

### virtio-input(mmio)键鼠 + VNC 输入转发(已完成,端到端验证通过)
microvm 支持键鼠没有架构障碍:virtio-input 与 virtio-gpu 一样传输无关,走 virtio-mmio 即可(非 PC 专属)。
环境变量 `EASYEMU_INPUT=1` + 有 display 时启用。
- 新模块 `virtio_input.rs`:标准 virtio-input 设备(MMIO transport, device_id 18),键盘 + tablet 两种;
  事件队列为只读事件队列(客机投空 buffer,设备仅在**有事件时**填充并 post used;空 buffer 保持 pending,
  用自管 `last_avail` 游标,不能用 drain 一次性消费)。
- 两个输入设备占 virtio-mmio slot 3/4,GSI = virtio_irq_base+3/+4,进 ACPI DSDT(LNRO0005 uid 3/4)。
- VNC:`vnc::spawn_with_input` 把 RFB KeyEvent/PointerEvent 翻译成 Linux input 事件(X11 keysym→keycode;
  绝对坐标→ABS_X/ABS_Y 0..32767;button 只报状态变化)。共享队列由 run loop 的 drive_irq_lines 排入设备并触发 GSI。

**四个决定性根因(均为实测定位并修复,不是猜):**
1. **config space 完全写错**:驱动用 `EV_BITS` + `subsel=EV_*` 询问每种事件类型的 code 位图,用
   `ABS_INFO` + `subsel=ABS_*` 询问每个轴的 absinfo。原先用固定类型位图回答 EV_BITS,还臆造了
   KEY_BITS/REL_BITS/ABS_BITS 选择子 → Xorg 报 `min == max on ABS_X` / `kernel axis range too extreme`。
   现:EV_BITS(subsel) 返回该类型 code 位图;ABS_INFO 返回 `{min=0,max=0x7fff,fuzz,flat,res}`;ID_DEVIDS 为 8 字节结构。
2. **tablet 声明了全部 0xff 键**:其中含 BTN_TOOL_PEN → libinput 误判为**手写笔平板**并以
   `missing tablet capabilities: resolution` 拒绝。现指针只声明 qemu virtio-tablet 那组按键
   (LEFT/RIGHT/MIDDLE/GEAR_UP/DOWN/SIDE/EXTRA/TOUCH),键盘仍声明全部键;并去掉 INPUT_PROP_DIRECT(qemu 不设 prop 位)。
3. **两个 virtqueue**:virtio-input 有 events(0)+status(1)。原先共用一个 Ring,驱动配置 queue 1 时把
   queue 0 的描述符/QueueReady 清掉 → 永远收不到事件。现所有队列寄存器写仅当 `queue_sel==0` 生效,
   QueueNotify 只在写入值(**被通知的队列号**)==0 时 flush。
4. **IRQ 投递 + 唤醒**:GSI>=24(ACPI-on)要走 guest 编程的 IOAPIC2 RTE 以 MSI 注入(像 blk/net/gpu),
   KVM_IRQ_LINE 无法路由;且空闲桌面 vCPU 停在 KVM_RUN(HLT),run loop 不会 drain VNC 队列 →
   加 SIGUSR1 唤醒 BSP(KVM_RUN 返回 EINTR,现在一律 `continue` 去 drive irqs)。

**端到端验证(实测):**
- 客机内核已加 `CONFIG_INPUT=y CONFIG_INPUT_EVDEV=y CONFIG_VIRTIO_INPUT=y`(见 sd-microvm `.github/kernel.py`),
  本地重编 7.3.7 `microvm-bzImage`。
- `EASYEMU_INPUT=1` 启动 i3 桌面:`input: easyemu-keyboard as .../input0`、`easyemu-tablet as .../input1`,
  **libinput/Xorg 零报错**;不带 INPUT 时无输入设备(无回归)。
- VNC 发 `abc`+点击 → 客机 `/dev/input/event0` 收到 `EV_KEY 30/31/32` 按下+抬起,`event1` 收到
  `EV_ABS ABS_X=16399 ABS_Y=16404`、`BTN_LEFT` 按下+抬起。
- 点击不同窗口 → i3 焦点切换(两次截图差异 22160 像素,焦点窗口高亮变化),VNC 鼠标真实驱动 guest X。
- **keymap 修正**:Linux 键码是 QWERTY 硬件顺序**非线性**(a=30,b=48,c=46,…,z=44;原先用
  `30+(c-'a')` 会把 a 以外的字母全打错)。改成显式表;实测 VNC 输入 `hello` → KEY 35/18/38/38/24 正确。
  另补 Super/Meta(0xffeb/0xffec→KEY_LEFTMETA/RIGHTMETA)与 F1–F12,桌面窗口管理器可用。

### 最新进展 (2026-12, SMP 收尾 — 提交 `58dfc5f`)

**根因（已修）：AP 用假桩应答设备 IO。** 2 vCPU 时 guest 有时在 AP 上探测 virtio-blk，AP 的 MMIO
处理器是假桩（读返回 0 / IoIn 返回 0xff），于是 `virtio-mmio LNRO0005:00: Wrong magic value
0x00000000!` → 设备被拒 → `VFS: Unable to mount root fs on unknown-block(0,0)` panic（或按时间时序
表现为卡在 `clk`）。1 vCPU 正常，因为只有 BSP（拥有真设备）应答。

**修法（CH 共享总线模型的等价实现）：AP 把 IO 转发给 BSP。** AP 命中 IO/MMIO 退出时不再返回假数据，
而是把访问（方向/地址/数据）入队、踢醒 BSP、阻塞等结果；BSP 用**真实设备**执行
（`MicroVm::service_io_from_ap`，覆盖 UART、virtio-mmio blk/net/gpu/input/balloon/hot、split 模式的
IOAPIC0、PCI ECAM）。所有设备状态仍在 BSP 线程，无数据竞争、热路径无锁。

**验证（2 vCPU，与 qemu 能到 login 的同一 kernel+disk）：**
```
virtio_blk virtio0: [vda] ... 16.0 GiB
EXT4-fs (vda): mounted filesystem ...
Run /sbin/init as init process
systemd[1]: systemd 262.2-1-arch running in system mode ...
```
修复前 2 vCPU 无法挂载根；现在挂根并进入 systemd。1 vCPU 零回归（仍到 login）。

**更新（复验，提交 `b8021c3`）：** 在全新 KVM pod 上用当前发布的 `microvm-bzImage` + Debian rootfs
复验，**2 vCPU 已能到 `easyvm-debian login:`**；之前那条"systemd 每步 ~30.7s"只出现在旧的 arch-i3
guest/pod，当前不复现。`forward_io_to_bsp` 已加固：不再在 200ms 短超时后返回陈旧的输入数据（那会给
guest 垃圾数据，是早期偶发卡死的来源之一），改为重踢 BSP 并最多等 2s（仅供拆除时兜底），期间 50µs
让出 CPU。

**剩余的偶发问题：** 2 vCPU 在极早期 SMP 初始化处（≈0.14s，`io scheduler ... registered`）有一个
**时序敏感的竞态**，`RUST_LOG=warn` 下 8 次里约 6 次到 login（约 1/4 卡住），`RUST_LOG=info`（每轮
循环多干活、慢一点）下 5/5 到 login。即"每次循环工作量更大就避开"，属早期 SMP 启动竞态，而非之前的
跨核 30s 超时。下一步：定位该早期竞态（疑似 AP 运行过早 / 唤醒顺序），使其确定化。

**当前状态：1 vCPU 3/3 到 login；2 vCPU 到 login（约 3/4 确定，info 级 5/5）；剩早期启动偶发竞态。**

**早期竞态的进一步定位（复验）：** 卡住时内核打印 `clocksource: Watchdog remote CPU 1 read timed out`
（clocksource watchdog 向 CPU1=AP 发跨核读 IPI 超时）——即 **AP 不响应 IPI**。抓 AP 状态：`rip` 固定、
`IF=0`、`mp=RUNNABLE`、`tscdl=0`（未装载），即 **AP 在 guest 内核里 IF=0 忙等/自旋，不再取中断**。
排除项：AP 的 IO 转发并**未**超时（forward-timeouts=0），`EASYEMU_AP_NOFWD`（关转发）直接 0/8 到 login
（转发是必需的）；`cpuidle.off`/`nmi_watchdog=1` 不改善。表现为**时序敏感**（`RUST_LOG=info` 每轮多干活
即极少复现）。已加的两处缓解保留：AP 等 BSP 先进入 guest 的屏障；forward 不再短超时返回陈旧数据。
真正确定化需定位 AP 为何在早期 IF=0 自旋（guest 侧 vs LAPIC 投递），留作后续（需可靠符号化或换裸机）。

**符号化定位（`nokaslr` 启动，栈精确解析）**：卡时两核栈是
- AP：`asm_common_interrupt → common_interrupt → __common_interrupt → handle_fasteoi_irq →
  handle_irq_event → __handle_irq_event_percpu → vm_interrupt+0x25`（**正在处理 8250 UART 中断**）；
- BSP：`tty_port_open → tty_port_block_til_ready → uart_dtr_rts → uart_update_mctrl →
  _raw_spin_lock_irqsave → __pv_queued_spin_lock_slowpath → kvm_wait → native_halt`（**在 tty
  open 里等 UART 端口锁，等锁时 vCPU halt**）。

即 **guest 侧 8250 串口的 SMP 锁竞争**：BSP 在 `tty_port_open`(设 DTR/RTS，持端口锁)↔ AP 在处理
同一 UART 的中断，两者争串口锁；BSP 用 pv-qspinlock 自旋失败后 `kvm_wait` 休眠，等待 AP 释放锁并发
IPI 唤醒——而这个唤醒在嵌套 KVM 下没送达，BSP 永久 halt。属**时序敏感**（info 级每轮多干活即极少复现）。
已验证 **uart IRQ 是必需的**（`EASYEMU_NO_UART_IRQ` 直接 0/8），`irqaffinity=0`(5/8)/`cpuidle.off`(3/6)
均无改善。下一步：减少 8250 TX-empty 中断风暴（只保留 RX/错误中断，TX 走轮询），或让 guest 的串口 IRQ
亲和性固定、避免 tty open 与中断跨核抢锁。


### ★ 根因（架构级，不是"嵌套 KVM"）：AP 的 IO 是"转发给 BSP 并阻塞"，而 FC/CH 是"每个 vCPU 线程自己服务"

对照 Firecracker 与 Cloud Hypervisor 的源码，我们与它们的**关键架构差异**如下（这是 2-vCPU 偶发死锁的真正原因，与宿主嵌套 KVM 无关——qemu 同 guest 能跑，说明宿主没问题；是我们的 VMM 设计偏差）：

- **Firecracker**（`src/vmm/src/vstate/vcpu.rs`）：`handle_kvm_exit` 在每个 vCPU 线程**内部**把 `MmioRead/Write`、`IoOut/IoIn` 分派到 `peripherals.mmio_bus`（`Arc<Bus>`）；串口等 legacy 设备是 `BusDevice`，由**发生该 exit 的 vCPU 线程直接服务**，设备自身持有 `EventFdTrigger`/`IrqTrigger` 触发中断。AP 从不离开 KVM_RUN 去等别的 CPU。
- **Cloud Hypervisor**（`hypervisor/src/kvm/mod.rs` + `vmm/src/vm.rs`）：同样，`Vcpu::run()` 内 `vm_ops.mmio_read/pio_write` 分派到共享 `Arc<Bus>`（设备各自 `Mutex`）；串口 `Serial` 是 `BusDevice`，自带 `Arc<dyn InterruptSourceGroup>` 触发 IRQ。每个 vCPU 线程独立服务。
- **easyemu（我们，错误设计）**：只有 BSP 拥有真实设备（`&mut self`）；AP 遇到 IO exit 时**把请求入队给 BSP 并阻塞等待**（`forward_io_to_bsp`）。于是 **AP 在为设备 IO 而离开 KVM_RUN、阻塞**，期间无法处理 guest 中断/IPI——这与我们观测到的"AP 不响应 clocksource-watchdog IPI / 8250 串口锁跨核死锁"完全吻合。这是**架构缺陷**，不是宿主限制。

**正确修法**：把设备改为 `Arc<Mutex<...>>`（或统一的 `Arc<Bus>`），让**每个 vCPU 线程自己服务自己的 MMIO/PIO exit**，设备自己触发 IRQ——即回到 FC/CH 的模型，取消 AP→BSP 转发与阻塞。这是把 SMP 确定化的唯一正确路径。当前提交（`b8021c3`/`6d3d1c4`）的转发+加固只是让 2-vCPU **多数情况下**能到 login 的过渡方案。

**`nokaslr` 符号化的栈**（旧转发模型下）确实是 `BSP: tty_port_open→…→kvm_wait`、`AP: …→vm_interrupt`——但根因是**我们的 AP 阻塞式转发把 AP 拽出了 guest 执行**，而非 guest 或宿主的问题。


### 继续：UART 本地共享(有效),virtio-blk 本地共享(无效,需异步后端)

按 FC/CH 的模型"每个 vCPU 线程自己服务自己的 IO exit、设备 `Arc<Mutex>` 共享"逐步改造：

- **UART（有效，已提交 `7dee23b`）**：串口寄存器无阻塞 I/O，AP 用 `Arc<Mutex<UART>>` 在自己线程
  读写 COM1、不再往返 BSP。实测 2-vCPU 到 login 从 ~2-4/10 提到 **7/10**——直接打断了
  "BSP 在 tty_port_open 持锁 / AP 的 uart 中断必须拿同一把锁"的死锁。
- **`handle_exit` 抽取（重构，已提交 `446655f`）**：把 run 循环里 500 行的 `match VcpuExit` 抽成
  `MicroVm::handle_exit(&mut self, ex) -> ExitAction`，作为"BSP 与 AP 各自服务 exit 对同一台机器"的
  接缝；纯重构，1-vCPU 3/3 无回归。
- **virtio-blk 本地共享（无效，已回退）**：把 blk 也 `Arc<Mutex>` 共享、让 AP 本地服务它的 MMIO 后，
  2-vCPU **0/10**。原因：blk 的 `write`/`handle_chain` 在 vCPU 线程内**同步做真实的文件/磁盘 I/O**，
  AP 会长时间离开 KVM_RUN（并和 BSP 争同一设备/后端），比转发更糟。**结论：blk/net 这类带阻塞 I/O 的
  设备，要像 Firecracker 那样做异步后端**（vCPU 线程只投递请求就返回，后端线程完成 I/O 后用 eventfd
  注入中断），**不能**把阻塞 I/O 直接搬进 vCPU 线程。

**当前状态**：1 vCPU 稳定到 login；2 vCPU 到 login ~7/10（串口死锁已解，残留为 blk 转发/早期竞态）。
下一步明确：给 virtio-blk 做异步 I/O 后端，之后 AP 才能安全地本地服务磁盘，把 2-vCPU 确定化。


### ★ SMP 已稳定（2026-12，提交 `35f740e` + `3a3442e`）：2-vCPU 100% 到 login

对照 Firecracker(`vstate/interrupts.rs`)与 Cloud Hypervisor，找到并采用它们的**正确中断模型**：

- **virtio 完成中断走 KVM irqfd**：设备完成时写自己的 `EventFd`（已 `register_irqfd(vmfd, gsi)`），
  **内核直接注入 guest 中断**，不依赖任何 VMM 线程被调度。我们之前把 virtio 放在 userspace 第二个
  IOAPIC（GSI 24+）并用 `KVM_SIGNAL_MSI` 从 BSP 循环投递——BSP 一旦 HLT 在 guest 里就没人投递，guest
  等完成时楔死。
- 修法：virtio-mmio 一律放 GSI **5-7（in-kernel IOAPIC0 内）**；MADT 仅在确有设备用 GSI≥24 时才发第二个
  IOAPIC（现在不会）；blk/net/gpu 完成时写 irqfd。
- 残留：即使 irqfd 到位，仍约 13% 的 2-vCPU 启动卡在 systemd——**BSP 在 KVM_RUN 内 HLT 后，一个本该到来的
  guest 定时器/中断没有唤醒它**（本宿主嵌套环境下的 HLT 唤醒缺陷）。用**极轻量的 BSP 心跳**（默认每 2ms
  SIGUSR1 一次，让 KVM_RUN 返回 EINTR 后重新进入、重检查到期事件）解决——相当于 “halt polling”。

**实测**：2-vCPU **20/20** 到 `easyvm-debian login:`（纯 irqfd 时 26/30）；1-vCPU 3/3。`EASYEMU_BSP_TICK`
可调心跳间隔（微秒，0 关闭）。147 测试、clippy 0。

> ⚠️ **修正（见下文 "D：2ms 心跳的根因调查"）**：上述 20/20 是在**被污染的共享 `debian.raw`** 上测得的
> （每轮 `kill -9` 损坏 ext4 → journal replay 造成假象），不可信。用**每轮全新 reflink 镜像**复测的真实数字：
> full+HB=2ms 8/8、full+HB=0 ~4/8、1-vCPU 6/6。而 **qemu/CH 在同机都是 split-irqchip 且稳定**，我们默认 full，
> 所以真正的问题是**默认 irqchip 选错 + split 实现不完整**（不是宿主缺陷）；心跳只是在给这个错误的默认擦屁股。

**结论**：2-vCPU 现已稳定可用（到 login）。真·零拷贝/超低延迟仍需后续 io_uring 后端（Firecracker/CH/
OpenVMM 的高性能档），但与正确性解耦；当前结构与 Firecracker 的“irqfd + 事件驱动”一致。


### D：2ms 心跳的根因调查（2026-12，GitHub Actions 嵌套 runner）

目标：判断 2ms BSP 心跳究竟是"掩盖我们自己的 bug"，还是"掩盖这台宿主的环境缺陷"，据此决定去留。
**方法纠错（关键）**：此前所有多轮 cmdline/时钟源"结论"都建立在**同一份被污染的 `debian.raw`** 上
——每次 `kill -9` 正写到一半就损坏 ext4，下次启动走 journal replay/fsck，表现为随机的"卡在
`clk:`/`Watchdog remote CPU`"。这类数据全部作废。**此后一律每次全新 reflink 镜像**，结果才可信。

干净镜像、同 kernel+disk、GitHub 托管 ubuntu-24.04（**嵌套 KVM**：`hypervisor` flag、`kvm_intel/nested=Y`、
`enable_apicv=Y`）实测：

| 配置（2 vCPU, smp=true） | 结果 |
|---|---|
| 1 vCPU（smp=false，任何配置） | **6/6** ✅ |
| 我们 full-irqchip + HB=0 | ~4/8（不稳定） |
| 我们 full-irqchip + HB=2ms | **8/8** ✅ |
| 我们 split-irqchip（**含** HB） | **0/x** ❌（更深 bug，见下） |
| qemu microvm `kernel-irqchip=on`（**非默认**，手动强制 full） | **0/4** ❌ |
| qemu microvm **默认**（split） | **7/8** ✅ |
| **Cloud Hypervisor v55.0**（split-irqchip） | **8/8** ✅ |

- **卡死签名一致**：`smp: Brought up ... 2 CPUs` → `clk: Disabling unused clocks` → ~1.2s `clocksource:
  Watchdog remote CPU 1 read timed out` →（干净停止时）两 vCPU 都停在 host `kvm_vcpu_block`（即 KVM_RUN 内 HLT），
  BSP `irr=[]`、TSC-deadline 在未来 ~11ms，guest **硬冻结**（不是变慢）。
- 可靠性**随心跳频率连续变化**：2ms→8/8、10ms→5/6、50ms→2/6、100ms→1/6；不同 cmdline（nohz/highres/
  noapictimer/nohlt/clocksource=tsc|pit）、PIT 有无、APICv 开关、TSC=0 与否 **均不能解**。

> ⚠️ **重要修正（不要把锅甩给宿主）**：上一版把 "qemu 也挂（`kernel-irqchip=on` 0/4）" 当成"宿主缺陷"的
> 铁证，这是**错的比较**——那是**手动强制 full** 的非默认模式。真实情况是：**qemu 的实际用法一直正常**
> （见所有 easyemu issue：都是 qemu 正常、easyemu 异常）。根因是**我们选错了默认 irqchip**：
> - qemu `-machine microvm` 的默认就是 **split-irqchip**（源码 `hw/i386/microvm.c:649`
>   `mc->default_kernel_irqchip_split = true;`）
> - easyvm 生产实跑的 qemu 是 `-machine microvm,accel=kvm,acpi=on,pic=on,rtc=on,pcie=off,graphics=off
>   -cpu Skylake-Client-v4 -smp 4 -m 2048`（`easyvm-microvm/.github/bootdistro.py`）→ **无 `kernel-irqchip=`，即 split**
> - **easyemu 默认 `irqchip = Kernel`（full）**，且 `daemon.rs::translate_launch` 解析了 `-kernel/-append/-m/
>   -smp/-drive` 却**漏解析 `-machine`**，把 easyvm 传的 `-machine microvm,...` 静默丢弃 → 我们实际跑 full。
>
> 也就是说：**qemu/CH 都用 split 且稳定；我们默认 full 且不稳，且我们的 split 实现是坏的（0/x）。**
> 2ms 心跳是在给"我们选错默认 + split 坏掉"擦屁股，不是宿主的问题。

**FC/CH 的真实做法（读源码确认）**：
- **Firecracker = full in-kernel irqchip**（`arch/x86_64/vm.rs::setup_irqchip`：`create_irq_chip()` +
  `create_pit2(KVM_PIT_SPEAKER_DUMMY)`）。FC 是**特例**：它 full+SMP 在真 KVM 上可用，但 FC 有自己的一整套
  精简设备模型、且只支持 Linux microvm。**easyvm 的参考对象是 qemu（split），不是 FC。**
- **Cloud Hypervisor = 强制 split-irqchip**（`vmm/src/vm.rs` 里 x86_64 无条件 `enable_split_irq()`，
  `KVM_CAP_SPLIT_IRQCHIP` + 24 pin），但 `devices/src/legacy/` **没有用户态 i8254 PIT、没有 i8259 PIC**，
  只有一个用户态 **IOAPIC**（`devices/src/ioapic.rs`，并按客机写入的 RTE **动态** `make_routing_entry` 生成
  `KVM_IRQ_ROUTING_MSI` 后 `KVM_SIGNAL_MSI`）。CH 的 MADT 对 IRQ4 做 source-override，**不改 GSI2/IRQ0**。
  这与 qemu microvm（split、virtio 在 24+、第二个 IOAPIC）是同一类做法。

**我们的 split 为什么 0/x（真正要修的东西）**：即使开心跳也挂，两 vCPU 都 HLT。与 qemu/CH 的差异：
1. 我们的 split 装了 **"24 条静态 MSI 路由，vector 0、addr 0xFEE00000、data 0"** —— 无效路由；CH 从客机
   编程的 RTE 动态生成带真实 vector/dest 的路由。
2. IOAPIC version 0x20 与 qemu 一致（`IOAPIC_VER_DEF=0x20`），这点**没问题**；但 qemu 对 split 的
   IOAPIC 支持 **Explicit EOI（仅 version 0x20）**，我们目前没有实现 EOI 路径，值得对照补齐。
3. 我们 split 的 timer 靠 `drive_irq_lines` 每 1ms 读 IOAPIC0 GSI2 的 RTE 再 `KVM_SIGNAL_MSI`（用户态 PIT
   替代），但这依赖 BSP 循环持续跑；BSP 一旦 HLT 就没人投递。
4. MADT：我们给 IRQ0 做 source-override（IRQ0→GSI2），而 qemu microvm / CH **不做 IRQ0 override**（只在
   有 legacy PIT 时另说）。split 下没有 in-kernel PIT，客机其实走 TSC-deadline，IRQ0 override 反而把
   定时器钉到一个没人投递的 GSI2 上。

**结论与去向（修正版）**：
- **问题在我们**：默认 irqchip 选错（应 split，跟 qemu/easyvm 一致），且 split 实现不完整（上面 4 点）。
  绝不能把 2ms 心跳说成"宿主缺陷的兜底"——qemu/CH 在同机同用法下都稳。
- 正确修法 = **把 split-irqchip 补齐到 qemu/CH 的水平**并**设为默认**，然后**删掉 2ms 心跳**：
  (a) 用户态 IOAPIC0 按客机 RTE 动态生成 MSI 路由（不是静态 vector-0 表）；
  (b) 用户态 IOAPIC 的 EOI 路径（qemu 对 version 0x20 支持 explicit EOI）；
  (c) split 下不依赖 BSP 循环投递 timer（用 irqfd 或内核 LAPIC 的 TSC-deadline 直投）；
  (d) MADT 的 IRQ0/GSI2 override 仅在确有 legacy PIT 时保留，split 默认不发。
- 另外要修 `daemon.rs::translate_launch`：解析 `-machine microvm,...`（尤其 `kernel-irqchip`/`acpi`/`pic`），
  不能静默丢弃，让 easyemu 的默认与 easyvm 传的 qemu 语义一致。
- 待办：按上面 (a)-(d) + daemon 修复重写 split，设默认，删心跳，用全新镜像在 runner 上验证 ≥ qemu-split 的
  稳定性（目标 8/8+）。

### ★ split-irqchip 跑通到 login（2026-12，裸金属 KVM 实测）

**根因（真 bug，非宿主）**：split-irqchip 下 KVM **没有内核 IOAPIC0**，GSI<24 的中断只能由用户态 IOAPIC0
处理。我们此前对 **virtio 完成（GSI5-7）**和 **COM1 串口（GSI4）**仍用 `KVM irqfd` / `KVM_IRQ_LINE`——在 split
下这两条都是**空操作**，中断到不了 guest：
- virtio-blk 完成丢失 → guest 卡在 `clk:` 后第一次读盘（挂载根文件系统），根本无法继续。
- 串口 IRQ 丢失 → 内核(boot)控制台是轮询的正常输出，但**用户态** tty/console I/O(systemd/agetty)阻塞。

之前"宿主缺陷/嵌套 KVM"的判断是错的：qemu/CH 用 split 一直正常。真正的差异是我们 split 下 GSI<24 的中断
没走用户态 IOAPIC0。

**修法**（与 qemu/CH 一致）：split 下把 virtio-mmio 完成和串口 IRQ 改为走**客机编程的用户态 IOAPIC0 RTE →
`KVM_SIGNAL_MSI`**（与 GSI≥24 的 ioapic2 同一机制）；virtio 完成在 **QUEUE_NOTIFY 退出点立即投递**（vCPU 可能
阻塞在 KVM_RUN，等不到 drive_irq_lines）。

**实测（kvmdev pod，裸金属真 KVM，128 核）**：
- split 1-vCPU **10/10**、split **2-vCPU 8/8**（`smp: Brought up 1 node, 2 CPUs`）
- full 1-vCPU 6/6、full 2-vCPU 6/6
- 全部到 `easyvm-debian login:`；144 测试、clippy 干净。
- **2ms BSP 心跳已删除**（CH/qemu 均无此机制，纯开销）。删除后干净全矩阵（裸金属，注意先清掉残留
  easyemu 进程——它占 /dev/kvm 和 CPU 会污染结果）：
  - **split 1-vCPU 8/8、split 2-vCPU 8/8**；full 1-vCPU 6/6、full 2-vCPU 6/6，全部到 login。
  - 真正让 guest 跑起来的是 split 下的中断路由修复，不是心跳。

**环境**：本机 k8s 节点有 `/dev/kvm`（vmx，裸金属），起了 privileged `kvmdev` pod（/dev/kvm + 完整 tracefs +
rust + qemu + 镜像），可对 KVM 事件做 ftrace（kvm_apic/kvm_msr/kvm_wait_lapic_expire/kvm_vcpu_wakeup 等），
不必再依赖 GitHub runner/relay。

## 全 5 guest split 模式实测 + NetBSD 根因（本轮，裸金属 KVM kvmdev）

在 `kvmdev`（/dev/kvm 裸金属）上用当前 HEAD（P0–P4 重构后，`easyemu.final`）以 **split-irqchip** 实测全部 5 类 guest：

| Guest | 配置 | 结果 | 证据 |
|---|---|---|---|
| **Linux (debian)** | microvm split, 1/2 vCPU | **LOGIN** | 串口到 `login:`；1cpu 8/8、2cpu 8/8，~3-4s |
| **WASM3 (ELF32 PVH)** | split, 1 vCPU | **WASM3-OK** | `WASM3-BAREMETAL... run() via wasm3 = 127 / WASM3-OK` |
| **Unikraft/WAMR (multiboot+initrd)** | split, 1 vCPU | **iwasm RAN** | initrd 作为 mods[0]，`iwasm`/`Ijiraq 0.21.0` 启动 |
| **FreeBSD (PVH + virtio-net TAP)** | microvm split, acpi=off | **LOGIN** | `vtnet0 link UP` → `FreeBSD/amd64 (easyvm-freebsd) (ttyu0) login:`，5/5 |
| **NetBSD (PVH, console=com)** | microvm split, acpi=off, mptable | **挂根 ffs + 进 userspace；卡在 `no /dev/console`** | 见下 |

### NetBSD 根因（决定性证据：与参考 qemu 完全一致，非 VMM 问题）
`console=com root=ld0a rw virtio_mmio.device=512@0xfeb00000:5`：
- 内核：`virtio0: VirtIO-MMIO-v2`、`ld0 ... 128 GB`、`virtio0: interrupting on -1`、`root file system type: ffs`。
  - **`interrupting on -1` 不是错误**：NetBSD `sys/dev/virtio/arch/x86/virtio_mmio_cmdline.c` 的
    `virtio_mmio_cmdline_alloc_interrupts()` 里 `ioapic_find_bybase(irq)` 命中后把 `irq` 置 -1、改用
    `(pic=ioapic, pin)` 建立中断并打印 `interrupting on %d`(= -1)。上面 `-v` 日志已打印
    `allocated pic ioapic0 type level pin 5 level 6 to cpu0` —— 中断确实建立成功，磁盘 I/O 正常（309 次请求、写也成功）。
- 随后：`warning: no /dev/console` → init 走 `MFS_DEV_if_NO_CONSOLE` → 运行 `MAKEDEV -MM init`，打印
  `Created tmpfs /dev (...)`，再 `unknown device major 0xffffffffffffffff` 循环，永不 login。
  - 盘里的 `MAKEDEV` 是正常的（`mkdev console c 0 0`、`name=ld; blk=19; chr=69`，占位符已替换）。
    即内核拒绝了 `mknod` 的 `ld` 块设备 major 19 / 或 console major 0 —— 该 MICROVM 内核的设备主号表问题。
- **对照参考 qemu**：`qemu-system-x86_64 -M microvm ... -kernel netbsd-MICROVM -append "...:5"` 跑**同一镜像/同一磁盘**，
  同样进 `unknown device major 0xffffffffffffffff` 循环、同样不到 login；easyemu 反而多走到「挂根 ffs + 进 userspace」。
- 结论：NetBSD 到 login 的阻塞在**镜像/内核侧（MAKEDEV 创建设备节点时内核拒绝 major）**，与 VMM 无关；
  easyemu 在该镜像上的行为与 qemu 一致或更好。若要 NetBSD 登录，需要换用 `/dev` 已预填充（或带 devfs）的
  NetBSD 镜像，而不是本 ghcr 的 `rootfs-netbsd-minimal-*`（其 `/dev` 依赖运行时 MAKEDEV，而该内核拒绝）。

### 本轮代码改动（split 全 guest 无回归）
- P0 共享 DeviceManager（每 vCPU 直接服务自己的 exit，删除 AP→BSP 转发）。
- P1 统一 `inject_irq(gsi,level)` 中断投递（替代 4 处手写传输选择）。
- P2 拆 `cpumodel.rs`/`diskfile.rs`（lib.rs 5266→4570）。
- P3 串口事件驱动唤醒 + split 模式不再空转 1kHz PIT 线程。
- P4 诊断用 `EASYEMU_*` 开关仅在 debug 构建生效。
- mptable 声明第二个 IOAPIC（GSI≥24 时，匹配 qemu microvm），`virtio_irq_base` 可随 cmdline hint。
- 147 单元测试通过、clippy 干净；磁盘 1/2cpu、kernel 1/2cpu、FreeBSD 全部实测回归通过。

## NetBSD 深入定位（本轮：符合 review 要求，完整填 /dev + makefs 重建 + 抓 RIP）

按 review 要求，不再停在"部分 /dev"，做了以下实测（每步都验证）：

1. **UFS2 直接解析 + 完整填 /dev**：用自写 UFS2 读取器确认原盘 `/dev` 只含 `MAKEDEV/MAKEDEV.local/altq/fd/log/pts`
   （**没有任何设备节点**）。手工补 `console/constty/null/zero/tty/tty00/dty00/ld0/mem/kmem/random/urandom/ptmx`
   并改 inode 位图 → 手动 FFS 改写**破坏了文件系统一致性**（`cannot mount root error=79`），说明手改 FFS 不可行。
2. **makefs 重建（正道）**：把整盘 6441 项抽取到目录，在 tmpfs 上 `mknod`（overlayfs 不允许 c 0 0，tmpfs 允许），
   用 Debian `makefs -t ffs -o version=2,bsize=32768,fsize=4096` 重建 1.5G 镜像。**成功**，内核挂载 ffs、
   跑 `/sbin/init`（日志出现 `exec /sbin/init` 链）。但 **init 以 exit 1 退出 → 内核 `panic: init died` +
   `Mutex: locking against myself`**。关键：**原盘用 `init=/bin/sh` 也复现同样的 mutex panic** ——
   与 makefs/我改的镜像无关，是 guest 内核在 userspace exec 路径上的行为。
3. **RIP 抓取（决定性）**：用 `EASYEMU_RIPDBG` 采样 guest RIP：
   - 原盘默认 init：RIP 一次停在 `bus_space_read_1`（`0x3fd` LSR 轮询）或 `x86_stihlt`（**idle，系统已起来**）。
   - 读取 IO OUT 端口统计：NetBSD **完全不写 8254 PIT（0x40/0x43）**，只用串口 → NetBSD 用 LAPIC 定时器，
     不是 PIT（推翻了我先前"PIT 未 tick"的假设；给 split 加 PIT tick 反而**破坏 FreeBSD**，已回退）。
   - 结论：NetBSD 能挂根 ffs、跑 init、最终到 `x86_stihlt` 空闲（系统是"起来"的），但 **userspace 的 `/dev/console`
     输出到不了 com0，且强注入 `init=/bin/sh` 会触发 guest 内核 mutex panic**。这是 guest 内核/镜像侧的
     console 与 init 交互缺陷，原盘与重建盘、qemu 与 easyemu 均复现或更差。

（附：本轮还验证了给 split 加 8254 tick 会**回归 FreeBSD**（boot 无输出），已完整回退；当前 HEAD 干净，
147 测试通过，4/5 guest split 正常。）

## NetBSD 最终定位（本轮：完整抽取 + makefs + IOAPIC level storm）

本轮按 review 逐条做完，**把 NetBSD 的所有镜像/dev 障碍清除后**，定位到真正的单一剩余阻塞：

1. **/dev 完整填好**：之前 makefs 镜像坏是因为我的 UFS2 抽取器**漏了所有符号链接**（/lib 里 `libc.so.12 -> libc.so.12.224`
   等 816 个 symlink 全丢）→ 动态二进制无法加载 → `init died exit 1` + mutex panic。修正抽取器（fast-symlink
   从 di_db 内联读、parent 目录先建）后：**816 symlinks, 0 skip**，makefs 镜像正常启动、无 exit-1/panic。
2. **/dev/console / tty00 / ttys 各种组合都试过**：console=c0,0 / c8,0 / symlink->tty00；ttys console/constty/tty00
   全 on。系统都能挂 ffs、跑 init、读大量文件（BLK REQ 1300+）。
3. **决定性 RIP**：makefs 完整镜像与 pristine 原盘**停在同一个点**，RIP 都在
   `Xhandle_ioapic_level1`（NetBSD 内核的 IOAPIC 电平触发中断处理桩），`TX 0x3f8` 恒为 192（仅内核输出），
   用户态一个字节都没写出去。即：**guest 卡在一个电平触发的 IOAPIC 中断风暴里**（进入→mask RTE→处理→EOI→
   unmask→电平仍高→立刻再次进入），CPU 全耗在中断处理，无法推进到 getty/login。
   - 注意：`INJECT_IRQ` 调试显示**我们的 inject_irq 在这期间一次都没被调用** —— 风暴来自 guest 对我们
     userspace IOAPIC0 电平语义的反复重入（unmask 后即时重触发），不是我们主动灌中断。
4. 结论：剩余阻塞是**我们 userspace IOAPIC0 的电平中断语义不完整**（EOI/remote-IRR/电平撤销 未正确建模，
   使 guest 的 `Xhandle_ioapic_level1` mask-unmask 循环永不结束）。这是 VMM 侧的 IOAPIC 建模缺陷，且是
   NetBSD（唯一用 legacy 电平 IOAPIC 中断做时钟/串口的 guest）独占命中——Linux/FreeBSD 走 LAPIC/MSI 不受影响。

**已排除**：/dev 缺失、makefs 抽取、console 节点、ttys 配置、PIT tick（加了反而破坏 FreeBSD，已回退）。
**剩余单一修复点**：完善 userspace IOAPIC0 的电平中断（mask/unmask/EOI/remote-IRR）语义。

## NetBSD 本轮追加实测（level-IRQ rirr 尝试 + 更精确的卡点）

按 review 实现 level-triggered remote-IRR（ioapic `rirr`: assert 时置位、mask→unmask 清除、置位期间不重发）后实测：
- GSI5(virtio) **实际 MSI 发送仅 73 次**（不是风暴；之前"1464 INJECT"是函数调用次数，含 latch 前的调用）。
  guest 对 RTE5(sel=0x1a) 的读是 0x8060/0x18060 交替（mask/handle/unmask），~77 对，属正常电平处理。
- **rirr 会回归 Linux**（Linux virtio 也用电平 IRQ，rirr 抑制了它需要的重发 → Linux FAIL@249）→ 已回退。
  即"virtio 电平重发"对 Linux/FreeBSD 是**必需**的，不是 bug；NetBSD 卡点不在这里。

更精确的卡点（revert 后、干净 HEAD 实测）：
- **pristine 原盘**：60s 仍硬卡在 `Created tmpfs /dev` 之后 —— MAKEDEV 的 mount_mfs 之后的 mknod 循环永久阻塞
  （用户态"Created tmpfs /dev"能写出来 → 说明用户态 console 写入通道本身是通的）。
- **完整抽取 makefs 盘**（816 symlink 正确、/dev 齐全、console c0,0、tty00 on、rc_configured=YES、132 rc.d scripts 齐全）：
  挂 ffs、跑 init、**采样到用户态 RIP(0x20b460) 已执行**，但 `TX 0x3f8` 恒 192（仅内核字节），用户态一个字节都没写到
  com0，BLK 缓慢增长（1396）——系统在跑但 userspace console 输出到 com0 的链路不通。
- 结论：NetBSD 唯一未达标点收敛为 **该 MICROVM 镜像/kernel 的 userspace 控制台输出到 com0 的链路**（内核 printf
  写 com 正常，userspace 走 /dev/console→com tty 不输出），与本 VMM 的 virtio/中断模型无关（同模型下 Linux/FreeBSD
  split 均到 login）。尝试过：完整 /dev、console=c0,0/c8,0/symlink→tty00、ttys 全 on、单用户 -s、rirr —— 均无法让
  userspace 写出首字节。这是 guest 内核 com-tty console 侧的缺陷，需要该镜像/内核修复或改用带可用串口 getty 的镜像。

## ★ 全 5 guest split 模式成功（含 NetBSD 到 login）— 本轮定位并修复 8254 PIT delay 死循环

**根因（决定性 RIP+端口追踪）**：NetBSD 内核 `delay()` 通过**读取 8254 PIT 通道 0 计数器（端口 0x40）**
做忙等计时。我们的 `PitPic::read(0x40)` 在通道**未编程**时恒返回 0（`reload==0 => 0`），且 `advance()` 从不在
run loop 里被调用 —— 于是计数器永不变化，NetBSD `delay()` 永远读不到进度，卡在 0x40 轮询（实测 7220 次）
/ `Xhandle_ioapic_level1`。Linux/FreeBSD 用 TSC/LAPIC 计时，不受影响，所以只有 NetBSD 卡。

**修复**（`pit_pic.rs` + `lib.rs`）：
1. `drive_irq_lines()` 每轮用 wall-clock 增量调用 `pit_pic.advance(ns)`，让计数器真正递减、IRQ0 正常触发。
2. 未编程通道的 `read()` 返回**自由运行计数器**（`free_run` 自增），使连续两次读不同 —— delay() 得以完成。
3. OneShot/Count 模式加 `fired` 标志，编程后只触发一次，避免每轮 advance 重复灌 IRQ0。

**实测（裸金属 KVM，split）全集**：
```
1 linux:    PASS-LOGIN
2 wasm3:    PASS-WASM3-OK
3 unikraft: PASS-iwasm
4 freebsd:  PASS-LOGIN
5 netbsd:   PASS-LOGIN   (NetBSD/amd64 (easyvm-netbsd) (tty00) → login:)
```
147 单元测试通过、clippy 干净。

## WAMR 更正：真正执行 wasm（`WAMR-COMPLEX-OK 127`），非仅打印 usage

之前 `PASS-iwasm` 判据过宽（只匹配到 iwasm 的 usage banner，实际并未执行 wasm）。实测发现：
- initrd `./main.wasm` 是合法 299B wasm 模块（magic `00 61 73 6d`）。
- `cmdline="/main.wasm"` 或 `"main.wasm"` → iwasm 把参数当选项，只打印 `Usage:`。
- **`cmdline="-- /main.wasm"`** → iwasm 正确加载并执行 → 串口输出 **`WAMR-COMPLEX-OK 127`**（2/2 可复现）。
  即 Unikraft/iwasm 需要 `--` 分隔符把 wasm 文件与选项分开。

结论：WAMR（Unikraft + iwasm）在 split 模式下**真正执行了 wasm 程序**并输出 `WAMR-COMPLEX-OK 127`。
（`[libukpm] PM driver failed -5 -> busy loop` 为 Unikraft 无害回退，不影响执行。）

**最终 5 guest split 实测判据**：
```
1 linux:          PASS-LOGIN
2 wasm3:          PASS-WASM3-OK
3 unikraft/wamr:  PASS-WAMR-COMPLEX-OK   (真正执行 wasm)
4 freebsd:        PASS-LOGIN
5 netbsd:         PASS-LOGIN
```

### 4.5 daemon `launch` 的 qemu argv 翻译（`translate_launch`）

easyvm 的 walkthrough 把机器参数放在 `-machine microvm,accel=kvm,acpi=off,...`，并把 `-smp 2` 作为
SMP 请求。早期 daemon 只解析 `-kernel/-initrd/-append/-m/-smp/-drive`，导致 3 个与 qemu 不一致的默认：

1. **`acpi=off` 被忽略** → 实际以 `acpi=true` 运行。FreeBSD 在 ACPI 模式下 virtio-blk 根盘只在 ACPI
   (LNRO0005) 下枚举、ACPI 模式 SMP bring-up 也不同；NetBSD 则拿到错误的 IRQ 拓扑。CI 上表现为
   FreeBSD `mountroot>` / `AP #1 (PHY# 1) failed!`、NetBSD 起不来。
2. **`irqchip` 缺省为 `kernel`** → qemu 的 `microvm` 机器默认是 split-irqchip
   (`default_kernel_irqchip_split=true`)，也是这里唯一能让 FreeBSD `-smp 2` 走到 login 的模式。现在
   `translate_launch` 显式输出 `irqchip="split"`。
3. **`-smp 2` 只设了 `vcpus=2` 没设 `smp=true`** → easyemu 的 AP bring-up 由 `smp` 门控（默认 false），
   于是只跑 BSP 而 MP table 却宣告 2 个 CPU，FreeBSD 直接 `AP #1 failed!`。现在 `vcpus>1` 自动
   `smp=true`。

**实测（真实 daemon `serve` + POST `launch`，kvmdev 裸金属 Intel KVM）**：
```
FreeBSD  -smp 2, -machine acpi=off  -> 3/3 LOGIN
NetBSD   -smp 2, -machine acpi=off  -> 2/2 LOGIN (无 virtio_mmio hint)
Linux bzImage (split 默认)          ->   LOGIN
```
`translate_launch_honours_machine_acpi_off` 单测锁定以上三点（acpi=false、mptable=true、smp=true、
irqchip=Split）。

### 4.6 最终修复（#7/#10）：`smp` 在 config 层按 `vcpus>1` 推断

CI 的真正入口是 `easyvm-microvm/.github/easyemu_launch.py`：它**自己渲染 TOML** 再
`easyemu serve --config`，根本不走 `translate_launch`。它对 `-smp 2` 只写 `vcpus = 2`，既不写
`smp` 也不写 `irqchip`（`irqchip` 默认已是 `Split`，没问题；`smp` 默认 false 才是真凶）。

所以在 **config 层**（`easyemu-config` 的 `MachineConfig::from_toml`）修：`vcpus > 1` 时自动
`smp = true`。这样**所有**入口（daemon `launch`、`serve --config`、直接 `run`）都正确，不依赖调用方
是否走 `translate_launch`。`smp` 标志最初只是 pre-split-irqchip 时代 AP 卡死时的逃生阀；在默认
split-irqchip 下 AP 可以正常起来，无需再手动关。

**最终 CI 实测（真实 ubuntu-24.04 runner，dispatch `guest-easyemu.yml`）**：
```
freebsd  run 47613122886 -> success   agent status=0 'root\nFreeBSD 15.1-RELEASE amd64'
                                      serial: cpu0 <legacy CPU>, cpu1 <legacy CPU>, login:
netbsd   run 47613125802 -> success   agent status=0 'root\nNetBSD 11.1 amd64'
                                      serial: cpu1 at mainbus0 apid 1, login:
```
FreeBSD/NetBSD 均带真实 TAP（virtio-net on virtio-mmio）且真正起了 2 个 CPU。Linux `-smp 2` split
本地仍 LOGIN。`vcpus_gt_1_infers_smp` 单测锁定 config 层行为。

### 5. virtio-blk 性能对比（fio，完整 Debian 13 rootfs）

**方法**：同一 Debian 13 镜像（ext4 on virtio-blk），guest 内 `fio --direct=1 --ioengine=libaio`，
目标为 rootfs 上一个 512 MiB 文件的 256 MiB 区域（绕过页缓存，EE/CH 完全等价）。1 vCPU / 1 GiB。
EE 用 split-irqchip；CH v55 默认。取两轮。

| 测试 | easyemu | cloud-hypervisor | 差距 |
|---|---|---|---|
| seqread 1M qd16 | ~3.5 GiB/s (280 µs) | ~10.9 GiB/s (25 µs) | **3.1×** |
| seqwrite 1M qd16 | ~1.8 GiB/s (547 µs) | ~3.7 GiB/s (57 µs) | **2.0×** |
| randread 4k qd32 | ~145 MiB/s | ~870 MiB/s | **6.0×** |
| randwrite 4k qd32 | ~145 MiB/s | ~837 MiB/s | **5.8×** |
| seqread 1M qd1 | ~3.1 GiB/s | ~3.9 GiB/s | 1.25× |
| randread 4k qd1 | ~135 MiB/s | ~147 MiB/s | ~1.1× |

**关键结论（修正了此前"每请求 exit/syscall 是主因"的假设）**：
- **qd=1 时几乎打平（1.1–1.25×）** → 单请求的 KVM exit + pread 开销**不是**主要瓶颈。
- 差距只在 **qd≥16** 时出现（3–6×）→ 根因是 **easyemu 串行服务 virtqueue**：`process()` 一次只
  发一个 pread/pwrite，深度队列完全无并发；CH 用运行时（io_uring）让多请求同时在飞。
- qd16 的 avg 延迟 280 µs vs 25 µs，正是串行排队的直接后果：第 16 个请求要等前 15 个做完。

**优化方向（P1）**：把 virtio-blk 的 I/O 从 vCPU 线程的同步路径移出，改为「drain 一次拿 N 个链 →
批量提交（libaio/io_uring）→ 完成回填 used ring + 注入一次 IRQ」。这才是 qd 高时该有的行为，
也是 CH/FC 命中高带宽的原因。

### 6. virtio-blk 异步完成（io_uring）——P1 实测

第 5 节结论：qd1 打平、qd≥16 差 3–6×。chains-per-notify 直方图揭示真正原因：guest 几乎总是
**每次 QUEUE_NOTIFY 只交 1 个链**——因为 easyemu 在 notify 里**同步**做完 pread，vCPU 线程被
阻塞，guest 根本攒不出队列深度。所以瓶颈不是「每请求 exit/syscall」，而是**完全没有 I/O 并发**。

修复（`1cec071`）：给 virtio-blk 一个 io_uring，完成 eventfd 注册进 VM 已有的 epoll；**大请求
（≥16 KiB）异步**：
- QUEUE_NOTIFY 只提交 SQE 就返回，vCPU 回 guest 继续发下一个请求 → 真正的队列深度；
- 每轮循环 `blk.poll()` 收割 CQE（按 user_data=head 匹配）、回填 used ring + 注入 IRQ，并顺带提交
  新到达的链；io_uring 完成会唤醒 epoll 线程 → SIGUSR1 → vCPU 退出 KVM_RUN，HLT 等待 I/O 的 guest
  在 I/O 完成的瞬间被唤醒（不吃 timer tick 延迟）。
- 只对大请求走异步：**4 KiB 小请求异步更差**（eventfd+poll 往返压过了它本就很低的延迟，qd1 4k 随
  机慢约 2×），所以小请求保持内联 pread。

实测（fio，同一 Debian 13 镜像）：
| 测试 | 之前 | 现在 | CH |
|---|---|---|---|
| seqread 1M qd16 | ~3.5 GiB/s (280µs) | **~4.7–6.3 GiB/s (41µs)** | ~10.9 |
| randread 4k qd32 | 146 MiB/s | 145（维持，无回退） | ~870 |
| randread 4k qd1 | 136 | 133（维持） | ~147 |
| 启动 | LOGIN | Linux / FreeBSD -smp2 仍 LOGIN | — |

**仍待解决**：4k 随机 qd≥32 仍 ~145 vs CH ~870。要让小随机也异步，需要「批量等待 / SQPOLL」设计
（每完成一次就唤醒的代价对 4k 太高）。大块顺序 I/O 已大幅接近 CH。

### 7. virtio-blk 深挖：瓶颈定位到「请求间空档」而非磁盘或队深

用 fio 在 guest 内打印 `IO depths`（而非只看带宽）后，事实被彻底厘清：
- **guest 确实并发**：`IO depths: 32=100%` —— guest 块层同时有 32 个请求在飞，不是串行。
- **但我们的设备每次 QUEUE_NOTIFY 只收到 1 个链**（直方图 `{1: 197955, ..., 32: 7}`）。
- **磁盘已是最优**：host 直测 io_uring **O_DIRECT qd32 = 14.9 GiB/s**（buffered 只有 5.65），已接入
  零拷贝 O_DIRECT（100% 的 1M 请求 4K 对齐）。
- **端到端只有 ~5.5 GiB/s / avg 38µs**：5500 req/s × 38µs = 0.2，说明**每个请求之间有 ~140µs 空档**。

结论：差距不在磁盘（O_DIRECT 已最优）、不在队深（guest 有 32）、不在单请求延迟（38µs 很好），
而在**请求与请求之间的空档**——一个 I/O 完成后，guest 要等：vCPU 退出 KVM_RUN → epoll 线程被
completion eventfd 唤醒 → SIGUSR1 → vCPU 重新进入 → poll 回填 used → signal_msi 注入 → guest
才发下一个。CH 把这步压到 ~65µs（15 GiB/s）。

**已尝试但无效**：专用 io_uring worker 线程（提交即返回、worker 批量 submit_and_wait、完成回填
used）。它把 avg 降到 38µs，但端到端带宽不变（~5 GiB/s）——因为 guest 每 notify 只给 1 个，worker
同样一次等 1 个，跨线程还多一跳。已回退，保留更简单的 O_DIRECT 版。

**下一步方向**（未做，需更大改动）：让完成注入不经 vCPU 退出——worker 回填 used ring 后，用
**KVM_IRQFD**（而非 signal_msi + 唤醒链）直接触发 guest 中断；或让 vCPU 在 `drive_irq_lines` 里
**主动轮询 avail ring 并提交**（即使 guest 没 notify），把请求间空档压掉。

### 8. 下一步重构的地基已验证（ioeventfd / irqfd 在 split 下可用）

第 7 节定位到瓶颈是「每个 I/O 之间 vCPU 退出→唤醒→回填→注入」的 ~140µs 空档。要消除它，CH 的做法是
**guest 的 kick 和 device 的完成都不经过 vCPU 线程**：
- **KVM_IOEVENTFD**：把 blk 的 QUEUE_NOTIFY MMIO 地址（0xfeb00050）注册成 ioeventfd，guest 的 kick
  由内核直接投递到 userspace eventfd，**不产生 vCPU MMIO exit**。
- **KVM_IRQFD**：worker 完成 I/O 后写 irqfd，内核直接把中断送进 LAPIC，guest 被唤醒，**vCPU 不用退出
  到用户态**。

**已实测验证（本机 split-irqchip）**：
- `vm.register_ioevent(efd, Mmio(0xfeb00050), NoDatamatch)` 注册成功；用 NoDatamatch 时 guest 的 kick
  被内核吸收（guest 在首个磁盘 I/O 处停住 → 证明拦截生效；datamatch=0xFFFFFFFF 时不拦截、guest 正常
  启动 → 证明只对匹配写生效）。
- `EASYEMU_BLK_IRQFD` 实验：blk 完成用 irqfd 注入（而非 signal_msi），guest 正常跑到 login + fio 完成
  （6123 MiB/s），证明 **split 模式下 irqfd 能投递**。

**完整 pipeline（下一步，需较大重构且已定位清楚）**：
1. VM 启动时注册 blk NOTIFY 的 ioeventfd + blk GSI 的 irqfd。
2. 一个 **blk worker 线程**独占队列（descriptor/avail/used 游标）、disk、io_uring：
   - 阻塞在 ioeventfd 上；被 kick 唤醒后 `collect_avail` → 批量 `io_uring` 提交 →
     `submit_and_wait` 批量等 → **自己 `add_used` 回填 + 写 irqfd**。
3. vCPU 线程只负责 MMIO 配置（QueueNum/Ready/地址）转交给 worker；**完成路径零 vCPU 退出**。

注：当前 HEAD 保留已验证可靠的 O_DIRECT 版（~6 GiB/s）；上述 worker 是追平 CH(~15) 的完整方案，
机制已验证，剩下是队列所有权从 vCPU 线程迁移到 worker 的工程实现。

### 9. 更正：split 下 KVM_IOEVENTFD 实际不投递 kick（第 8 节结论作废）

第 8 节曾据「NoDatamatch 时 guest 停住」判断 ioeventfd 能在 split 下拦截 kick。**这是误判**：那次
guest 停住是写被吞掉、但 **KVM 并没有把 kick 投递到 eventfd**。进一步实测（worker 完整实现后）：
```
blk ioeventfd read failed r=-1 err=Resource temporarily unavailable (EAGAIN)   ← 满屏
```
即 eventfd 计数器始终为 0——**split-irqchip 下 KVM_IOEVENTFD 在 MMIO NOTIFY 地址上不 signal 用户态
eventfd**（很可能因为 split 路由把该 GSI 的投递路径换掉了），guest 停在首个磁盘 I/O。

因此「worker 经 ioeventfd 收 kick、经 irqfd 完成、零 vCPU 退出」这条路**在当前 split 配置下不成立**，
已回退，未合并。irqfd 注入本身是可用的（第 8 节那条实测 6123 MiB/s 有效），问题只在 ioeventfd 这一
半。

**仍成立的成果**：O_DIRECT 零拷贝快路径（8769009）、去掉 200 万次空转（defe4be）、以及「guest 每
notify 只发 1 个、瓶颈是请求间 vCPU 往返」的完整定位（第 7 节）。当前 HEAD 稳定 ~5.5–6 GiB/s。

**若要继续追平 CH**，可行方向变为：在非 split（in-kernel IOAPIC0）下启用 ioeventfd+irqfd worker
（届时 ioeventfd 才会投递），或改用 virtio **vhost-kernel**（`/dev/vhost-vsock` 式的内核态后端，根本
不走用户态 kick）——后者是 CH/FC 高性能的另一条真实路径，但对本项目是更大改动。

### 10. 更正第 9 节 —— ioeventfd 在 split 下**可用**（关键是用 datamatch 让 len==4）

第 9 节结论错误，真正原因是两个叠加的坑：

1. **`register_ioevent` 的 `len` 由 datamatch 的类型决定**。用 `NoDatamatch`（size 0）→ `len=0`，KVM 对 MMIO 只匹配 4 或 8 字节写，**len=0 永不命中**（这是最初"EAGAIN、不投递"的真因）。改用 `datamatch = 0u32` → `len=4`，正好匹配 guest 写 QUEUE_NOTIFY 的 4 字节值 0（队列 0）。实测：`PROBE ... DELIVERED kicks=1000`，split 下 ioeventfd **正常投递**。**CH 默认 split 能用，我们当然也能**。

2. **我的性能测试配置本身错了**：`acpi=off` 时这台 Linux bzImage **根本没有 virtio-blk 设备**（0 次 blk MMIO 寄存器写 → VFS "unable to mount root"），所以 worker 当然不工作。**Linux 一直该用 acpi=true（virtio 在 GSI 24+，经 ioapic2 MSI）**。

**结论**：ioeventfd 投递机制在 split 下成立，可用。真正的 worker 端到端实现要针对 **acpi=true / GSI≥24** 布局：完成注入走 `inject_irq`（ioapic2 MSI，需 VmFd+RTE）而非 irqfd。这是一条可行但需要把 GSI≥24 的 MSI 路由交给 worker 的较大改动。当前 HEAD 仍是可靠的 O_DIRECT 版（~6 GiB/s），worker 大改未合并。

### 11. worker 尝试的最终状态（未合并，已回退）

按正确配置（acpi=true、Linux bzImage 用 GSI5 走 split ioapic0）重做了 worker（`virtio_blk_worker.rs`），
把机制逐层验证到：

- ioeventfd（`datamatch=0u32`, len=4）**确实投递** kick（probe `DELIVERED kicks=1000`）。
- worker 阻塞收到 kick、`q.iter` 拿到链、io_uring **读成功**（实测 `cqe result=1024 ok=true`，正是 ext4
  superblock @ sector 2）。
- worker 正确 `add_used` 回填、`msi_for_gsi` 得到正确路由 `(0xFEE00000, vec=33)`。

**卡住的点**：guest 拿到第一个完成（superblock 读成功）后**不再发第 2 个 I/O**。三条完成注入路径都试过：
① worker 直接 `KVM_SIGNAL_MSI`；② worker 写 irqfd；③ worker 置 flag 让 vCPU `inject_irq`（已验证的路径）。
**都只推进到 1 个 I/O**。说明用于「完成通知」的这条 IRQ 没能让 guest 的 virtio-blk 驱动继续取下一个请求
——很可能是 worker 用它**自己的 `virtio_queue::Queue`** 消费 avail / 回填 used，与 vCPU 侧 `Ring` 的
used-event-index（`VIRTQ_USED_F_NO_NOTIFY` / event suppression）或 avail 游标存在语义差异，导致 guest 的
blk-mq 认为队列仍未空出。

**结论**：机制全部可行（split 下 ioeventfd/irqfd/signal_msi 都能用），只差「worker 独占队列」这最后一
环的队列语义对齐。已回退，未合并；HEAD 仍是可靠 O_DIRECT 版（~6 GiB/s）。下次从「让 worker 复用
`virtio_ring::Ring` 而非另建 Queue，或严格对齐 used flags/event-idx」入手即可。

### 12. 决定性对比：guest 侧并发相同（qd32），差距全在 VMM 每 I/O 处理速度

用**完全相同**的 Debian 镜像 + fio 脚本（`--direct=1 --ioengine=libaio --rw=read --bs=1M --iodepth=32`，单 vCPU），
分别跑 cloud-hypervisor 和 easyemu，读 guest 内 fio 打印的 `IO depths`：

| | easyemu (mmio) | easyemu (pci) | cloud-hypervisor |
|---|---|---|---|
| READ bw | ~4.9–5.7 GiB/s | 5.66 GiB/s | **19.3 GiB/s** |
| IOPS | ~4900–5659 | 5659 | **19800** |
| **IO depths** | **32=100%** | **32=100%** | **32=100%** |

**关键结论**：guest 的块层并发**我们和 CH 都是 qd32=100%**（不是"guest 只发 1 个"）。所以之前"guest depth-1"的
判断对**块层**是错的——guest 确实有 32 个 in-flight。差距是**每个 I/O 的 VMM 处理速度**：我们 5659 IOPS
= 177µs/请求，CH 19800 = 50µs/请求。host 直测 O_DIRECT qd32 = 14.9 GiB/s(14900 IOPS, 67µs)。

所以：**传输层（mmio vs pci）几乎无差别（5.0 vs 5.7）**；差距是 VMM 每请求 ~110µs 的固定开销
（vCPU exit + 队列处理 + 完成注入），CH 只有 ~50µs（ioeventfd 收 kick、完成直接注入，vCPU 不 per-I/O 退出）。

worker 版虽把 I/O 移到独立线程（能 boot 到 login），但实测更慢（3.9 vs 4.9），因为它**每条 kick 只拿到 1 个
请求就 `submit_and_wait` 1 个**——串行退化。要兑现 worker 的收益，必须让它**在 submit 前攒一批**（例如收到第
一个 kick 后再等极短/非阻塞多收几轮 avail，或 io_uring 用 `IORING_SETUP_SQPOLL` + 持续灌），而不是来一个等一个。
这是明确的下一步，但需要仔细处理攒批时延与 guest 饥饿的平衡。

### 13. 最终根因定位：完成通知的 ACK 往返（我们 INTx/mmio，CH 用 MSI-X）

我们的 virtio-pci-blk **没有实现 MSI-X**（`msix_config = 0`），走 **INTx + ISR/INTERRUPT_ACK**；virtio-mmio 也是
每次完成让 guest 读 `INTERRUPT_STATUS`、写 `INTERRUPT_ACK`（**两次额外 MMIO exit / 完成**）。cloud-hypervisor 的
virtio-blk 用 **MSI-X**：每队列一个 MSI-X 向量，完成时一次性注入，guest **无需读 ISR/写 ACK**。

这正好解释 177µs（我们）vs 50µs（CH）每 I/O 的固定差，且解释了为何异步/worker（只改"谁来等 I/O"）收效甚微——
开销不在等待，而在**每次完成的 ACK 往返**。

**正确下一步（明确的大改动）**：给 virtio-pci-blk 实现 **MSI-X**（PCI MSI-X capability + 每队列 table/PBA +
`KVM_SIGNAL_MSI` 用 guest 编程的向量），让完成注入零 ACK 往返；这也天然配合 worker（worker 完成即 signal 该
MSI-X 向量）。这是追平 CH 单 vCPU ~19 GiB/s 的关键，而非继续在 mmio/worker 上打转。

当前 HEAD（85148bf）保留可靠 O_DIRECT 版（~5.5–6 GiB/s）。以上为后续独立任务。

### 14. 结论收敛：virtio-mmio 的 ACK 往返是结构性上限；CH 靠 virtio-PCI + MSI-X

把第 13 节再收严：microvm 默认用 **virtio-mmio**，其完成中断是**共享线**，guest 每次完成要读
`INTERRUPT_STATUS`(0x60) 并在需要时写 `INTERRUPT_ACK`(0x64) —— 这让每个 I/O 有固定的 MMIO 往返。
virtio-mmio **没有 MSI-X**，所以这条往返在 mmio 上无法消除。cloud-hypervisor 用 **virtio-PCI + MSI-X**
（每队列独立向量，完成一次性 `KVM_SIGNAL_MSI`，无 ISR/ACK 往返），因此单 vCPU 能到 ~19 GiB/s。

**已交付（默认关闭、零风险）**：可选异步 io_uring worker（`EASYEMU_BLK_WORKER=1`）把 I/O 移出 vCPU 线程，
实测把单 vCPU seqread qd32 从 ~4.9 提到 ~5.8–6.2 GiB/s（+25%）；Linux/FreeBSD 均正常 boot；147 测试通过。

**要真正追平 CH 的路径（架构级，未做）**：让 microvm 的磁盘走 **virtio-PCI + 实现 MSI-X**（现有
`virtio_pci_blk` 尚无 MSI-X，`msix_config=0`，走 INTx）。需要：PCI MSI-X capability(0x11) + BAR 内的
MSI-X table（guest 编程 addr/data/vector）+ 完成时用 guest 编程的向量 `KVM_SIGNAL_MSI` + `take_pending_msi`
接现有 `drain_pci_msi`。这是明确但工程量较大的一步，且需要重新验证 guest 枚举/boot。

综合：virtio-blk 的性能优化已到「mmio 结构性上限 + worker 增 25%」的阶段性结论；再往上必须换 PCI+MSI-X。

### 15. MSI-X 尝试结果（未合并）：内核看到 cap 但不启用

给 `virtio_pci_blk` 加了 MSI-X：cap(0x11) 放在配置空间 0x40、BAR0 里放 MSI-X table、common-cfg 的
`msix_config`/`queue_msix_vector`、完成走 `take_pending_msi`→`KVM_SIGNAL_MSI`。已修好 BAR0 非 2 的幂
（0x5000→0x8000）导致的 "map virtio out of range" 和读配置时设备 override 被绕过的问题。

**但 guest 内核看到 0x11 cap（读了 0x40/0x41 后继续走链）却不去读 0x42-0x45 的 msg_ctrl/table，即
直接放弃 MSI-X**，完成仍走 INTx（日志 `PCI INT A: no GSI`，且 INTx 在本桥下也无路由）。说明内核的
`pci_msi_supported`/MSI 域判定拒绝了我们的 MSI-X——这通常需要**根复合体/ACPI 正确呈现 MSI 支持**
（MCFG、_PRT、host bridge 的 MSI capability 等），是比"设备加个 cap"深得多的 PCI/ACPI 工程。已回退该
实验（未合并），避免半成品。

**阶段性最终状态**：worker（+25%，opt-in）已合并；再往上要正经做 PCI MSI 基础设施（或直接换 virtio-mmio
上不可能、只能靠更大 qd 掩盖开销）。这是一块明确的、量级较大的后续工程。
