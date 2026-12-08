# easyemu 部件取舍方案：哪些替换成 Cloud Hypervisor 成熟实现

> 结论先行：**easyemu 不是 Cloud Hypervisor（CH）的 fork**，是一个基于 rust-vmm 的独立精简 VMM。
> 它在"qemu 兼容层"上（固定 Skylake CPU 模型、i8254 PIT/PIC、第二 IOAPIC、modern virtio-pci、
> ACPI/MP table、CMOS/UART/fw_cfg/ACPI-PM）**大多已经自研实现，且思路大体正确**。
> 真正需要换成 CH 的，是**那些 CH 已经因为真实 bug 演进而成熟、而 easyemu 仍停留在旧/简化版
> 的通用件**，尤其集中在：**PCI 配置空间、MSI-X 表布局、virtio 设备 IO 后端、设备/内存/中断抽象**。

判定原则：**"搬数据/协议编码"这类通用件优先用 CH；"兼容语义/机器拓扑/qemu 对齐"这类自研保留。**
但注意：CH 的通用件也带它的隐含假设（见文末「CH 也有坑」），复用时要挑版本、剥离其云假设。

---

## 一、应当舍弃自研 → 换成 CH crate（有代码证据）

### 1. `pci.rs`（674 行自研 PCI 桥）→ 用 CH `pci` crate（`PciConfiguration` / `PciBus` / `pci/msix.rs`）
**证据**：easyemu `pci.rs` 自己手写 type-0 config、BAR sizing 探测（`write 0xFFFFFFFF 读 ~(size-1)`）、
capability 链。这是极其容易写错、且**已经被无数真实 guest 打磨过的**通用件。
**CH `pci` crate 更成熟之处**：完整 `PciConfiguration`（BAR 重定位/64-bit BAR/`move_bar`/capability
链/`BarReprogrammingParams`）、`msix.rs`（MSI-X table/PBA 作为**独立 BAR**、`MsixConfig` 中断状态机）、
`bus.rs`（MMIO/PIO 总线 + 地址路由）。我这几轮在 CH 上验证的就是这套，Linux/BSD/illumos 都能枚举。
**动作**：用 CH `pci` crate 替换 `pci.rs` 的 config/BAR/capability 层；easyemu 只保留"设备注册表 +
把设备换成 `PciDevice` trait"的薄壳。

### 2. `virtio_pci_blk.rs` / `virtio_pci_gpu.rs` / `virtio_pci_net.rs`（各一套手写 modern transport）→ 用 CH `virtio-devices` + `virtio-devices/src/transport/pci_device.rs`
**证据（决定性）**：easyemu 的 `virtio_pci_blk.rs` 把 **MSI-X 表塞在 BAR0 偏移 `MSIX_OFF=0x4000`**
（`const MSIX_OFF: u64 = 0x4000;`，`Bar::mem(BAR0_SIZE=0x8000)`，vendor cap BAR 字段写死 `c[4]=0`）。
**这正是 CH 后来因为 FreeBSD `Unable to map MSIX table` 而修掉的旧布局**——CH 现在把 MSI-X 表/PBA 放进
**专用 BAR3**（见 `virtio-devices/src/transport/pci_device.rs` 的注释 `MSIX_TABLE_BAR_OFFSET` /
`VIRTIO_MSIX_BAR_INDEX=3`）。easyemu 停在旧布局，正是"自研反而不如 CH 成熟"的典型。
**另外**：三套 transport（blk/gpu/net）是**近重复代码**，各自维护 cap 链/queue notify/MSI-X 状态机，
极易漂移；CH 用一套 `VirtioPciDevice` 泛型 transport 复用所有 virtio 设备。
**动作**：virtio-pci 传输层整体换 CH `VirtioPciDevice`；设备逻辑（下面第 7 点）尽量也换。

### 3. `virtio_ring.rs`（370 行自研 split-queue 适配器）→ 用 CH `virtio-queue`（rust-vmm，easyemu 已依赖）
**证据**：easyemu 的 `virtio_ring.rs` 自己也说是"以前三份近重复 walker，现在收敛成对
`virtio_queue::{Queue,DescriptorChain}` 的适配器"。既然底层已是 rust-vmm `virtio-queue`，那这层
**package 逻辑**可以直接用 CH `virtio-devices` 里同样的封装（它把 Queue 生命周期、indirect desc、
notify 全处理好了），省掉自研适配器的维护。

### 4. MSI-X / 中断抽象 → 用 CH `pci/msix.rs` 的 `MsixConfig`
**证据**：easyemu 每个 `virtio_pci_*.rs` 各自维护 `msix_table: [MsixEntry; N]`、`msix_enable`、
`queue_msix_vector`、`irq_pending/deassert` 状态机（见 `virtio_pci_blk.rs` 的若干字段）。三份重复、
且是中断相关的高风险代码。CH `MsixConfig` 是统一实现（mask/pending/PBA/vector 路由），被所有 CH
设备共用。

### 5. 设备/总线/地址抽象 → 用 CH `vm-device` + `vm-allocator`
**证据**：easyemu 在 `lib.rs`（4709 行）里**手写** bus（`bus.rs` 208 行）、MMIO/PIO 路由、
设备 exit 分发（`handle_exit` 一大坨 match）、BAR 地址分配散落。CH 把这些拆成 `vm-device`（Bus/
BusDevice/Resource/IoeventFd 抽象）与 `vm-allocator`（`SystemAllocator`/`AddressAllocator`，PCI MMIO
窗口分配、`move_bar` 地址管理）。这是"机械管线"，CH 版本经受过热插拔/多段 PCI/重定位考验。
**动作**：保留 easyemu 的 `MicroVm::run` 主循环外壳，但**总线/地址分配/设备注册**用 `vm-device`/`vm-allocator`。

### 6. KVM 封装 → 用 CH `hypervisor` crate 的 KVM 后端
**证据**：easyemu 直接用 `kvm-ioctls`/`kvm-bindings`，在 `lib.rs` 里散落地做 CPUID（`cpumodel.rs`）、
irqchip 建立、MSR、vcpu run。CH `hypervisor` crate 把这些**统一成 trait**（`Vm`/`Vcpu`/`Hypervisor`），
并且**正确处理了若干 KVM 边界**（我这几轮在 CH 里验证过的：`enable_split_irq`、`enable_x2apic_api`、
GIC/APIC helper、`get/set_tsc_khz`、MSR 列表）。但见文末：CH 的 CPUID 生成有坑，**CPUID 部分仍自研**。
**动作**：用 CH `hypervisor` crate 的 KVM 后端做 ioctl 封装；**CPU 模型/CPUID 用 easyemu 自己的
`cpumodel.rs`**（它反而比 CH 对——已固定 Skylake + 回填 0x15/0x16 + 门控 TSC_DEADLINE，见第二节）。

### 7. virtio 设备 IO 后端（blk/net/console/fs）→ 用 CH `virtio-devices` + `block`/`net_util`/`rate_limiter` crate
**证据**：easyemu `virtio_blk.rs`（1084）+ `virtio_blk_worker.rs`（296）自己实现 io_uring 异步后端、
请求解析、used-ring；`virtio_net.rs`（822）自实现 tap/队列。CH `virtio-devices/src/block.rs` +
`block/`（io_uring/epoll 后端）+ `net_util`（tap/vhost）+ `rate_limiter`（限速）是**同一套 rust-vmm 血统、
但成熟得多**（多队列、限速、vhost-user、热插拔）。
**动作**：virtio-blk/net 的**设备逻辑与 IO 后端**换 CH `virtio-devices`；easyemu 保留"把设备挂到
自己的机器拓扑 + VNC/输入接线"这一层。

---

## 二、应当保留自研（CH 在这块不是"成熟"，而是"有坑"或"假设不同"）

### 8. `cpumodel.rs`（固定 Skylake-Client-v4 + CPUID 0x15/0x16 回填 + TSC_DEADLINE 门控）★保留★
**证据**：CH 没有命名 CPU 模型，且 `get_supported_cpuid` 的 leaf 0x15/0x16 是全零、CH 不回填
（我实测 CH guest 报 4.98/7.87/43.65/18084 MHz）。easyemu 的 `cpumodel.rs` **恰恰做了 CH 没做的事**：
`add_tsc_timing_leaf(tsc_khz)`、`apply_cpu_model_n(..., tsc_khz)` 把 0x15/0x16 写对，还有
"host leaf 越界清零（LA57 泄漏防护）"。**这是 easyemu 比 CH 成熟的地方，必须保留，不要被"换成 CH"误伤。**

### 9. `pit_pic.rs`（i8254 PIT + i8259）、`ioapic.rs`（第二 IOAPIC + MSI 注入）★保留/合并★
**证据**：CH 本身**没有** i8254 PIT、没有第二 IOAPIC（我这几轮在 CH 上踩的 OpenBSD/illumos 忙循环、
早期 PIT 死循环都要我另补）。easyemu 这两块是**为了 split-irqchip 下 qemu 等价拓扑**专门写的，逻辑合理。
**动作**：保留。仅建议把 PIT/PIC/IOAPIC 的寄存器模型与 CH `devices` crate 的 `i8042`/`serial` 等
放同一套 IO 抽象里（接口统一），不必改算法。**可参考 CH `devices` crate 做代码风格对齐，但别替换实现。**

### 10. `acpi.rs` / `mptable.rs` / `smbios.rs` / `acpi_pm.rs` / `cmos.rs` / `uart8250.rs` / `fw_cfg.rs` / `tpm_tis.rs` ★保留★
**证据**：这些是"机器拓扑/固件契约"，CH 的版本绑死它的 CloudHv 平台假设（极简 DSDT、无 QemuVideoDxe、
LocalX2APIC-only）。easyemu 为 q35/OVMF/BSD 兼容手写的这些小表反而更可控、可审计。
**动作**：保留。可选：用 CH `acpi` crate 的 `Sdt` 序列化小工具替代手写 byte 操作（纯工具，不涉及语义）。

### 11. `microvm` / `pc` 机器定义、`MicroVm::create*`、启动协议（`setup_long_mode`/`setup_pvh_boot`/UEFI reset）★保留★
**证据**：这是 easyemu 的产品核心（microvm + q35/UEFI 双机器、PVH/Linux/UEFI 多启动路径、Windows/macOS
目标）。CH 的机器类型是它自己的（CloudHv/无 UEFI 桌面），替换等于重造。保留主循环外壳，只把
内部总线/设备/内存换 CH crate。

### 12. `virtio_gpu.rs` + `vnc.rs` + `virtio_input.rs` ★保留（但评估借 CH 设备核）★
**证据**：这是 easyemu 的**目标特性**（桌面：virtio-gpu→VNC、键鼠注入）。CH 有 `virtio-devices/src/gpu.rs`
+ `vnc.rs`，血统相同。**权衡**：easyemu 版已能跑 UEFI GOP；CH 版多了 `std_vga`（我这几轮加的）但
其 virtio-gpu GOP 是 `PixelBltOnly`（NetBSD 拒收）。**建议保留 easyemu 的 2D 核 + VNC，把 CH 的
`std_vga.rs`（Bochs VBE，我本轮写的）作为**额外**显示后端**并入**，而不是替换。**

### 13. `snapshot.rs` / `metrics.rs` / `guest_agent.rs` / `agent_reverse.rs` / `share.rs` / `tap.rs` / `disk.rs` / `diskfile.rs` ★保留★
**证据**：产品/运营向（快照、指标、guest agent 反向通道、9p/fuse 共享、tap 管理、qcow2/raw 磁盘）。
CH 有对应件（`vm-migration`、`vm-device`），但接口与 easyemu 的产品语义不同，替换收益低。保留。

### 14. `virtio_balloon.rs` / `nvme.rs` / `ahci.rs` ★保留（可选借 CH）★
easyemu 自研够用。若要更成熟可换 CH `virtio-devices/balloon.rs` 与 CH `devices` 的 NVMe/AHCI，但优先级低。

---

## 三、需要"重写/修正"的（既不是纯换 CH，也不是原样保留）

### 15. virtio-pci 的 MSI-X 布局 ← **必须修**（当前是 CH 已弃用的旧布局）
把 MSI-X 表从 **BAR0 偏移 0x4000** 移到**专用 BAR**（对齐 CH 现在 / qemu 的 BAR4）。这是本轮在 CH 上
验证出的真实兼容点（FreeBSD `Unable to map MSIX table` 的历史修复）。**无论是否换 CH transport，这个
布局本身要改。** 若按第一节整体换 CH `VirtioPciDevice`，则顺带解决。

### 16. virtio-pci 缺少 INTx fallback ← **建议补**
CH 是 MSI-X-only（我这几轮 OpenBSD 卡在 virtio0 attach 的可能诱因之一）。若目标是 BSD/老系统，
给 virtio-pci 一个 INTx 回退路径（qemu 有）。这是"CH 不如 qemu"的点，换 CH 也补不上，需自研补。

### 17. HPET ← **可选补**
qemu q35 有 HPET（`acpihpet0`）；easyemu 无。实测 qemu `hpet=off` 也能过，所以非致命，但某些 guest
的时钟源选择更稳。作为 acpi 拓扑的一部分自研补（CH 也没有，不能靠 CH）。

---

## 四、依赖与构建层面的建议

- **不要引入整个 `vmm` crate**（那是 CH 的机器编排，绑死 CloudHv）。只挑这些 crate 作为依赖/子模块：
  `pci`、`vm-device`、`vm-allocator`、`virtio-devices`、`hypervisor`、`block`、`net_util`、`rate_limiter`。
- `virtio-devices` 依赖 `net_util`/`block`/`rate_limiter`/`vm-migration`/`tracer` 等，会带入一棵依赖树；
  先做**一个设备（virtio-blk）的端到端替换**验证可行性，再推广。virtio-blk 是最独立、最安全的试点。
- easyemu 已有 clippy 策略（`panic=deny`、`undocumented_unsafe_blocks=deny`）——CH 代码风格接近（它就是这个策略的来源），合并摩擦小。

## 五、"CH 也有坑"——复用时要剥离的假设（本轮实测）

复用 CH crate 时，**只取机械件，别把它们对"云/无头/现代 Linux"的假设一起搬进来**：
1. **CPUID**：不要用 CH 的 `generate_common_cpuid`（0x15/0x16 全零、无命名模型）→ 用 easyemu `cpumodel.rs`。
2. **irqchip**：CH 默认 split，且对 x2APIC timer 的处理会让 OpenBSD 走 SELF_IPI 忙循环（我实测 80% CPU）。
   → 保留 easyemu 的 PIT/IOAPIC2，并按 guest 验证 TSC_DEADLINE 真的生效。
3. **virtio**：CH modern-only、MSI-X-only、无 INTx → 如需 BSD/legacy，自研补 INTx。
4. **显示**：CH 的 virtio-gpu GOP 是 PixelBltOnly（NetBSD 拒收）、且 CH 无 std-VGA → 用 easyemu 的 2D 核 +
   CH `std_vga`（Bochs VBE）作补充后端。
5. **固件/ACPI**：别用 CH 的 CLOUDHV.fd 假设；easyemu 自己的 ACPI/MP table 更适合 q35/OVMF。

---

## 六、推荐落地顺序（最小风险）

1. **试点**：把 **virtio-blk** 的设备逻辑 + IO 后端换成 CH `virtio-devices/block.rs` + `block/`，
   复用 easyemu 的 virtio-pci transport（先不改 transport，仅换设备核），跑通一个 Linux 盘。验证可行。
2. **换 transport**：把 virtio-pci 传输层换成 CH `VirtioPciDevice`（顺带修第 15 条 MSI-X 布局）。
   验证 Linux + FreeBSD + NetBSD + OpenBSD（BSD 是 transport 的真正试金石）。
3. **换 pci/bus/内存**：`pci.rs` → CH `pci`；bus/地址分配 → `vm-device`/`vm-allocator`。
4. **换 hypervisor 封装**：`lib.rs` 的 ioctl 直接调用 → CH `hypervisor` KVM 后端；**保留 cpumodel.rs**。
5. **收尾**：补 INTx fallback（若需要 BSD/legacy）、并入 `std_vga`、补 HPET（可选）。
6. 每步都用"qemu 为基线逐项对照"（截图 OCR + kvm_msr/kvm_exit trace + CPU 稳态采样）验收。

---

### 一句话总结
**换 CH 的：PCI 配置空间、MSI-X、virtio 设备与 IO 后端、总线/地址/内存抽象、KVM ioctl 封装。**
**留 easyemu 的：CPU 模型/CPUID、PIT/PIC/IOAPIC、ACPI/MP/SMBIOS/CMOS/UART/fw_cfg、机器拓扑与启动路径、
虚拟显示(VNC/输入)、快照/指标/agent 等产品件。**
**必修：virtio-pci 的 MSI-X 旧布局（BAR0 内嵌）→ 专用 BAR；可选补 INTx 与 HPET。**

## 移植日志：virtio-pci-blk → MSI-X（阶段 1 完成），PCIe/BSD（阶段 2 分析）

### 阶段 1：MSI-X-only virtio-pci-blk（已提交 ce1f8aa / 6c16929）
- MSI-X 表/PBA 放独立 BAR1；config 链首位放 MSI-X capability；`queue_msix_vector` + notify→
  `raise_queue_msix`→`take_pending_msi`→KVM_SIGNAL_MSI。删 INTx（强制 MSI-X-only）。
- 验证：Linux(pc+direct-kernel) `1af4:1042` → BAR0+BAR1 → `/dev/vda` 挂 ext4 root → systemd；
  150 单测通过。单测覆盖 caps 链 / notify 触发 MSI / 未启用不发。

### 阶段 2：让 FreeBSD/BSD 能分配 MSI（分析结论，未完成）
现象（FreeBSD 15.1, pc+UEFI）：
- `virtio_pci0 <VirtIO PCI (modern) Block adapter> mem 0x80008000,0x8000c000 at device 2.0`
  —— BAR0 + 独立 MSI-X BAR1 **都被 FreeBSD 正确枚举**（说明 MSI-X 布局 OK）。
- 但 `virtio_pci0: exhausted all interrupt allocation attempts`；**同机 NVMe 也 `unable to allocate MSI`**。
  → FreeBSD 在 easyemu pc 机上整体分配不到 MSI/MSI-X，是所有 PCI 设备的问题，不是 virtio 布局。

根因（实测定位）：
- easyemu 的 host bridge 是 **conventional PCI**（无 PCIe），所有设备是无 PCIe capability 的端点。
- qemu q35 给设备带 PCIe capability、且 host bridge 是 PCIe root complex，FreeBSD 才走 PCIe MSI-X。
- 尝试 1：在 virtio 设备 config 链**末尾**加 PCIe cap（v2 + link caps）→ OVMF 枚举时直接挂（串口 0 字节）。
- 尝试 2：照抄 Cloud Hypervisor 的精确字节（`PcieCapability`：**v1, endpoint, 其余全 0**，CH 注释明确写
  「唯一目的是让 guest 的 PCI 层看到 PCI-Express 芯片组，FreeBSD 否则拒绝 MSI」）并把它放到 **cap 链首位**
  （CH 的顺序：PCIe 在 0x40 最先，MSI-X 最后）→ **OVMF 仍挂**。
- 结论：**仅有端点 PCIe capability 不够；OVMF 要求承载它的 host bridge / bus 本身是 PCIe（root complex）**。
  在 conventional-PCI host bridge 上挂 PCIe cap 会让 OVMF 的 PciBus 死循环。真正修复必须把
  **host bridge 升级为 PCIe root complex**（端口/总线/设备统一 PCIe 化），即计划里的「移植 CH pci crate」。

下一步（阶段 2 落地）：
1. 用 CH `pci` crate 的 `PciConfiguration` + PCIe root complex/端口模型替换 `pci.rs` 的 HostBridge/总线。
2. 设备侧保留阶段 1 的 MSI-X 独立 BAR + PCIe cap（届时 OVMF 不再挂）。
3. 重测 FreeBSD/NetBSD/OpenBSD 的 MSI-X virtio-blk；再推进 virtio-gpu/net 统一。

### 阶段 2 进展：HostBridge PCIe Root Complex（已提交 f180b9a）+ 新发现的阻塞

**关键突破**：FreeBSD 源码 `pci.c`：`pci_alloc_msix()` 里 `if (pci_msix_blacklisted()) return ENXIO;`，而
`pci_msix_blacklisted()` 在「系统里没有任何 PCIe 设备」时返回真（注释 "assume a PCI-express chipset if we
have at least one PCI-express device"）。所以**只要有一个 PCI 功能带合法 PCIe capability**，FreeBSD 就解除
MSI-X 全局黑名单。

- 给**端点**（virtio 设备）加 PCIe cap（即便照抄 CH 的 v1/全零、放链首）→ **OVMF 枚举时挂死/triple fault**。
- 给 **HostBridge（00:00.0）** 加 **PCIe Root Complex capability（type 4）**（语义正确：root complex 本就
  该带 PCIe RC cap，qemu q35 的 00:00.0 也是 PCIe RC）→ **OVMF 正常启动**。
- 结果（FreeBSD 15.1, pc+UEFI, MSI-X-only virtio-blk）：`virtio_pci0` 枚举（BAR0+独立 MSI-X BAR1）→
  **`vtblk0: <VirtIO Block Adapter>` attach 成功**、读容量 `131072MB`、**MSI-X 分配成功**（不再
  "exhausted all interrupt allocation attempts"）。`error getting device identifier: 45` 是 GET_ID 返回
  UNSUPP（良性，FreeBSD 跳过 ident）。

**新阻塞（与 virtio/MSI-X 无关）**：
- 崩溃栈是 `nvme_ns_construct` → `nvme_ctrlr_start` 页错误。**是 NVMe(dev4) 崩的**：NVMe 只有 MSI、没有
  INTx，在此平台拿不到 MSI → `nvme_ctrlr_start` 空指针。
- 若把 NVMe 去掉、只留 virtio-blk(dev2)，OVMF 进 UEFI Shell 却**找不到可启动卷**——即 **OVMF 的
  VirtioBlkDxe 一直没能绑定 easyemu 的 virtio-blk**（pre-existing，之前都是靠 NVMe 启动才没暴露）。
  FreeBSD 自己的 vtblk 驱动能 attach，但 OVMF 的 VirtioBlkDxe 不行。

**下一步**：
1. 让 OVMF 的 VirtioBlkDxe 能绑定并发布 FS（排查 OVMF 对 modern virtio-blk 的探测要求：feature/device_cfg/
   ISR/revision/class；或对比 Linux/FreeBSD 能 attach 而 OVMF 不能的差异）。这是 pc+UEFI 从 virtio-blk 启动的关键。
2. 或给 NVMe 加 INTx 让 FreeBSD 回退（避免崩溃），保留 NVMe 引导 + virtio-blk 双盘。
3. 之后再推进 virtio-gpu/net 统一到 MSI-X transport、以及 CH virtio-devices/block IO 后端替换。

### 阶段 2：OVMF 绑定 virtio-blk 的定位（关键，EDK2 源码证据）

在 `/root/edk2` 里查上游 OVMF 驱动源码，定位到 OVMF 绑定 virtio 的**真实条件**：

- `OvmfPkg/VirtioPciDeviceDxe/VirtioPciDevice.c` 的 `VirtioPciDeviceBindingSupported()`：
  ```c
  if ((Pci.Hdr.VendorId == VIRTIO_VENDOR_ID) &&
      (Pci.Hdr.DeviceId >= 0x1000) && (Pci.Hdr.DeviceId <= 0x103F) &&
      (Pci.Hdr.RevisionID == 0x00))  // <-- 只接受 LEGACY 0.9.5 区间 + 修订 0
  ```
  → **modern-only 的 0x1042 不在 0x1000..0x103F**，`VirtioPciDeviceDxe` 直接不认。
- `OvmfPkg/VirtioBlkDxe/VirtioBlk.c`：`if (VirtIo->SubSystemDeviceId != VIRTIO_SUBSYSTEM_BLOCK_DEVICE /*2*/) return UNSUPPORTED;`
  → 还要求 **PCI Subsystem ID == 2**。
- OVMF VirtioBlkDxe 用**轮询**（`virtqueue_poll`），不依赖中断 → 理论上 legacy 设备无需 INTx。

**尝试**：把 virtio-blk 做成 **transitional**（device id 0x1001 + rev 0 + Subsystem ID 2 + 在 BAR0 0x00 加 legacy
virtio-0.9.5 寄存器窗口，modern 窗口后移到 0x1000+）→ **OVMF 反而在早期 triple fault**（port 0x92 reset），
且**从未访问 legacy 窗口**（`EASYVBLK` 日志 0 次）。说明问题发生在更早的 PCI 枚举/config 访问阶段，不是
legacy 寄存器读写本身。该 WIP 已 `git stash`（"transitional legacy virtio + subsystem id"），HEAD 保持稳定
（0x1042 modern + HostBridge PCIe RC，Linux/FreeBSD 的 virtblk 均可用）。

**下一步（受控诊断，不要盲改）**：
1. 需要一份 **带 DEBUG 的 OVMF**（`-D DEBUG_ON_SERIAL_PORT=TRUE` 或建 `OvmfPkg` DEBUG），把 OVMF 的
   `VirtioPciDeviceDxe`/`PciBus` 日志打到串口，直接看它为什么跳过/崩在 dev2。
2. 或用本仓库自带的 `CLOUDHV.fd`（edk2 CloudHv，含 QemuVideoDxe）配合 `--firmware` —— 但 CloudHv 平台
   ACPI 假设不同；可考虑给 CloudHv 固件也加 VirtioBlkDxe 再测。
3. 先确认 OVMF 是否枚举到 dev2（在 config 0x00 读处打印 bus/dev/func），再决定走 legacy(0x1001) 还是
   modern 且让 Virtio10Dxe 绑定（modern 需 rev>=1 且 id 0x1040+）。

### 阶段 2：关键修复 + OVMF 枚举停滞的精确定位（EDK2 源码 + 运行时日志）

**修复 1（真 bug，已提交 e5c7687）**：`lib.rs` 里 `VcpuExit::IoIn(addr, data) if tracing::enabled!(DEBUG)`
这个 **debug-only match 分支**会吞掉“所有”端口读，只答串口、其余返回 0xFF——包括 PCI 配置数据口
`0xCFC..0xCFF`。于是**只要开 RUST_LOG=debug，每个 PCI config 读都返回 0xFF（设备不存在），OVMF 看不到任何
PCI 设备**（triple fault / 无 FS）。已删除该短路分支，所有 IN 走真正的处理路径。这是一个会让调试本身破坏
guest 的严重可观测性 bug。

**修复 2（已提交 f180b9a）**：HostBridge（00:00.0）加 PCIe Root Complex capability → FreeBSD 解除 MSI-X
全局黑名单，**FreeBSD 自己的 vtblk 驱动能 attach virtio-blk 并读容量**。

**精确定位的剩余阻塞（运行时实测，非推测）**：在 info 与 debug（修复后）下用 OVMF 跑 pc+UEFI：
- OVMF 只做 **11 次 CF8-读 d=0（host bridge）**，DeviceID 正确读到 0x29C0（`EASYCFC ... -> 0x29c0`）。
- **从不读 d=2（virtio）**；**从不访问 ECAM（0xE0000000）**（`ECAM RD/WR = 0`）；总 MMIO 读只有 2 次（TPM）。
- 结论：**OVMF 的 PciHostBridgeDxe 没有创建根总线 / 没有枚举下游**，所以 VirtioBlkDxe 没有设备可绑，
  落到内置 UEFI Shell。这不是 virtio 设备本身的问题（FreeBSD 的 vtblk 能 attach），而是 **OVMF 需要从
  ACPI（PCI0 的 `_CRS` + MCFG）取得总线号与 MMIO/IO 窗口才会枚举**，而当前的 ACPI 没让 OVMF 建立根桥。
- 旁证：OVMF 早期只读了 `fw_cfg key=0x0`（signature）就停，没读 `etc/acpi/tables`——它对我们的
  fw_cfg/ACPI 加载路径的消费方式与 qemu 不同（qemu 用 QemuFwCfgAcpiPlatform 直接拿 table-loader）。

**下一步（ACPI / fw_cfg 对齐，OVMF 专用）**：
1. 对比 qemu q35 + OVMF 的 `fw_cfg` 文件集与 `etc/table-loader` 内容，确保 OVMF 的 `QemuFwCfgAcpiPlatform`
   确实读取并安装我们的 XSDT/DSDT/MCFG（可能在 DMA vs PIO、或 table-loader 指令格式上有差异）。
2. 或直接确认 OVMF 是否从 MCFG 或 PcdPciExpressBaseAddress(0xE0000000) 枚举 ECAM：给 ECAM 读写加“命中即打印”，
   看是否根本无访问（已观察=0，倾向根桥未建立）。
3. 校验 DSDT 里 PCI0 的 `_CRS`（bus 0 + MMIO 0xC0000000/256MiB + IO 0x600/0x80）是否被 ACPICA/OVMF 正确解析。
4. 回归：Linux(pc+direct) 与 FreeBSD(pc+UEFI, 经 NVMe 或将来经 virtio-blk) 仍能挂载。

注：目前 pc+UEFI 上 FreeBSD 已能“经 OVMF 交棒后由内核自己枚举 PCI”并使用 virtio-blk(MSI-X)——即内核侧完全可用；
卡点是 **OVMF 固件自身**要不要枚举（用于从 virtio-blk 直接引导，以及 Shell 里可见）。

### 阶段 2 续：两组真 bug 修复 + OVMF 绑定最后一环的精确定位

**修复（已提交 5ee1d0f）**：
1. virtio-pci-blk 改 **transitional**（0x1001 + rev0 + subsystem 2 + legacy 0.9.5 寄存器窗口 @BAR0 0x00 +
   modern caps @0x1000+）。Linux 回归通过（仍用 modern caps 挂 /dev/vda）。
2. **OVMF 延迟循环端口 0x0 的读**原来被 `tracing::enabled!(DEBUG)` 门控（debug 才返回递增计数器），
   INFO 下行为不同 → 改为无条件。
3. （本系列早先）删除了 `IoIn`/`IoOut` 的 `if tracing::enabled!(DEBUG)` 短路分支——它们会在开 debug 时吞掉
   **所有**端口读写（PCI config 读全返回 0xFF），使“开日志调试”本身破坏 guest。

**精确定位（运行时实测）**：用 Ubuntu OVMF（`/usr/share/OVMF/OVMF_CODE_4M.fd`，解压确认**含** VirtioBlkDxe +
VirtioPciDeviceDxe）跑 pc+UEFI：
- OVMF 经 **ECAM 完整枚举 dev2**：读到 id=`0x1001`、rev=`0x00`、subsystem=`0x0002`（三者都符合
  VirtioPciDeviceDxe 0x1000..0x103F+rev0 与 VirtioBlkDxe subsystem==2 的条件）；
- **分配了 BAR0=0x80000000、BAR1=0x8000c000，并写了 command(0x04) 使能设备**（13 次）；
- 但 **BAR0 窗口访问次数 = 0**（legacy 窗口和 modern 窗口都没被碰）→ **VirtioPciDeviceDxe 的 Start() 从未执行**
  → VirtioBlkDxe 没有设备可绑 → BDS 只有 "EFI Internal Shell"，`map` 无 FS。
- 即“Supported 匹配条件均满足，但驱动仍未 Start”。这是 OVMF 驱动派发/绑定的最后一环。

**旁证/待办**：我们自己用 edk2 源码 `build -p OvmfPkg/OvmfPkgX64.dsc -b RELEASE` 产出的 OVMF 在 easyemu 上
**早期就 KVM_EXIT_INTERNAL_ERROR（suberror=3，invalid guest state）**，而 Ubuntu 的 OVMF 能跑——说明我们的
VMM 对自编 OVMF 的早期 PEI 状态/指令支持有缺口（另一条线）。

**下一步（定位“为何 Supported 满足却仍不 Start”）**：需要能看 OVMF 内部驱动派发的手段：
- 用 UEFI Shell 的 `drivers`（列已加载驱动）、`devtree`/`dh`（看 dev2 有无 handle、有无 VirtioBlk 子 handle）、
  `connect -r`（重新连接驱动）——可在 Shell 里手工确认 VirtioBlkDxe 是否加载、是否连到 dev2。
- 或修好“自编 OVMF 早期 KVM_EXIT_INTERNAL_ERROR”，用自编 OVMF + 我们加的驱动日志。

### 阶段 2：交互式串口完成（B）+ 用 UEFI Shell 黑盒定位到 VirtioBlkDxe 绑定

**B 已交付**：给 create_pc（pc/UEFI）接上 `serial_in`（此前只 microvm 有），可把字节写入 fifo 打进 COM1，
UEFI Shell 现在能接收并执行命令（已实测成功，提交 00becb6）。

**UEFI Shell 黑盒诊断结果（OVMF pc 机器，serial_in=fifo 交互）**：
- `drivers`：VirtioPciDeviceDxe(58, 状态 D=已驱动)、Virtio10、**VirtioBlkDxe(5A, 状态 ?=未启动)**、
  VirtioNetDxe、VirtioGpuDxe 都已加载。
- `dh -p FA920010-6785-4941-B6EC-498C579F160A`（= gVirtioDeviceProtocolGuid）→ **A1 = Pci(0x2,0x0) 挂载了
  VirtioDevice 协议**，即 **VirtioPciDeviceDxe 成功 Start 了我们的 virtio-blk**。
- `mm -io 0x0CFC`（选中 dev2 0x2C）读到 **`0x00021AF4`** → SubsystemID(0x2E:0x2F)=**0x0002**，正是
  VirtioBlkDxe 要求的 `VIRTIO_SUBSYSTEM_BLOCK_DEVICE`。
- 但 `connect A1` → “No drivers could be connected”；`dh -p BlockIo` → 无 BlockIo handle；`map -r` → Not Found。

**精确剩余问题**：VirtioPciDevice 已绑、SubsystemID=2 正确、VirtioDevice 协议存在，但 **VirtioBlkDxe 没有连接到
该 VirtioDevice**（没有 BlockIo 子句柄，挂不出 FS）。这不是设备标识问题，而是 VirtioBlkDxe 与
VirtioPciDevice 之间的绑定/独占打开（BY_DRIVER）或 Start 阶段的问题，需 OVMF 内部调试进一步确认。

**下一步**：用自编 OVMF（含驱动、可加日志）——但自编 OVMF 目前早期 KVM_EXIT_INTERNAL_ERROR(suberror=3,
invalid guest state)，需先让 easyemu 能跑自编 OVMF；或在 VirtioBlkDxe/VirtioPciDevice 里加打印重编 OVMF。

### 阶段 3：virtio-blk 改为纯 modern（device 0x1042/rev1/subsystem 0x1042）——重大突破

**根因链条（层层剥开，均有实测）**：

1. **OVMF 的 legacy virtio 走 I/O 端口**：`OvmfPkg/VirtioPciDeviceDxe` 通过 `PciIo->Io`（I/O 空间）读写
   legacy 0.9.5 寄存器。我们把 legacy 窗口放在 memory BAR 是错的。→ 重构为 BAR0=I/O BAR(legacy)、
   BAR1=modern memory、BAR2=MSI-X；`pci.rs` 加 `find_io()`，`lib.rs` 的 IoIn/IoOut 路由到 I/O BAR。
   此后 OVMF 能用 legacy virtio 引导 FreeBSD 到用户态，但 legacy 路径会**破坏 guest 内存**（大 I/O 后内核
   panic，fault 地址像 ASCII "sh\0pon\0" 被当指针）。

2. **seg_max 读取 bug**：`legacy_read` 设备配置窗口写 `img[0x14+k]` 读 `img[offset+k]`，索引不一致，使
   `seg_max` 恒为 0 → FreeBSD 报 `fewer than minimum number of segments`。修正为 `img[offset+k]`。

3. **legacy MSI-X 向量寄存器**：实现端口 0x14(config-vector)/0x16(queue-vector)，MSI-X 使能时设备配置偏移
   移到 0x18（`VIRTIO_PCI_CONFIG_OFF`）。修好 FreeBSD 的 `exhausted all interrupt allocation attempts`。

4. **PIO 写后未投递 MSI**：I/O BAR 队列 notify 完成后未调用 `drain_pci_msi()`，补上。

5. **决定性转向“纯 modern”**（对齐 Cloud Hypervisor）：把 virtio-blk 改为 **device id 0x1042，revision 1，
   subsystem id 0x1042**，BAR0=modern 窗口(memory)、BAR1=MSI-X，删除整条 legacy I/O 路径。关键点：
   - OVMF `Virtio10Dxe` 要求 `DeviceId∈[0x1040,0x107F] && RevisionID>=1 && **SubsystemID>=0x40**`
     （`Virtio10.c`）——旧的 subsystem=2 会被拒；Cloud Hypervisor 用 `subsystem_id = device_id`。
   - FreeBSD 的 modern virtio_pci 驱动也会绑定（获得 `VirtIO PCI (modern) Block adapter`）。

**另一处 modern 关键修复**：OVMF `Virtio10Dxe` **读** `queue_size` 学到最大值后**只写 queue_enable，不写回
queue_size**。我们的 `process()` 因 `queue.num==0` 早退 → OVMF 首次读盘永远不完成、卡死 early boot。
修复：`queue_enable` 置位时若 `queue.num==0` 则默认 `QUEUE_MAX`。

**验证结果**：
- **Linux（直连内核 arch）完全正常**：`virtio_blk virtio0 [vda] 137GB`，ext4 挂载 `/dev/vda`，systemd 262 起来。
- **FreeBSD 15.1 现在走 `VirtIO PCI (modern) Block adapter`**（此前是 legacy），能挂 root、
  进多用户（`lo0`/`vtnet0` up，加载内核模块），不再内核 panic。
- 150 个单元测试全过（含改造后的 MSI-X/容量链测试）。

**剩余问题：FreeBSD 停在 init/rc 交接的“串口没有 userland 输出”**。
实测：guest 仍在做大量磁盘读（加载 `/etc/rc.d` 模块，`atkbdc` 探测 0x60/0x64 等），即**内核已进用户态且在跑
rc**；但内核消息（`lo0/vtnet0 up`）之后 **userland 输出不再出现在串口**。对比 qemu：同一块盘 qemu 打印
`Setting hostuuid → fsck → Mounting local filesystems → Starting Network → login:`。
差异点在**控制台路由**：easyemu 暴露了 legacy ISA VGA（FreeBSD 挂 `vtvga0`/`vga0 PNP0900`），`/dev/console`
用户态输出走 VGA（我们看不到），而 qemu 走串口。已排除：磁盘（换 pristine 盘一样）、SMP（1 vCPU 一样）、
PIT/PIC（guest 掩掉 PIC 用 LAPIC timer）、定时器唤醒（已有 SIGUSR1 看门狗）。

**下一步**：改 FreeBSD 控制台到纯串口（loader `console=comconsole` / `boot.config` 或 `hint.uart`），或让
easyemu 不提供 legacy VGA 探测点，使 `/dev/console` 回落串口；同时验证 guest 是否其实已达 login（可读 VGA
文本 framebuffer 取证）。

**顺带**：split-irqchip 下新增独立 host PIT tick 线程 + PIC 向量经 MSI 投递到 BSP LAPIC（i8254 作为时钟源
的 guest 在完全 HLT 时不再饿死）。Linux 回归通过。

**补充诊断（阶段 3 剩余问题定位）**：
- **排除“VGA 抢占控制台”**：用 qemu `-vga std`（带 legacy VGA）跑同一块盘，FreeBSD **仍**能在串口打印
  `Starting Network … login:`（ttyu0）。所以“有 VGA 就把 userland 输出重定向到 VGA”是**错的**——qemu 有 VGA 也走串口。
  真正是 easyemu 侧 guest 停在 init/rc 交接。
- **loader 倒计时异常**：easyemu 下 FreeBSD 引导菜单显示 `Autoboot in -86390 seconds`（负数/巨大），qemu 正常。
  说明 **loader 的时间源（PM timer @0x608 / TSC 差值）在 easyemu 下算出的 delta 不对**（虽仍能 autoboot）。
  这是我们 AMI/ACPI PM timer 或 TSC 语义与 OVMF `MicroSecondDelay` 期望不一致的旁证，值得单独查。
- 已排除：磁盘（pristine 盘同样停）、SMP（1 vCPU 同样停）、PIT/PIC（guest 掩 PIC 用 LAPIC）、看门狗唤醒（已有）。
- **待验证**：guest 是否卡在 `init` 打开 `/dev/console` 或某个 early-rc 设备探测；COM1 的 IRQ4 在 split 下若走
  PIC（而非 IOAPIC0 RTE4）则 `inject_irq(4)` 返回 None、串口 TX 中断不投递——下一步给 GSI4 也加 PIC 路径并实测。

**阶段 3 深挖（init 交接停顿的精确取证）**：
- 实现 `VIRTIO_BLK_T_GET_ID`(type 8)：此前返回 UNSUPP，FreeBSD 记录 `error getting device identifier: 45`
  （非致命，但补齐）。现已返回 "easyemu-vblk0"。
- **关键对比（同一块“全新 convert”盘）**：
  - qemu 打印 `Starting file system checks: /dev/vtbd0p2: FILE SYSTEM CLEAN; SKIPPING CHECKS` → 直接 login。
  - easyemu **根本不打印** `Starting file system checks`，卡在 `Dual Console`/`lo0 up` 之后；同时
    guest **持续大量写盘**（frozen `in`、增长 `out`），写的是 **UFS 目录项**（peek 出 `.`/`..`=0x2e/0x2e，
    d_reclen=12/d_type=4/d_namlen=1），即 fsck/rc 在改写目录。
- **逐字节核对**：我们的 superblock 读取前 512 字节与磁盘**完全一致**（magic 0x19540119 正确、fs_fsmnt="/"），
  排除“读数据损坏”。差异仅在时间戳/校验区（guest 自己写的）。
- 用 `EASYEMU_NO_NIC` 去掉网卡后停顿点从 `vtnet0` 变为 `lo0`——只是改了最后打印的接口，**根因非网卡**。
- 用 `EASYEMU_RIP`（SIGUSR1 采样 RIP）取不到样本：BSP 线程不在可中断的 KVM_RUN 驻留点（在跑），AP 才是忙的。

**结论/下一步**：guest 在内核/userland 里**静默运行并改写目录**但串口无 userland 输出——需要 (a) 抓 VGA 文本
framebuffer 或 (b) 用 FreeBSD kgdb 连上取 RIP/符号，判断到底是 `init/rc` 死循环还是静默 panic 后 dumping core。
这两条都是独立的大工作量。已实现并提交的 modern virtio-blk + GET_ID 是稳定收益（Linux 完全启动、FreeBSD 走 modern）。

**最终取证结论（fs_clean 确认 clean，但仍 fsck）**：
- 逐字节确认 pristine 镜像 superblock `fs_clean=0x01`（clean），qemu 正确 `SKIPPING CHECKS`。
- 我们的 superblock 读取前 512 字节与磁盘**完全一致**，所以不是“读坏”。
- 但 easyemu 下 guest 不打印 `Starting file system checks` 就直接进目录改写风暴、伪装成 fsck。
- 输入无回显（ttyu0 无 getty），确认**未到多用户 login**。
→ 强烈指向：guest 在 rc 早期**静默**走了异常路径（panic/trap 后 dumping，或 init 死循环），需要 VGA 文本
framebuffer 抓屏或 kgdb 才能定论。这是与 virtio-blk 解耦的独立深水区。

**阶段 3 决胜取证（EASYEMU_RIP 采样 + 反汇编）**：
- 用 `EASYEMU_RIP` 在 run loop 每次退出采样 guest RIP（注意：`dbg_env` 在 release 下恒 false，改用真实 env 检查）。
- 停顿点：BSP 100% 停在 **`rip=0xffffffff8099fe67`，cs=0x20、ring=0、IF=1（内核、中断开）**，rsp 在内核栈
  `0xfffffe00...`，多次采样 rsp 略有不同 = 在内核里**循环执行**（非 spinlock、非 HLT）。
- 从磁盘镜像提取内核 ELF（成员在 ~0x61a25000，基址 0xffffffff80200000），反汇编该函数：
  它先 `call [oid+0x18]`（sysctl handler）取字符串，再逐字节比较 **`[str]=='1'`**，再 `strcmp(str,"yes")`、
  `"true"`、`"on"` —— **正是布尔 tunable/sysctl 的解析**（`getenv_boolean`/`sysctl_handle` 同型）。
  这些字符串指针 `0x22e63b`/`0x23a3fd`/`0x2611df` 从镜像读出分别是 **"yes"/"true"/"on"**（已确认）。
- 栈回溯里能看到 **`vtblk_startio`(0x809aa8ca)/`g_disk_start`(0x80ab997c)/`g_io_request`(0x80abcc2c)/`physio`**
  —— 与**之前那次 page fault panic 的调用链完全一致**（`bus_dmamap_load_mem`←`bus_dmamap_load_bio`←`vtblk_startio`）。

**推论**：guest 在 virtio-blk 的 I/O 路径（vtblk/bus_dma）中，反复进入一个布尔解析函数并循环；同一路径此前直接
page fault。强烈指向**我们的 virtio-blk 给 vtblk 的段/描述符信息让 `bus_dmamap_load_bio` 反复重试**（seg_max/
dmamap 段数、或 used-ring 长度不符使 sglist 迭代异常）。

**下一步（最有效）**：实装一个 QEMU-gdbstub 式子集（在 run loop 里处理 gdb RSP 包，支持读寄存器/读内存/
继续），即可用 host 上的 `gdb`+`kgdb` 直接 `bt` 拿到**带符号**的调用栈与变量，一击定位。或退一步：先按
seg_max/dmamap 假设做 A/B（调 seg_max、去 DISCARD/TOPOLOGY/GEOMETRY 特性）验证。
