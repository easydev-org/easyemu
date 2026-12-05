//! A legacy Intel MultiProcessor (MP) specification table for non-ACPI guests.
//!
//! WHY: the NetBSD `MICROVM` kernel is built with "ACPI IS DISABLED AS FIRECRACKER DOESN'T SUPPORT
//! IT, USE LEGACY MP TABLES INSTEAD" (its own config header). It finds the ioapic and the virtio-mmio
//! transports only through an MP table. A Linux guest uses our ACPI tables; a NetBSD/FreeBSD guest
//! uses this. Both can be present at once - a guest reads whichever it is built for.
//!
//! LAYOUT (Intel MP spec 1.4): a 16-byte "MP Floating Pointer Structure" (signature `_MP_`) whose
//! `physptr` points at a variable-length configuration table (signature `PCMP`, a 44-byte header
//! followed by processor/bus/ioapic/intsrc/lintsrc entries). Both are checksummed to zero.
//!
//! We place the whole thing in the BIOS area near 0xF0000, which every legacy-MP guest scans for the
//! `_MP_` signature. MEASURED: without this NetBSD never enumerates mainbus/ioapic and cannot find
//! its root disk.

use std::mem::size_of;

use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

use crate::VmmError;

// ---- MP spec constants ---------------------------------------------------------------------------
const SMP_MAGIC_IDENT: [u8; 4] = *b"_MP_";
const MPC_SIGNATURE: [u8; 4] = *b"PCMP";
const MPC_SPEC: u8 = 4;
const MPC_OEM: [u8; 8] = *b"EASYEMU ";
const MPC_PRODUCT_ID: [u8; 12] = *b"000000000000";

const MP_PROCESSOR: u8 = 0;
const MP_BUS: u8 = 1;
const MP_IOAPIC: u8 = 2;
const MP_INTSRC: u8 = 3;
const MP_LINTSRC: u8 = 4;

const CPU_ENABLED: u8 = 1;
const CPU_BOOTPROCESSOR: u8 = 2;
const CPU_STEPPING: u32 = 0x600; // Skylake-Client family 6 model 94 stepping 3 -> 0x6xx
const CPU_FEATURE_APIC: u32 = 0x200;
const CPU_FEATURE_FPU: u32 = 0x001;
const APIC_VERSION: u8 = 0x14;
const IO_APIC_DEFAULT_PHYS_BASE: u32 = 0xFEC0_0000;
const APIC_DEFAULT_PHYS_BASE: u32 = 0xFEE0_0000;
const MP_IRQPOL_DEFAULT: u16 = 0;
const MPC_APIC_USABLE: u8 = 1;
const BUS_TYPE_ISA: [u8; 6] = *b"ISA   ";
const MP_INT: u8 = 0; // mp_irq_source_types
const MP_ExtINT: u8 = 3;
const MP_NMI: u8 = 1;

/// Where the configuration table is written (page-aligned, inside the BIOS scan window).
const MPC_TABLE_ADDR: u64 = 0xF_1000;
/// Where the floating pointer is written (16-byte aligned, scanned by legacy-MP guests).
const MP_FP_ADDR: u64 = 0xF_0000;

// ---- Raw structures (repr(C), exactly as the mp spec / Firecracker's bindings) ------------------
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct MpfIntel {
    signature: [u8; 4],
    physptr: u32,
    length: u8,
    specification: u8,
    checksum: u8,
    feature1: u8,
    feature2: u8,
    feature3: u8,
    feature4: u8,
    feature5: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct MpcTable {
    signature: [u8; 4],
    length: u16,
    spec: u8,
    checksum: u8,
    oem: [u8; 8],
    productid: [u8; 12],
    oemptr: u32,
    oemsize: u16,
    oemcount: u16,
    lapic: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct MpcCpu {
    type_: u8,
    apicid: u8,
    apicver: u8,
    cpuflag: u8,
    cpufeature: u32,
    featureflag: u32,
    reserved: [u32; 2],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct MpcBus {
    type_: u8,
    busid: u8,
    bustype: [u8; 6],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct MpcIoapic {
    type_: u8,
    apicid: u8,
    apicver: u8,
    flags: u8,
    apicaddr: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct MpcIntsrc {
    type_: u8,
    irqtype: u8,
    irqflag: u16,
    srcbus: u8,
    srcbusirq: u8,
    dstapic: u8,
    dstirq: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct MpcLintsrc {
    type_: u8,
    irqtype: u8,
    irqflag: u16,
    srcbusid: u8,
    srcbusirq: u8,
    destapic: u8,
    destapiclint: u8,
}

fn checksum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |a, &b| a.wrapping_add(b))
}

/// Serialize a `#[repr(C)] Copy` struct to its bytes (all our structs are plain POD).
fn as_bytes<T: Copy>(v: &T) -> Vec<u8> {
    // SAFETY: every T used here is a plain #[repr(C)] struct of integers; any bit pattern is valid.
    unsafe { std::slice::from_raw_parts(v as *const T as *const u8, size_of::<T>()) }.to_vec()
}

/// Build and install the MP table (floating pointer at 0xF0000, config table at 0xF1000).
/// `ncpus` processors, one ISA bus, one ioapic, legacy IRQ routing 0..=15, and the two LINT entries.
/// When `virtio_gsi_base >= 24`, a SECOND IOAPIC (GSI base 24 at 0xfed00000, matching qemu microvm)
/// is declared, so a guest that established a virtio IRQ >= 24 routes it to IOAPIC2 (which our
/// userspace model delivers) instead of writing an out-of-range RTE on IOAPIC0.
pub fn install(mem: &GuestMemoryMmap, ncpus: u8, virtio_gsi_base: u32) -> Result<(), VmmError> {
    let ioapicid: u8 = ncpus.wrapping_add(1);
    let gsi_legacy_end: u8 = 15;
    let have_ioapic2 = virtio_gsi_base >= 24;

    // ---- configuration table body ----
    let mut body: Vec<u8> = Vec::new();

    for cpu_id in 0..ncpus {
        let cpuflag = CPU_ENABLED | if cpu_id == 0 { CPU_BOOTPROCESSOR } else { 0 };
        let e = MpcCpu {
            type_: MP_PROCESSOR,
            apicid: cpu_id,
            apicver: APIC_VERSION,
            cpuflag,
            cpufeature: CPU_STEPPING,
            featureflag: CPU_FEATURE_APIC | CPU_FEATURE_FPU,
            reserved: [0; 2],
        };
        body.extend_from_slice(&as_bytes(&e));
    }
    {
        let e = MpcBus {
            type_: MP_BUS,
            busid: 0,
            bustype: BUS_TYPE_ISA,
        };
        body.extend_from_slice(&as_bytes(&e));
    }
    {
        let e = MpcIoapic {
            type_: MP_IOAPIC,
            apicid: ioapicid,
            apicver: APIC_VERSION,
            flags: MPC_APIC_USABLE,
            apicaddr: IO_APIC_DEFAULT_PHYS_BASE,
        };
        body.extend_from_slice(&as_bytes(&e));
    }
    // Second IOAPIC (qemu microvm's default: IO_APIC[1] at 0xfed00000, GSI base 24). A guest that
    // established a virtio IRQ >= 24 (e.g. NetBSD/MICROVM with `virtio_mmio.device=...:24`) then
    // programs IOAPIC2's RTE, which our userspace ioapic2 model delivers as an MSI — instead of
    // writing an out-of-range RTE on IOAPIC0 (pins 0-23) that is silently dropped.
    let ioapic2id: u8 = ioapicid.wrapping_add(1);
    if have_ioapic2 {
        let e = MpcIoapic {
            type_: MP_IOAPIC,
            apicid: ioapic2id,
            apicver: APIC_VERSION,
            flags: MPC_APIC_USABLE,
            apicaddr: 0xFED0_0000,
        };
        body.extend_from_slice(&as_bytes(&e));
    }
    // Legacy ISA IRQ routing (INT entries), matching kvm_setup_default_irq_routing(). virtio-mmio
    // lines (GSI 5..7 in the acpi=off layout) are LEVEL-triggered, so mark those level (MP irqflag
    // bit1); the rest stay bus-default (edge). Without level, NetBSD/FreeBSD program the line as edge
    // and miss a still-asserted virtio completion.
    // Legacy ISA IRQ routing (INT entries), matching kvm_setup_default_irq_routing(). Keep bus-default
    // (conforming) flags: NetBSD's MP parser rejects explicit level/trigger encodings (it panics on
    // "unknown MPS interrupt trigger"), and the guest programs the virtio IOAPIC RTE itself anyway.
    for i in 0..=gsi_legacy_end {
        // virtio-mmio lines (GSI 5..7 in the acpi=off layout) are LEVEL-triggered. NetBSD's
        // virtio_mmio calls intr_establish(IST_LEVEL) on that IRQ and FAILS ("interrupting on -1")
        // when the MP table declares the line edge-triggered, so it must be level here. MP `irqflag`
        // encoding (Intel MP 1.4): bits 0-1 polarity (0=default,1=high,3=low), bits 2-3 trigger
        // (0=default,1=edge,3=level). Level + active-high = 0b1101 = 13. (A bare 2 sets a reserved
        // polarity and NetBSD panics "unknown MPS interrupt polarity 2", so the field must be exact.)
        let level = (5..=7).contains(&i);
        let flag = if level { 0b1101 } else { MP_IRQPOL_DEFAULT };
        let e = MpcIntsrc {
            type_: MP_INTSRC,
            irqtype: MP_INT,
            irqflag: flag,
            srcbus: 0,
            srcbusirq: i,
            dstapic: ioapicid,
            dstirq: i,
        };
        body.extend_from_slice(&as_bytes(&e));
    }
    // virtio-mmio ISA IRQ -> IOAPIC2 GSI mapping (only when the second IOAPIC is declared). Route the
    // guest's virtio ISA IRQs (24,25,26) to IOAPIC2's pins 0,1,2 (GSI 24,25,26), level-triggered.
    if have_ioapic2 {
        for k in 0..3u8 {
            let src = (virtio_gsi_base as u8).wrapping_add(k);
            let e = MpcIntsrc {
                type_: MP_INTSRC,
                irqtype: MP_INT,
                irqflag: 0b1101, // level, active-high
                srcbus: 0,
                srcbusirq: src,
                dstapic: ioapic2id,
                dstirq: k, // IOAPIC2 local pin k -> global GSI 24+k (NetBSD sums preceding pin counts)
            };
            body.extend_from_slice(&as_bytes(&e));
        }
    }
    // LINT0 = ExtINT (to the 8259), LINT1 = NMI.
    {
        let e = MpcLintsrc {
            type_: MP_LINTSRC,
            irqtype: MP_ExtINT,
            irqflag: MP_IRQPOL_DEFAULT,
            srcbusid: 0,
            srcbusirq: 0,
            destapic: 0,
            destapiclint: 0,
        };
        body.extend_from_slice(&as_bytes(&e));
    }
    {
        let e = MpcLintsrc {
            type_: MP_LINTSRC,
            irqtype: MP_NMI,
            irqflag: MP_IRQPOL_DEFAULT,
            srcbusid: 0,
            srcbusirq: 0,
            destapic: 0xFF,
            destapiclint: 1,
        };
        body.extend_from_slice(&as_bytes(&e));
    }

    // ---- configuration table header ----
    let ioapic_count: u16 = if have_ioapic2 { 2 } else { 1 };
    let virtio_int_count: u16 = if have_ioapic2 { 3 } else { 0 };
    let entry_count = ncpus as u16
        + 1 /* bus */
        + ioapic_count
        + (gsi_legacy_end as u16 + 1)
        + virtio_int_count
        + 2 /* LINT */;
    let total_len = size_of::<MpcTable>() + body.len();
    let mut header = MpcTable {
        signature: MPC_SIGNATURE,
        length: total_len as u16,
        spec: MPC_SPEC,
        checksum: 0,
        oem: MPC_OEM,
        productid: MPC_PRODUCT_ID,
        oemptr: 0,
        oemsize: 0,
        oemcount: entry_count,
        lapic: APIC_DEFAULT_PHYS_BASE,
        reserved: 0,
    };
    let mut table_bytes = as_bytes(&header);
    table_bytes.extend_from_slice(&body);
    // Set the config-table checksum so the whole table sums to 0.
    let sum = checksum(&table_bytes);
    table_bytes[7] = 0u8.wrapping_sub(sum); // mpc_table.checksum is at offset 7
    mem.write_slice(&table_bytes, GuestAddress(MPC_TABLE_ADDR))
        .map_err(|e| VmmError::Memory(e.to_string()))?;

    // ---- floating pointer structure ----
    let mut fp = MpfIntel {
        signature: SMP_MAGIC_IDENT,
        physptr: MPC_TABLE_ADDR as u32,
        length: 1,
        specification: 4,
        checksum: 0,
        feature1: 0,
        feature2: 0,
        feature3: 0,
        feature4: 0,
        feature5: 0,
    };
    let mut fp_bytes = as_bytes(&fp);
    let sum = checksum(&fp_bytes);
    fp_bytes[10] = 0u8.wrapping_sub(sum); // mpf_intel.checksum is at offset 10
    fp.checksum = fp_bytes[10];
    mem.write_slice(&fp_bytes, GuestAddress(MP_FP_ADDR))
        .map_err(|e| VmmError::Memory(e.to_string()))?;

    tracing::info!(
        fp = format!("{:#x}", MP_FP_ADDR),
        table = format!("{:#x}", MPC_TABLE_ADDR),
        len = total_len,
        entries = entry_count,
        "MP table installed (for non-ACPI guests)"
    );
    let _ = header.checksum;
    Ok(())
}
