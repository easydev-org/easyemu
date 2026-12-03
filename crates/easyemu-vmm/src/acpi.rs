//! Minimal ACPI for a microvm, written by hand.
//!
//! WHY HAND-BUILT, NOT A CRATE: the tables a microvm needs are tiny and their layouts are fixed by
//! the ACPI spec (RSDP, XSDT, FADT hardware-reduced, MADT, DSDT). Hand-writing the few hundred bytes
//! is more auditable than bending a general AML builder, and it keeps easyemu's dependency surface
//! small. Each table's checksum is computed so all bytes sum to 0 mod 256 (the classic first bug).
//!
//! WHY ACPI AT ALL: the shared `microvm-bzImage` (Firecracker config) has `CONFIG_VIRTIO_MMIO=y` but
//! NOT `CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES` (VERIFIED). So on x86 the guest learns virtio-mmio devices
//! ONLY from the DSDT (`_HID = "LNRO0005"`). This module builds that.
//!
//! LAYOUT: RSDP at 0xE0000 (where the kernel scans 0xE0000..0xFFFFF for "RSD PTR "), and the rest at
//! 0xE1000: XSDT, FADT, MADT, DSDT, in that order. `build` returns the concatenation plus the RSDP.

pub const RSDP_ADDR: u64 = 0x000E_0000;
pub const TABLES_ADDR: u64 = 0x000E_1000;

/// A virtio-mmio device to describe in the DSDT.
pub struct MmioDev {
    pub uid: u8,
    pub addr: u64,
    pub len: u64,
    pub gsi: u32,
}

pub struct BuiltAcpi {
    pub rsdp: Vec<u8>,
    pub tables: Vec<u8>,
}

fn checksum(bytes: &mut [u8]) {
    let sum: u8 = bytes.iter().fold(0u8, |a, b| a.wrapping_add(*b));
    let fix = (!sum).wrapping_add(1);
    // the checksum byte is at offset 9 for every ACPI table header
    bytes[9] = fix;
}

/// A 36-byte ACPI table header followed by `body`, checksummed.
fn table(sig: &[u8; 4], oem_id: &[u8; 6], oem_table: &[u8; 8], rev: u8, body: &[u8]) -> Vec<u8> {
    let len = 36 + body.len();
    let mut t = Vec::with_capacity(len);
    t.extend_from_slice(sig);
    t.extend_from_slice(&(len as u32).to_le_bytes());
    t.push(rev);
    t.push(0); // checksum placeholder
    t.extend_from_slice(oem_id);
    t.extend_from_slice(oem_table);
    t.extend_from_slice(&1u32.to_le_bytes()); // oem revision
    t.extend_from_slice(b"EASY"); // creator id
    t.extend_from_slice(&1u32.to_le_bytes()); // creator revision
    t.extend_from_slice(body);
    checksum(&mut t);
    t
}

/// Build the tables. `mmio` are the virtio-mmio devices to expose.
/// MCFG (PCI ECAM) description, when the machine has a PCI host bridge.
pub struct Ecam {
    pub base: u64,
    pub bus_end: u8, // last bus in this segment (0 for a single bus)
}

pub fn build(ncpus: u8, ioapic_gsi_base: u32, mmio: &[MmioDev]) -> BuiltAcpi {
    build_with_pci(ncpus, ioapic_gsi_base, mmio, None, None)
}

pub fn build_with_pci(ncpus: u8, ioapic_gsi_base: u32, mmio: &[MmioDev], ecam: Option<Ecam>, pm_tmr: Option<u16>) -> BuiltAcpi {
    let oem_id = *b"EASYEM";
    let ncpus = ncpus.max(1);

    // ---- MADT (APIC): header + [local APIC per cpu] + [IOAPIC] + [IRQ0 override] ----
    let mut madt = Vec::new();
    madt.extend_from_slice(&0xFEE0_0000u32.to_le_bytes()); // local APIC address
    madt.extend_from_slice(&1u32.to_le_bytes()); // flags: PC-AT compat (8259 present)
    for cpu in 0..ncpus {
        // = TYPE 9: PROCESSOR LOCAL x2APIC (the modern structure) ==========================
        // MEASURED: with only a type-0 (xAPIC) LAPIC entry while the guest runs in x2APIC mode, the
        // guest's x2APIC LAPIC timer never fires and the boot parks in HLT at systemd coldplug. QEMU
        // emits type 9 in x2apic mode (hw/i386/acpi-common.c). Type 9 is 16 bytes:
        //   type(1) len(1) reserved(2) x2apic_id(4) flags(4) acpi_uid(4)
        madt.push(9); // type 9
        madt.push(16); // length
        madt.extend_from_slice(&0u16.to_le_bytes()); // reserved
        madt.extend_from_slice(&(cpu as u32).to_le_bytes()); // x2APIC ID
        madt.extend_from_slice(&1u32.to_le_bytes()); // flags: enabled
        madt.extend_from_slice(&(cpu as u32).to_le_bytes()); // ACPI processor UID
    }
    // type 1: IOAPIC
    madt.push(1);
    madt.push(12);
    madt.push(0); // IOAPIC id
    madt.push(0); // reserved
    madt.extend_from_slice(&0xFEC0_0000u32.to_le_bytes());
    madt.extend_from_slice(&ioapic_gsi_base.to_le_bytes());
    // type 2: interrupt source override IRQ0 -> GSI2
    madt.push(2);
    madt.push(10);
    madt.push(0); // bus 0 (ISA)
    madt.push(0); // source IRQ0
    madt.extend_from_slice(&2u32.to_le_bytes()); // GSI 2
    madt.extend_from_slice(&0u16.to_le_bytes()); // flags: conforming
    let madt_tbl = table(b"APIC", &oem_id, b"EASYEMAD", 1, &madt);

    // ---- DSDT: the PCI host bridge + one Device per virtio-mmio ----
    let mut dsdt_body = Vec::new();
    if ecam.is_some() || !mmio.is_empty() {
        // Devices live under \_SB so the OS/firmware PnP enumerates them.
        let mut inner = Vec::new();
        // A PCI host bridge (\_SB.PCI0, PNP0A03) so the guest creates a PCI root bus and its firmware
        // driver can obtain the bus I/O+MMIO windows from _CRS. This must be emitted whenever the
        // machine HAS a PCI bus (ecam present), even with no virtio-mmio devices - the pc machine
        // passes an empty mmio list but still needs PCI0, or PCI enumeration deadloops.
        if ecam.is_some() {
            inner.extend_from_slice(&aml_pci_host_bridge(ecam.as_ref().unwrap()));
        }
        for d in mmio {
            inner.extend_from_slice(&aml_virtio_dev(d));
        }
        let mut scope = Vec::new();
        scope.push(0x10); // ScopeOp
        let content_len = 5 /* NameString "\_SB_" */ + inner.len();
        scope.extend_from_slice(&aml_pkg_length(content_len));
        scope.extend_from_slice(&[0x5C, 0x5F, 0x53, 0x42, 0x5F]); // '\' '_' 'S' 'B' '_'
        scope.extend_from_slice(&inner);
        dsdt_body.extend_from_slice(&scope);
    }
    let dsdt_tbl = table(b"DSDT", &oem_id, b"EASYEMDS", 1, &dsdt_body);

    // Lay out XSDT(computed) -> FADT -> MADT -> DSDT.
    // XSDT lists FADT, MADT, DSDT and (if present) MCFG.
    let n_xsdt = if ecam.is_some() { 4 } else { 3 };
    let xsdt_len = 36 + 8 * n_xsdt;
    let fadt_addr = TABLES_ADDR + xsdt_len as u64;
    // FADT is a fixed 276 bytes (36 header + 240 body).
    let fadt_total = 276usize;
    let madt_addr = fadt_addr + fadt_total as u64;
    let madt_len = madt_tbl.len() as u64;
    let dsdt_addr = madt_addr + madt_len;

    let fadt_tbl = build_fadt(&oem_id, dsdt_addr as u32, pm_tmr);

    // ---- MCFG (PCI ECAM), if a PCI host bridge is present ----
    let mcfg_tbl: Option<Vec<u8>> = ecam.as_ref().map(|e| {
        // struct acpi_mcfg_allocation (16 bytes): base u64, segment u16, bus_start u8, bus_end u8,
        // reserved u32. One allocation for bus 0..bus_end.
        let mut body = Vec::new();
        // ACPI MCFG: 8 reserved bytes BEFORE the first allocation (after the 36-byte SDT header).
        body.extend_from_slice(&[0u8; 8]);
        body.extend_from_slice(&e.base.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes()); // PCI segment group
        body.push(0); // bus start
        body.push(e.bus_end); // bus end
        body.extend_from_slice(&0u32.to_le_bytes()); // reserved
        table(b"MCFG", &oem_id, b"EASYEMCF", 1, &body)
    });
    let mcfg_addr = dsdt_addr + dsdt_tbl.len() as u64;
    let _ = &mcfg_tbl;
    let n_ptrs = if mcfg_tbl.is_some() { 4 } else { 3 };

    // ---- XSDT: header + 64-bit pointers to FADT, MADT, DSDT [, MCFG] ----
    let mut xsdt_body = Vec::new();
    xsdt_body.extend_from_slice(&fadt_addr.to_le_bytes());
    xsdt_body.extend_from_slice(&madt_addr.to_le_bytes());
    xsdt_body.extend_from_slice(&dsdt_addr.to_le_bytes());
    if mcfg_tbl.is_some() {
        xsdt_body.extend_from_slice(&mcfg_addr.to_le_bytes());
    }
    let xsdt_tbl = table(b"XSDT", &oem_id, b"EASYEMXS", 1, &xsdt_body);
    // XSDT length depends on n_ptrs; recompute fadt_addr because xsdt_len changed.
    let _ = n_ptrs;

    let mut tables = Vec::new();
    tables.extend_from_slice(&xsdt_tbl);
    tables.extend_from_slice(&fadt_tbl);
    tables.extend_from_slice(&madt_tbl);
    tables.extend_from_slice(&dsdt_tbl);
    if let Some(m) = mcfg_tbl { tables.extend_from_slice(&m); }

    let rsdp = build_rsdp(&oem_id, TABLES_ADDR);
    BuiltAcpi { rsdp, tables }
}

/// FADT: a hardware-reduced table. The FADT is 276 bytes total (36 header + 240 body) in ACPI 6.x;
/// the DSDT address is at table offset 40 (0x28) and the Flags at 0x70. We zero everything else, which
/// is correct for hardware-reduced ACPI (the PM blocks are ignored).
fn build_fadt(oem_id: &[u8; 6], dsdt_addr: u32, pm_tmr: Option<u16>) -> Vec<u8> {
    let mut b = vec![0u8; 240]; // body
    // DSDT (32-bit) at table offset 40, AND X_DSDT (64-bit) at table offset 0x8C. MEASURED: an ACPI 6.x
    // FADT makes the kernel prefer X_DSDT; leaving it 0 while only DSDT is set meant the DSDT was never
    // found, so PnP saw 0 devices. We set both.
    b[40 - 36..44 - 36].copy_from_slice(&dsdt_addr.to_le_bytes());
    let x_dsdt_off = 0x8C - 36;
    b[x_dsdt_off..x_dsdt_off + 8].copy_from_slice(&(dsdt_addr as u64).to_le_bytes());
    let flags_off = 0x70 - 36; // table offset 0x70 -> body offset 0x4C
    match pm_tmr {
        // The `pc` machine: a FULL (non hardware-reduced) ACPI with a PM timer at `pm_tmr`. OVMF's
        // AcpiTimerLib reads PM_TMR_BLK for its microsecond delay; with HW_REDUCED (PM_TMR_BLK=0) OVMF
        // fell back to reading port 0 and hung. Provide PM1a_EVT/CNT and PM_TMR so it has a real clock.
        Some(port) => {
            // PM1a_EVT_BLK (table 0x38), PM1a_CNT_BLK (0x40), PM_TMR_BLK (0x4C), GPE0_BLK (0x5C).
            b[0x38 - 36..0x3C - 36].copy_from_slice(&0x600u32.to_le_bytes()); // PM1a_EVT
            b[0x40 - 36..0x44 - 36].copy_from_slice(&0x604u32.to_le_bytes()); // PM1a_CNT
            b[0x4C - 36..0x50 - 36].copy_from_slice(&(port as u32).to_le_bytes()); // PM_TMR
            b[0x5C - 36..0x60 - 36].copy_from_slice(&0x620u32.to_le_bytes());       // GPE0
            // Lengths: PM1_EVT_LEN 4, PM1_CNT_LEN 2, PM_TMR_LEN 4, GPE0_LEN 4 (table 0x88..0x8C).
            b[0x88 - 36] = 4;
            b[0x89 - 36] = 2;
            b[0x8B - 36] = 4;
            b[0x8C - 36] = 4;
            // Flags: NOT hardware-reduced (so OVMF uses the PM timer). Set WBINVD (bit 0).
            let flags: u32 = 1 << 0;
            b[flags_off..flags_off + 4].copy_from_slice(&flags.to_le_bytes());
        }
        None => {
            let hw_reduced: u32 = 1 << 20; // HW_REDUCED_ACPI
            b[flags_off..flags_off + 4].copy_from_slice(&hw_reduced.to_le_bytes());
        }
    }
    table(b"FACP", oem_id, b"EASYEMFT", 6, &b)
}

fn build_rsdp(oem_id: &[u8; 6], xsdt_addr: u64) -> Vec<u8> {
    let mut r = Vec::with_capacity(36);
    r.extend_from_slice(b"RSD PTR ");
    r.push(0); // checksum (v1) placeholder
    r.extend_from_slice(oem_id);
    r.push(2); // revision 2 (ACPI 2.0+, has XSDT)
    r.extend_from_slice(&0u32.to_le_bytes()); // RSDT addr (0)
    r.extend_from_slice(&36u32.to_le_bytes()); // length
    r.extend_from_slice(&xsdt_addr.to_le_bytes());
    // extended checksum placeholder
    r.push(0);
    r.extend_from_slice(&[0u8; 3]);
    // v1 checksum over first 20 bytes into byte 8
    let sum1: u8 = r[0..20].iter().fold(0u8, |a, b| a.wrapping_add(*b));
    r[8] = (!sum1).wrapping_add(1);
    // extended checksum over all 36 bytes into byte 32
    let sum2: u8 = r.iter().fold(0u8, |a, b| a.wrapping_add(*b));
    r[32] = (!sum2).wrapping_add(1);
    r
}

/// AML for one virtio-mmio device, hand-emitted with the exact ACPI encodings (no builder crate).
/// `Device(Vxxx){ Name(_HID,"LNRO0005"); Name(_UID,n); Name(_CCA,1);
///               Name(_CRS, ResourceTemplate{ Memory32Fixed(rw, base, len);
///                                            Interrupt(consumer, level, active-high, exclusive, gsi) }) }`
/// A PCI host bridge Device (\_SB.PCI0) with _HID PNP0A03 and a _CRS of bus range + MMIO/IO windows.
/// Linux's ACPI PCI root driver instantiates the root bus from this device; without it the kernel
/// prints "PCI: System does not support PCI" and never enumerates even with a valid MCFG.
fn aml_pci_host_bridge(ecam: &Ecam) -> Vec<u8> {
    // _CRS: BusNumber(0,0), WordBusNumber resource (large item 0x88), Memory32Fixed windows for MMIO,
    // and an I/O port range. A minimal but valid set that Linux accepts:
    //   QWordMemory? use Memory32Fixed for the 32-bit PCI MMIO window (0xC0000000, 256MiB) and the
    //   ECAM window; plus WordIO (0xCF8..0xCFF is legacy config, not a BAR window, so give a small IO).
    let mut res = Vec::new();
    // BusNumber (large item 0x88): len 5 => flags u8, bus_start u8, bus_end u8, reserved u16 (actually
    // the ACPI "Bus Number" resource is: tag 0x88, len 0x0005, then 3 bytes: bus_start, bus_end, flags
    // -- but the standard length is 5 incl. the 2 length bytes? Use the iasl-known layout:
    //   0x88, len=0x05, [bus_start, bus_end, flags, ...]. We emit the 3-byte body padded.
    // Simpler and universally accepted: WordBusNumber (0x88).
    // WordBusNumber (large item 0x88), 13-byte body, exactly as iasl emits:
    //   tag(1) len(2)=0x0d  resource_type(1)=2  gen_flags(1)=0x0c  type_flags(1)=0
    //   gran u16=0  min u16=0  max u16=bus_end  translation u16=0  length u16=(bus_end+1)
    res.push(0x88);
    res.extend_from_slice(&0x0Du16.to_le_bytes());
    res.push(0x02); // resource type: bus number
    res.push(0x0C); // general flags: consume? producer, min/max fixed, pos decode
    res.push(0x00); // type-specific flags
    res.extend_from_slice(&0u16.to_le_bytes()); // granularity
    res.extend_from_slice(&0u16.to_le_bytes()); // min bus = 0
    res.extend_from_slice(&(ecam.bus_end as u16).to_le_bytes()); // max bus
    res.extend_from_slice(&0u16.to_le_bytes()); // translation
    res.extend_from_slice(&((ecam.bus_end as u16) + 1).to_le_bytes()); // length = number of buses
    // NOTE: the ECAM window is described by MCFG, NOT here. Listing it as a _CRS memory window would
    // make Linux allocate device BARs into it (MEASURED: BAR0 landed at 0xb0000000, overlapping ECAM).
    // The PCI MMIO window for device BARs MUST be a movable BRIDGE resource (DWord Memory, tag 0x87,
    // POS_DECODE|MIN_FIXED|MAX_FIXED), exactly as qemu's build_crs emits, NOT Memory32Fixed (0x86,
    // tag = a fixed non-relocatable window). MEASURED: firmware's PCI resource allocator needs the
    // bridge form to place BARs into the window; with a fixed window it re-enumerates the bus forever
    // (BARs assigned outside the declared range). Window: 0x80000000..0xFEBFFFFF (the 32-bit PCI hole
    // below the firmware flash at 0xFFC00000), granularity 0, translation 0.
    {
        // DWord Memory (large item 0x87), exactly as qemu aml_dword_memory(AML_POS_DECODE,
        // AML_MIN_FIXED, AML_MAX_FIXED, AML_NON_CACHEABLE, AML_READ_WRITE, 0, min, max, 0, len):
        //   tag(0x87) len u16 LE(=23)  type(=0 memory) flags(=0x0c: min_fixed|max_fixed|pos) type_flags(=0x01 RW)
        //   gran u16 min u32 max u32 trans u32 len u32
        let win_min: u32 = 0x8000_0000;
        let win_max: u32 = 0xFEBF_FFFF;
        let win_len: u32 = win_max - win_min + 1;
        res.push(0x87);
        res.extend_from_slice(&23u16.to_le_bytes()); // desc length (2 bytes LE)
        res.push(0x00); // resource type: memory range
        res.push(0x0C); // general flags: min_fixed(0x04)|max_fixed(0x08)|pos_decode(0x00)
        res.push(0x01); // type-specific flags: read/write (bit0), non-cacheable (bit1=0)
        res.extend_from_slice(&0u16.to_le_bytes()); // granularity
        res.extend_from_slice(&win_min.to_le_bytes());
        res.extend_from_slice(&win_max.to_le_bytes());
        res.extend_from_slice(&0u32.to_le_bytes()); // translation
        res.extend_from_slice(&win_len.to_le_bytes());
    }
    // I/O port range (large item 0x87 WordIO is complex; use IO (small item 0x47) fixed range
    // 0x1000..0xFFFF). IO small item: tag 0x47, len 7: info(1), min u16, max u16, align u8, len u8.
    res.push(0x47);
    res.push(0x01); // decode=16-bit? info: bit0=decode
    res.extend_from_slice(&0x1000u16.to_le_bytes()); // min
    res.extend_from_slice(&0xFFFFu16.to_le_bytes()); // max
    res.push(0x01); // alignment
    res.push(0x01); // length
    res.push(0x79); res.push(0x00); // EndTag

    // _CRS as a Buffer.
    let mut crs = Vec::new();
    crs.push(0x11); // BufferOp
    let size_obj_len = 2;
    let total = size_obj_len + res.len();
    assert!(total + 1 < 0x40, "PCI _CRS too big");
    crs.push((total + 1) as u8);
    crs.push(0x0A);
    crs.push(res.len() as u8);
    crs.extend_from_slice(&res);

    let mut body = Vec::new();
    // Name(_HID, "PNP0A03")
    body.push(0x08); body.extend_from_slice(b"_HID"); body.push(0x0D);
    body.extend_from_slice(b"PNP0A03"); body.push(0x00);
    // Name(_CID, "PNP0A03") - optional; skip
    // Name(_UID, 0)
    body.push(0x08); body.extend_from_slice(b"_UID"); push_aml_int(&mut body, 0);
    // Name(_CRS, Buffer)
    body.push(0x08); body.extend_from_slice(b"_CRS"); body.extend_from_slice(&crs);

    let name = b"PCI0";
    let content_len = name.len() + body.len();
    let mut dev = Vec::new();
    dev.push(0x5B); dev.push(0x82);
    dev.extend_from_slice(&aml_pkg_length(content_len));
    dev.extend_from_slice(name);
    dev.extend_from_slice(&body);
    dev
}

fn aml_virtio_dev(d: &MmioDev) -> Vec<u8> {
    // ---- _CRS resource template body ----
    let mut res = Vec::new();
    // Memory32Fixed (LARGE resource item, tag 0x86): tag, LENGTH u16 LE (=9), info u8, base u32, len u32
    res.push(0x86);
    res.extend_from_slice(&9u16.to_le_bytes()); // payload length
    res.push(0x01); // info: bit0 = read/write
    res.extend_from_slice(&(d.addr as u32).to_le_bytes());
    res.extend_from_slice(&(d.len as u32).to_le_bytes());
    // Extended Interrupt (LARGE item, tag 0x89): tag, LENGTH u16 LE (=6), flags u8, count u8, irq u32...
    res.push(0x89);
    res.extend_from_slice(&6u16.to_le_bytes()); // payload length (flags+count+one u32 = 6)
    // flags: bit0 consumer=1, bit1 edge=0 (level), bit2 active-low=0 (active-high), bit3 shared=0
    res.push(0x01);
    res.push(0x01); // count = 1
    res.extend_from_slice(&d.gsi.to_le_bytes());
    // EndTag (small item 0x79, 0x00)
    res.push(0x79);
    res.push(0x00);

    // ResourceTemplate is a Buffer(0x11): BufferOp, PkgLength, <integer BufferSize>, bytes.
    // THE BUFFER SIZE IS AN AML INTEGER OBJECT, NOT A RAW BYTE: it carries the 0x0A BytePrefix.
    // MEASURED: writing it as a bare byte made both iasl and the kernel read the buffer contents as
    // AML opcodes ("Notify (Zero, One)"), so `_CRS` failed AE_TYPE and the device never appeared.
    let mut crs = Vec::new();
    crs.push(0x11); // BufferOp
    let size_obj_len = 2; // 0x0A + byte
    let total = size_obj_len + res.len(); // content after the PkgLength bytes
    // 1-byte PkgLength holds values < 0x40 and includes itself: value = total + 1.
    assert!(total + 1 < 0x40, "buffer too big for 1-byte pkglen");
    crs.push((total + 1) as u8); // PkgLength
    crs.push(0x0A); // BytePrefix for the BufferSize integer
    crs.push(res.len() as u8);
    crs.extend_from_slice(&res);

    // ---- the Device body: four Name(...) objects ----
    let mut body = Vec::new();
    // Name(_HID, "LNRO0005")
    body.push(0x08); // NameOp
    body.extend_from_slice(b"_HID");
    body.push(0x0D); // StringPrefix
    body.extend_from_slice(b"LNRO0005");
    body.push(0x00);
    // Name(_UID, n)
    body.push(0x08);
    body.extend_from_slice(b"_UID");
    push_aml_int(&mut body, d.uid as u64);
    // Name(_CCA, 1)
    body.push(0x08);
    body.extend_from_slice(b"_CCA");
    push_aml_int(&mut body, 1);
    // Name(_STA, 0x0F): present + enabled + shown + functioning. Without a _STA an ACPI device is
    // treated as absent, and the kernel never creates its platform device.
    body.push(0x08);
    body.extend_from_slice(b"_STA");
    body.push(0x0A); // BytePrefix
    body.push(0x0F);
    // Name(_CRS, Buffer{...})
    body.push(0x08);
    body.extend_from_slice(b"_CRS");
    body.extend_from_slice(&crs);

    // ---- DeviceOp (0x5B 0x82) + PkgLength + NameString + body ----
    let name = format!("V{:03}", d.uid);
    let content_len = name.len() + body.len();
    let mut dev = Vec::new();
    dev.push(0x5B);
    dev.push(0x82);
    dev.extend_from_slice(&aml_pkg_length(content_len));
    dev.extend_from_slice(name.as_bytes());
    dev.extend_from_slice(&body);
    dev
}

/// Encode an AML PkgLength for a package whose CONTENTS after the PkgLength are `content_len` bytes.
/// The encoded value includes its own length.
fn aml_pkg_length(content_len: usize) -> Vec<u8> {
    let mut nbytes = 1;
    loop {
        let total = content_len + nbytes;
        let need = if total < 0x40 {
            1
        } else if total < 0x1000 {
            2
        } else if total < 0x10_0000 {
            3
        } else {
            4
        };
        if need <= nbytes {
            let total = content_len + nbytes;
            let mut out = Vec::new();
            if nbytes == 1 {
                out.push((total & 0x3f) as u8);
            } else {
                out.push((((nbytes as u8) - 1) << 6) | ((total & 0x0f) as u8));
                let mut v = total >> 4;
                for _ in 1..nbytes {
                    out.push((v & 0xff) as u8);
                    v >>= 8;
                }
            }
            return out;
        }
        nbytes = need;
    }
}

/// AML integer encoding: Zero/One opcodes for 0/1, else Byte/Word/DWord prefix.
fn push_aml_int(out: &mut Vec<u8>, v: u64) {
    match v {
        0 => out.push(0x00),
        1 => out.push(0x01),
        _ if v < 0x100 => {
            out.push(0x0A);
            out.push(v as u8);
        }
        _ if v < 0x10000 => {
            out.push(0x0B);
            out.extend_from_slice(&(v as u16).to_le_bytes());
        }
        _ => {
            out.push(0x0C);
            out.extend_from_slice(&(v as u32).to_le_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sum0(b: &[u8]) -> bool {
        b.iter().fold(0u8, |a, x| a.wrapping_add(*x)) == 0
    }

    #[test]
    fn rsdp_signature_and_checksums() {
        let a = build(2, 5, &[MmioDev { uid: 0, addr: 0xD000_0000, len: 0x200, gsi: 5 }]);
        assert_eq!(&a.rsdp[0..8], b"RSD PTR ");
        // v1 checksum over the first 20 bytes sums to zero
        assert!(sum0(&a.rsdp[0..20]));
        // extended checksum over all 36 bytes sums to zero
        assert!(sum0(&a.rsdp));
    }

    #[test]
    fn all_tables_checksum() {
        let a = build(2, 5, &[MmioDev { uid: 0, addr: 0xD000_0000, len: 0x200, gsi: 5 }]);
        // walk the table blob by Length and check each table's checksum.
        let mut off = 0usize;
        let mut seen = Vec::new();
        while off + 36 <= a.tables.len() {
            let sig = &a.tables[off..off + 4];
            let len = u32::from_le_bytes([
                a.tables[off + 4],
                a.tables[off + 5],
                a.tables[off + 6],
                a.tables[off + 7],
            ]) as usize;
            assert!(len >= 36 && off + len <= a.tables.len(), "bad len {len}");
            assert!(sum0(&a.tables[off..off + len]), "checksum bad for {:?}", sig);
            seen.push(String::from_utf8_lossy(sig).to_string());
            off += len;
        }
        assert_eq!(seen, vec!["XSDT", "FACP", "APIC", "DSDT"]);
    }

    #[test]
    fn dump_dsdt_for_iasl() {
        let a = build(2, 0, &[MmioDev { uid: 0, addr: 0xD000_0000, len: 0x200, gsi: 5 }]);
        let t = &a.tables; let mut off = 0;
        while off + 36 <= t.len() {
            let sig = &t[off..off+4];
            let len = u32::from_le_bytes([t[off+4],t[off+5],t[off+6],t[off+7]]) as usize;
            if sig == b"DSDT" { std::fs::write("/tmp/easyemu-dsdt.aml", &t[off..off+len]).unwrap(); }
            off += len;
        }
    }

    #[test]
    fn dump_all_tables_for_iasl() {
        // Write each generated table to a separate file so `iasl -d` can disassemble it and the
        // key MADT/FADT/DSDT fields can be diffed against a qemu microvm reference by eye/CI.
        let a = build(1, 0, &[
            MmioDev { uid: 0, addr: 0xFEB0_0E00, len: 0x200, gsi: 12 },
            MmioDev { uid: 1, addr: 0xFEB0_1000, len: 0x200, gsi: 13 },
        ]);
        let t = &a.tables; let mut off = 0;
        while off + 36 <= t.len() {
            let sig = String::from_utf8_lossy(&t[off..off+4]).to_string();
            let len = u32::from_le_bytes([t[off+4],t[off+5],t[off+6],t[off+7]]) as usize;
            let path = format!("/tmp/easyemu-{}.aml", sig.trim());
            std::fs::write(&path, &t[off..off+len]).unwrap();
            off += len;
        }
        std::fs::write("/tmp/easyemu-rsdp.bin", &a.rsdp).unwrap();
    }

    #[test]
    fn fadt_hw_reduced_and_dsdt_pointers() {
        // Field-level parity with qemu microvm's hardware-reduced FADT (verified with `iasl -d`):
        //   Revision 6, DSDT Address (32-bit @0x28) and X_DSDT (64-bit @0x8C) both set and equal,
        //   PM1/PM2/PM Timer/GPE block lengths all 0, Flags bit20 = HW_REDUCED_ACPI.
        let a = build(1, 0, &[MmioDev { uid: 0, addr: 0xFEB0_0E00, len: 0x200, gsi: 12 }]);
        let t = &a.tables;
        let mut off = 0;
        let mut facp = None;
        while off + 36 <= t.len() {
            let sig = &t[off..off + 4];
            let len = u32::from_le_bytes([t[off+4],t[off+5],t[off+6],t[off+7]]) as usize;
            if sig == b"FACP" { facp = Some(&t[off..off+len]); }
            off += len;
        }
        let f = facp.expect("FADT present");
        assert_eq!(f[8], 6, "FADT revision 6");
        let dsdt32 = u32::from_le_bytes(f[40..44].try_into().unwrap());
        let x_dsdt = u64::from_le_bytes(f[0x8C..0x8C + 8].try_into().unwrap());
        assert_ne!(dsdt32, 0, "DSDT Address set");
        assert_eq!(x_dsdt, dsdt32 as u64, "X_DSDT equals DSDT Address");
        // PM block lengths at 0x58..0x5E all zero (hardware-reduced).
        for o in 0x58..0x5E { assert_eq!(f[o], 0, "PM length byte {o:#x} zero"); }
        let flags = u32::from_le_bytes(f[0x70..0x74].try_into().unwrap());
        assert_ne!(flags & (1 << 20), 0, "HW_REDUCED_ACPI (bit 20) set");
    }

    #[test]
    fn madt_x2apic_ioapic_and_override() {
        // Field-level parity with qemu microvm MADT: local APIC 0xFEE00000, PC-AT compat flag=1,
        // type-9 x2APIC for CPU0 (id 0, enabled, UID 0), IOAPIC at 0xFEC00000, IRQ0->GSI2 override.
        let a = build(1, 0, &[MmioDev { uid: 0, addr: 0xFEB0_0E00, len: 0x200, gsi: 12 }]);
        let t = &a.tables;
        let mut off = 0;
        let mut madt = None;
        while off + 36 <= t.len() {
            let sig = &t[off..off + 4];
            let len = u32::from_le_bytes([t[off+4],t[off+5],t[off+6],t[off+7]]) as usize;
            if sig == b"APIC" { madt = Some(&t[off..off+len]); }
            off += len;
        }
        let m = madt.expect("MADT present");
        // MADT body starts at 36: local APIC addr (u32) then flags (u32).
        assert_eq!(u32::from_le_bytes(m[36..40].try_into().unwrap()), 0xFEE0_0000, "local APIC addr");
        assert_eq!(u32::from_le_bytes(m[40..44].try_into().unwrap()), 1, "PC-AT compat flag");
        // First subtable at 44: type 9 (x2APIC), len 16.
        assert_eq!(m[44], 9, "type 9 x2APIC");
        assert_eq!(m[45], 16, "len 16");
        assert_eq!(u32::from_le_bytes(m[48..52].try_into().unwrap()), 0, "x2APIC id 0");
        assert_eq!(u32::from_le_bytes(m[52..56].try_into().unwrap()), 1, "enabled");
        assert_eq!(u32::from_le_bytes(m[56..60].try_into().unwrap()), 0, "UID 0");
        // Next subtable: type 1 (IOAPIC) at 44+16=60.
        assert_eq!(m[60], 1, "type 1 IOAPIC");
        assert_eq!(u32::from_le_bytes(m[64..68].try_into().unwrap()), 0xFEC0_0000, "IOAPIC addr");
    }

    #[test]
    fn dsdt_contains_virtio_hid() {
        let a = build(1, 5, &[MmioDev { uid: 0, addr: 0xD000_0000, len: 0x200, gsi: 5 }]);
        assert!(a.tables.windows(8).any(|w| w == b"LNRO0005"));
    }

    #[test]
    fn dump_pci_dsdt() {
        let a = build_with_pci(1, 0, &[MmioDev{uid:0,addr:0xFEB0_0E00,len:0x200,gsi:12}],
            Some(Ecam{base:0xB000_0000, bus_end:0}), None);
        let t=&a.tables; let mut off=0;
        while off+36<=t.len(){ let sig=&t[off..off+4];
            let len=u32::from_le_bytes([t[off+4],t[off+5],t[off+6],t[off+7]]) as usize;
            if sig==b"DSDT"{ std::fs::write("/tmp/easyemu-pci-dsdt.aml",&t[off..off+len]).unwrap(); }
            if sig==b"MCFG"{ std::fs::write("/tmp/easyemu-mcfg.aml",&t[off..off+len]).unwrap(); }
            off+=len; }
    }
}
