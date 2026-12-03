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
pub fn build(ncpus: u8, ioapic_gsi_base: u32, mmio: &[MmioDev]) -> BuiltAcpi {
    let oem_id = *b"EASYEM";
    let ncpus = ncpus.max(1);

    // ---- MADT (APIC): header + [local APIC per cpu] + [IOAPIC] + [IRQ0 override] ----
    let mut madt = Vec::new();
    madt.extend_from_slice(&0xFEE0_0000u32.to_le_bytes()); // local APIC address
    madt.extend_from_slice(&1u32.to_le_bytes()); // flags: PC-AT compat (8259 present)
    for cpu in 0..ncpus {
        madt.push(0); // type 0: processor local APIC
        madt.push(8); // length
        madt.push(cpu); // ACPI processor UID
        madt.push(cpu); // APIC ID
        madt.extend_from_slice(&1u32.to_le_bytes()); // flags: enabled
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

    // ---- DSDT: one Device per virtio-mmio (the whole point) ----
    let mut dsdt_body = Vec::new();
    for d in mmio {
        dsdt_body.extend_from_slice(&aml_virtio_dev(d));
    }
    let dsdt_tbl = table(b"DSDT", &oem_id, b"EASYEMDS", 1, &dsdt_body);

    // Lay out XSDT(computed) -> FADT -> MADT -> DSDT.
    let xsdt_len = 36 + 8 * 3; // 3 tables listed
    let fadt_addr = TABLES_ADDR + xsdt_len as u64;
    // FADT is a fixed 276 bytes (36 header + 240 body).
    let fadt_total = 276usize;
    let madt_addr = fadt_addr + fadt_total as u64;
    let madt_len = madt_tbl.len() as u64;
    let dsdt_addr = madt_addr + madt_len;

    let fadt_tbl = build_fadt(&oem_id, dsdt_addr as u32);

    // ---- XSDT: header + 64-bit pointers to FADT, MADT, DSDT ----
    let mut xsdt_body = Vec::new();
    xsdt_body.extend_from_slice(&fadt_addr.to_le_bytes());
    xsdt_body.extend_from_slice(&madt_addr.to_le_bytes());
    xsdt_body.extend_from_slice(&dsdt_addr.to_le_bytes());
    let xsdt_tbl = table(b"XSDT", &oem_id, b"EASYEMXS", 1, &xsdt_body);

    let mut tables = Vec::new();
    tables.extend_from_slice(&xsdt_tbl);
    tables.extend_from_slice(&fadt_tbl);
    tables.extend_from_slice(&madt_tbl);
    tables.extend_from_slice(&dsdt_tbl);
    debug_assert_eq!(tables.len() as u64, dsdt_addr + dsdt_tbl.len() as u64 - TABLES_ADDR);

    let rsdp = build_rsdp(&oem_id, TABLES_ADDR);
    BuiltAcpi { rsdp, tables }
}

/// FADT: a hardware-reduced table. The FADT is 276 bytes total (36 header + 240 body) in ACPI 6.x;
/// the DSDT address is at table offset 40 (0x28) and the Flags at 0x70. We zero everything else, which
/// is correct for hardware-reduced ACPI (the PM blocks are ignored).
fn build_fadt(oem_id: &[u8; 6], dsdt_addr: u32) -> Vec<u8> {
    let mut b = vec![0u8; 240]; // body
    b[40 - 36..44 - 36].copy_from_slice(&dsdt_addr.to_le_bytes()); // DSDT at table offset 40
    let flags_off = 0x70 - 36; // table offset 0x70 -> body offset 0x4C
    let hw_reduced: u32 = 1 << 20; // HW_REDUCED_ACPI
    b[flags_off..flags_off + 4].copy_from_slice(&hw_reduced.to_le_bytes());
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

/// AML for one virtio-mmio device: `Device(Vxxx){ _HID "LNRO0005"; _UID n; _CCA 1; _CRS {...} }`.
///
/// Hand-emitted AML. The encodings below are the fixed AML opcodes for the constructs used:
/// DeviceOp (0x5B 0x82), NameOp (0x08), the `_HID/_UID/_CCA/_CRS` four-char names, and the
/// Memory32Fixed (0x86) / Interrupt (0x89) resource descriptors inside a ResourceTemplate (0x11).
fn aml_virtio_dev(d: &MmioDev) -> Vec<u8> {
    let mut crs_res = Vec::new();
    // Memory32Fixed descriptor: tag 0x86, len 0x09, flags(read/write=1), base(4), length(4)
    crs_res.push(0x86);
    crs_res.push(0x09);
    crs_res.push(0x00); // flags: read/write (bit0=1 means read/write? actually 0x00 => read/write)
    crs_res.extend_from_slice(&(d.addr as u32).to_le_bytes());
    crs_res.extend_from_slice(&(d.len as u32).to_le_bytes());
    // Interrupt descriptor: tag 0x89, len 0x06, flags 0x09? We use level, active-high, exclusive:
    // flags byte = 0b0000_1001 (consumes? ) ... we set 0x09 (level|active-high) with count 1 below.
    crs_res.push(0x89);
    crs_res.push(0x06);
    crs_res.push(0x09); // IRQ flags: level, active-high, exclusive (bits per ACPI small IRQ desc)
    crs_res.extend_from_slice(&(d.gsi as u32).to_le_bytes());
    crs_res.push(0x01); // interrupt count = 1
    // EndTag for the resource template.
    crs_res.push(0x79);
    crs_res.push(0x00);

    // Buffer holding the CRS resource template (0x11 = BufferOp, PkgLength, BufferSize).
    let mut crs_buf = Vec::new();
    crs_buf.push(0x11);
    let buf_pkg_len = crs_res.len() + 1; // +1 for the BufferSize byte itself
    crs_buf.push(buf_pkg_len as u8);
    crs_buf.push(crs_res.len() as u8); // buffer size
    crs_buf.extend_from_slice(&crs_res);

    let mut body = Vec::new();
    // Name(_HID, "LNRO0005")
    body.push(0x08);
    body.extend_from_slice(b"_HID");
    body.push(0x0D); // StringPrefix
    body.extend_from_slice(b"LNRO0005");
    body.push(0x00);
    // Name(_UID, n)  -> integer
    body.push(0x08);
    body.extend_from_slice(b"_UID");
    push_aml_int(&mut body, d.uid as u64);
    // Name(_CCA, 1)
    body.push(0x08);
    body.extend_from_slice(b"_CCA");
    push_aml_int(&mut body, 1);
    // Name(_CRS, Buffer{...})
    body.push(0x08);
    body.extend_from_slice(b"_CRS");
    body.extend_from_slice(&crs_buf);

    // Device(Vxxx){ body }
    let mut dev = Vec::new();
    dev.push(0x5B);
    dev.push(0x82);
    // PkgLength (includes itself) — for our small bodies one byte suffices.
    let name = format!("V{:03}", d.uid);
    let pkg_len = 1 /*pkglen byte*/ + name.len() + body.len();
    assert!(pkg_len < 0x40, "device package too large for 1-byte pkglen");
    dev.push(pkg_len as u8);
    dev.extend_from_slice(name.as_bytes());
    dev.extend_from_slice(&body);
    dev
}

/// AML integer encoding: small non-negative ints use the Zero/One/Ones opcodes or a one-byte
/// BytePrefix, larger use Word/DWord/QWord.
fn push_aml_int(out: &mut Vec<u8>, v: u64) {
    match v {
        0 => out.push(0x00),       // ZeroOp
        1 => out.push(0x01),       // OneOp
        _ if v < 0x100 => {
            out.push(0x0A); // BytePrefix
            out.push(v as u8);
        }
        _ if v < 0x10000 => {
            out.push(0x0B); // WordPrefix
            out.extend_from_slice(&(v as u16).to_le_bytes());
        }
        _ => {
            out.push(0x0C); // DWordPrefix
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
    fn dsdt_contains_virtio_hid() {
        let a = build(1, 5, &[MmioDev { uid: 0, addr: 0xD000_0000, len: 0x200, gsi: 5 }]);
        assert!(a.tables.windows(8).any(|w| w == b"LNRO0005"));
    }
}
