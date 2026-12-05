//! SMBIOS (DMI) structure table for the pc machine, exposed through fw_cfg as
//! `etc/smbios/smbios-tables`. OVMF's SmbiosPlatformDxe (OvmfPkg/SmbiosPlatformDxe/Qemu.c) reads this
//! raw structure table and publishes each structure via the SMBIOS protocol; Linux/Windows then see a
//! populated DMI (currently Linux logs "DMI not present or invalid"). Windows' ACPI HAL and many
//! drivers expect SMBIOS, so this is a prerequisite for a Windows guest.
//!
//! The table is a concatenation of SMBIOS structures. Each structure is:
//!   u8 type, u8 length, u16 handle, <length-4 bytes of fields>, then the string-set:
//!   one or more NUL-terminated strings, terminated by an extra NUL (i.e. "\0\0" if no strings).
//! Field offsets follow the SMBIOS 2.8/3.x spec; strings are referenced by 1-based index.
#![allow(clippy::eq_op)] // SMBIOS fields indexed as `offset - 4` (4-byte header); intentional

struct StrBuf {
    strings: Vec<String>,
}

impl StrBuf {
    fn new() -> Self {
        StrBuf {
            strings: Vec::new(),
        }
    }
    /// Add a string, return its 1-based index (0 means "no string").
    fn add(&mut self, s: &str) -> u8 {
        if s.is_empty() {
            return 0;
        }
        self.strings.push(s.to_string());
        self.strings.len() as u8
    }
    fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        for s in &self.strings {
            v.extend_from_slice(s.as_bytes());
            v.push(0);
        }
        // The string-set is terminated by a double NUL. With no strings that is TWO NUL bytes (not one);
        // emitting a single NUL here corrupted the structure walk (type 16/17 misparsed).
        v.push(0);
        if self.strings.is_empty() {
            v.push(0);
        }
        v
    }
}

/// Build one SMBIOS structure: type, handle, the field bytes (after the 4-byte header), and strings.
fn structure(type_: u8, handle: u16, fields: &[u8], strings: &StrBuf) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(type_);
    out.push((4 + fields.len()) as u8); // length includes the 4-byte header
    out.extend_from_slice(&handle.to_le_bytes());
    out.extend_from_slice(fields);
    out.extend_from_slice(&strings.encode());
    out
}

/// Build the full SMBIOS structure table for a small VM.
pub fn build_table() -> Vec<u8> {
    let mut out = Vec::new();
    // Type 0: BIOS Information
    {
        let mut s = StrBuf::new();
        let vendor = s.add("EASYEMU");
        let ver = s.add("1.0.0");
        // Type 0 fields (SMBIOS 2.4+): 0x04 Vendor, 0x05 Version, 0x06-0x07 StartingAddrSeg,
        // 0x08 ReleaseDate, 0x09 ROMSize, 0x0A-0x11 Characteristics (u64), ...
        let mut f = vec![0u8; 0x12]; // total len 4+18 = 0x16
        f[0x04 - 4] = vendor; // Vendor
        f[0x05 - 4] = ver; // BIOS Version
        f[0x06 - 4] = 0x00; // Starting Address Segment (0xE000)
        f[0x07 - 4] = 0xE0;
        f[0x08 - 4] = 0; // Release Date (no string)
        f[0x09 - 4] = 0xFF; // ROM Size: 0xFF = use extended size
                            // Characteristics (bits): 0x08 = "BIOS characteristics supported" (u64 at 0x0A)
        f[0x0A - 4..0x12 - 4].copy_from_slice(&(1u64 << 3).to_le_bytes()); // bit3 = BIOS is upgradeable? use PCI
        out.extend_from_slice(&structure(0, 0x0000, &f, &s));
    }
    // Type 1: System Information
    {
        let mut s = StrBuf::new();
        let mfr = s.add("EASYEMU");
        let prod = s.add("EasyEmu Virtual Machine");
        let ver = s.add("1.0");
        let sn = s.add("0000-0000");
        let mut f = vec![0u8; 0x1B - 4]; // len 0x1B
        f[0x04 - 4] = mfr; // Manufacturer
        f[0x05 - 4] = prod; // Product Name
        f[0x06 - 4] = ver; // Version
        f[0x07 - 4] = sn; // Serial Number
        f[0x08 - 4..0x18 - 4].copy_from_slice(&[0xAA; 16]); // UUID (fixed non-zero)
        f[0x18 - 4] = 0x06; // Wake-up Type: power switch
        f[0x19 - 4] = 0; // SKU number (none)
        f[0x1A - 4] = 0; // Family (none)
        out.extend_from_slice(&structure(1, 0x0100, &f, &s));
    }
    // Type 2: Baseboard Information
    {
        let mut s = StrBuf::new();
        let mfr = s.add("EASYEMU");
        let prod = s.add("EasyEmu");
        let ver = s.add("1.0");
        let mut f = vec![0u8; 8];
        f[0x04 - 4] = mfr;
        f[0x05 - 4] = prod;
        f[0x06 - 4] = ver;
        f[0x07 - 4] = 0; // serial none
        let mut f2 = f.clone();
        f2.resize(9, 0);
        f2[8] = 0x09; // Board Type: motherboard
        out.extend_from_slice(&structure(2, 0x0200, &f2, &s));
    }
    // Type 3: System Enclosure / Chassis
    {
        let mut s = StrBuf::new();
        let mfr = s.add("EASYEMU");
        let mut f = vec![0u8; 0x15 - 4];
        f[0x04 - 4] = mfr; // Manufacturer
        f[0x05 - 4] = 0x03; // Type: desktop
        f[0x06 - 4] = 0; // Version (none)
        f[0x07 - 4] = 0; // Serial (none)
        f[0x08 - 4] = 0; // Asset tag (none)
        f[0x09 - 4] = 0x03; // Boot-up state: safe
        f[0x0A - 4] = 0x03; // Power supply state: safe
        f[0x0B - 4] = 0x03; // Thermal state: safe
        f[0x0C - 4] = 0x03; // Security status: none
        out.extend_from_slice(&structure(3, 0x0300, &f, &s));
    }
    // Type 4: Processor Information (single socket)
    {
        let mut s = StrBuf::new();
        let sock = s.add("CPU0");
        let mut f = vec![0u8; 0x30 - 4]; // len 0x30 (SMBIOS 2.5 core count fields)
        f[0x04 - 4] = sock; // Socket Designation
        f[0x05 - 4] = 0x03; // Processor Type: central processor
        f[0x06 - 4] = 0x00; // Processor Family: (0x00 = other, or 0xB3 x86-64; leave 0 for now)
        f[0x07 - 4] = 0; // Processor Manufacturer (string, none)
        f[0x08 - 4..0x10 - 4].copy_from_slice(&0x0000_0F1Au64.to_le_bytes()); // Processor ID (CPUID-ish)
        f[0x10 - 4] = 0; // Processor Version (string)
        f[0x11 - 4] = 0x01; // Voltage: 5V (bit0)
        f[0x12 - 4..0x14 - 4].copy_from_slice(&0u16.to_le_bytes()); // External Clock
        f[0x14 - 4..0x16 - 4].copy_from_slice(&2000u16.to_le_bytes()); // Max Speed MHz
        f[0x16 - 4..0x18 - 4].copy_from_slice(&2000u16.to_le_bytes()); // Current Speed MHz
        f[0x18 - 4] = 0x41; // Status: populated, enabled
        f[0x19 - 4] = 0x01; // Processor Upgrade: other
                            // L1/L2/L3 cache handles (0 = none)
                            // 0x1A..0x22 handles; core count etc at 0x23+
        f[0x23 - 4] = 1; // Core Count = 1
        f[0x24 - 4] = 1; // Core Enabled = 1
        f[0x25 - 4] = 1; // Thread Count = 1
        out.extend_from_slice(&structure(4, 0x0400, &f, &s));
    }
    // Type 16: Physical Memory Array (one array)
    {
        let f = {
            let mut f = vec![0u8; 0x17 - 4];
            f[0x04 - 4] = 0x03; // Location: system board
            f[0x05 - 4] = 0x03; // Use: system memory
            f[0x06 - 4] = 0x03; // Error correction: none
                                // Maximum Capacity (u32, KB) at 0x07
            f[0x07 - 4..0x0B - 4].copy_from_slice(&(16u32 * 1024 * 1024).to_le_bytes()); // 16 GiB in KB
            f[0x0B - 4..0x0D - 4].copy_from_slice(&0u16.to_le_bytes()); // Error Info Handle
            f[0x0D - 4..0x0F - 4].copy_from_slice(&1u16.to_le_bytes()); // Number of Devices
            f
        };
        out.extend_from_slice(&structure(16, 0x1000, &f, &StrBuf::new()));
    }
    // Type 17: Memory Device (one DIMM, 1 GiB) — keeps DMI coherent with the memory size.
    {
        let mut s = StrBuf::new();
        let dev = s.add("DIMM0");
        let mut f = vec![0u8; 0x28 - 4];
        f[0x04 - 4..0x06 - 4].copy_from_slice(&0x1000u16.to_le_bytes()); // Phys Mem Array Handle
        f[0x06 - 4..0x08 - 4].copy_from_slice(&0u16.to_le_bytes()); // Error Info Handle
        f[0x08 - 4..0x0A - 4].copy_from_slice(&1024u16.to_le_bytes()); // Total Width (bits)
        f[0x0A - 4..0x0C - 4].copy_from_slice(&64u16.to_le_bytes()); // Data Width
        f[0x0C - 4..0x0E - 4].copy_from_slice(&1024u16.to_le_bytes()); // Size (MB) (or 0x7FFF = use extended)
        f[0x0E - 4] = 0x09; // Form Factor: DIMM
        f[0x0F - 4] = 0; // Device Set
        f[0x10 - 4] = dev; // Device Locator (string)
        f[0x11 - 4] = 0; // Bank Locator
        f[0x12 - 4] = 0x02; // Memory Type: unknown
        f[0x13 - 4..0x15 - 4].copy_from_slice(&0u16.to_le_bytes()); // Type Detail
        f[0x15 - 4..0x17 - 4].copy_from_slice(&2000u16.to_le_bytes()); // Speed MHz
        f[0x17 - 4] = 0; // Manufacturer
        f[0x18 - 4] = 0; // Serial
        f[0x19 - 4] = 0; // Asset Tag
        f[0x1A - 4] = 0; // Part Number
        f[0x1B - 4] = 0; // Attributes
                         // Extended Size at 0x1C (0 since Size < 0x7FFF)
        out.extend_from_slice(&structure(17, 0x1100, &f, &s));
    }
    // Type 32: System Boot Information
    {
        let mut f = vec![0u8; 0x0B - 4];
        // Boot Status (bytes 0x0A..0x0A+): 0 = no errors
        f[0x06 - 4..0x0B - 4].copy_from_slice(&[0u8; 5]);
        out.extend_from_slice(&structure(32, 0x2000, &f, &StrBuf::new()));
    }
    // Type 127: End-of-Table
    out.extend_from_slice(&structure(127, 0xFFFF, &[], &StrBuf::new()));
    out
}

/// Build the SMBIOS 3.0 entry-point "anchor" (`etc/smbios/smbios-anchor`). OVMF's
/// DetectSmbiosVersionLib reads it to (a) validate the presence/size of the tables and (b) set
/// PcdQemuSmbiosValidated=TRUE so SmbiosPlatformDxe will consume `etc/smbios/smbios-tables`.
/// Struct SMBIOS_TABLE_3_0_ENTRY_POINT (24 bytes): AnchorString[5]="_SM3_", checksum, entry_len=0x18,
/// major=3, minor, docrev, entry_revision=1, reserved, TableMaximumSize u32, TableAddress u64.
pub fn build_anchor(tables_len: usize) -> Vec<u8> {
    let mut a = vec![0u8; 24];
    a[0..5].copy_from_slice(b"_SM3_");
    a[6] = 0x18; // entry point length
    a[7] = 3; // major
    a[8] = 0; // minor
    a[9] = 0; // docrev
    a[10] = 1; // entry point revision
    a[11] = 0; // reserved
    a[12..16].copy_from_slice(&(tables_len as u32).to_le_bytes()); // TableMaximumSize == tables size
    a[16..24].copy_from_slice(&0u64.to_le_bytes()); // TableAddress (OVMF reads tables directly)
                                                    // Checksum: all 24 bytes sum to 0.
    let sum: u8 = a.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    a[5] = (!sum).wrapping_add(1);
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_has_expected_types_and_terminates() {
        let t = build_table();
        let mut off = 0usize;
        let mut types = Vec::new();
        while off + 4 <= t.len() {
            let ty = t[off];
            let len = t[off + 1] as usize;
            types.push(ty);
            // skip strings: after `len`, scan to double-NUL
            let mut p = off + len;
            if p + 1 >= t.len() {
                break;
            }
            if t[p] == 0 && t[p + 1] == 0 {
                off = p + 2;
            } else {
                while p + 1 < t.len() && !(t[p] == 0 && t[p + 1] == 0) {
                    p += 1;
                }
                off = p + 2;
            }
            if ty == 127 {
                break;
            }
        }
        assert_eq!(types.first(), Some(&0), "starts with BIOS info");
        assert!(types.contains(&1), "System info present");
        assert!(types.contains(&4), "Processor present");
        assert!(types.contains(&17), "Memory device present");
        assert_eq!(types.last(), Some(&127), "ends with End-of-Table");
    }
}
