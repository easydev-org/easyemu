//! Shared MSI-X PCI-capability helpers for the modern virtio-pci transports (blk/gpu/net).
//!
//! The three `virtio_pci_*` devices each hand-rolled the MSI-X capability: the 12-byte PCI 3.0
//! 6.8.2 capability block (Message Control + Table/PBA BIR+offset) and the Message Control live
//! enable/function-mask bits that the guest writes to config offset `msix_at + 3`. The logic is the
//! same for every device; only the table/PBA location in the BAR differs. These free functions are
//! the single source of truth so the three transports can't drift.

/// Build the 12-byte MSI-X capability block.
///
/// * `entries`  - number of MSI-X table entries (Table Size field = entries-1).
/// * `enable`   - Message Control bit 15 (MSI-X Enable).
/// * `f_mask`   - Message Control bit 14 (Function Mask).
/// * `table_bar`/`table_off`, `pba_bar`/`pba_off` - BIR (low 3 bits) + 8-byte-aligned offset.
pub fn msix_cap_block(
    entries: usize,
    enable: bool,
    f_mask: bool,
    table_bar: u8,
    table_off: u32,
    pba_bar: u8,
    pba_off: u32,
) -> [u8; 12] {
    let mut c = [0u8; 12];
    c[0] = 0x11; // PCI_CAP_ID_MSIX
    c[1] = 0x00; // next: end of chain
    let mut mc: u16 = (entries as u16).wrapping_sub(1); // Table Size = N-1
    if f_mask {
        mc |= 1 << 14;
    }
    if enable {
        mc |= 1 << 15;
    }
    c[2..4].copy_from_slice(&mc.to_le_bytes());
    // Table / PBA: BIR in bits 0..3, offset (8-byte aligned) in bits 3..32.
    let tbl: u32 = (table_bar as u32 & 0x7) | ((table_off >> 3) << 3);
    let pba: u32 = (pba_bar as u32 & 0x7) | ((pba_off >> 3) << 3);
    c[4..8].copy_from_slice(&tbl.to_le_bytes());
    c[8..12].copy_from_slice(&pba.to_le_bytes());
    c
}

/// Apply a guest write to the Message Control byte (config offset `msix_at + 3`) to the device's
/// (enable, function_mask) state. Only bits 15 (Enable) and 14 (Function Mask) are honoured.
pub fn apply_message_control(enable: &mut bool, f_mask: &mut bool, val: u8) {
    *enable = val & 0x80 != 0;
    *f_mask = val & 0x40 != 0;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cap_block_layout() {
        let c = msix_cap_block(4, true, false, 1, 0, 1, 0x1000);
        assert_eq!(c[0], 0x11);
        assert_eq!(u16::from_le_bytes([c[2], c[3]]), (4 - 1) | (1 << 15)); // 3 + enable
        assert_eq!(u32::from_le_bytes(c[4..8].try_into().unwrap()), 1); // BAR1 off 0
        assert_eq!(u32::from_le_bytes(c[8..12].try_into().unwrap()), 1 | 0x1000);
    }

    #[test]
    fn message_control_bits() {
        let (mut en, mut fm) = (false, false);
        apply_message_control(&mut en, &mut fm, 0x80);
        assert!(en && !fm);
        apply_message_control(&mut en, &mut fm, 0x40);
        assert!(!en && fm);
        apply_message_control(&mut en, &mut fm, 0xC0);
        assert!(en && fm);
    }
}
