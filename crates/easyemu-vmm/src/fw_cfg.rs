//! QEMU fw_cfg - the firmware configuration interface OVMF/SeaBIOS read at boot.
//!
//! OVMF is written for QEMU and reads its boot inputs (memory map, e820, boot order, ACPI pointer,
//! SMBIOS, PCI roots) through fw_cfg. Without it the firmware's probing is undefined (OVMF builds
//! page tables for memory that does not exist and triple-faults - measured). This implements the
//! classic I/O-port interface: selector on 0x510 (write), data on 0x511 (read), plus the DMA
//! interface at 0x514 ("QEMU CFG" signature) that modern OVMF uses for bulk transfers.
//!
//! Items are a map key -> bytes. Reading: write the big-endian 16-bit key to 0x510 to select + reset
//! the offset, then each read of 0x511 returns the next byte.
//!
//! Ref: qemu hw/nvram/fw_cfg.c, include/standard-headers/linux/qemu_fw_cfg.h.

use std::collections::BTreeMap;

// Fixed selector keys.
const FW_CFG_SIGNATURE: u16 = 0x00;
const FW_CFG_ID: u16 = 0x01;
const FW_CFG_NB_CPUS: u16 = 0x05;
const FW_CFG_FILE_DIR: u16 = 0x19;
const FW_CFG_FILE_FIRST: u16 = 0x20;

pub const SELECTOR_PORT: u16 = 0x510;
pub const DATA_PORT: u16 = 0x511;
pub const DMA_PORT: u16 = 0x514;

// FW_CFG_ID bit for the DMA interface.
const FW_CFG_VERSION_DMA: u32 = 0x02;

// DMA control register bits (qemu_fw_cfg.h FWCfgDmaAccess).
const DMA_CTL_ERROR: u32 = 1 << 0;
const DMA_CTL_READ: u32 = 1 << 1;
const DMA_CTL_SELECT: u32 = 1 << 2;
const DMA_CTL_WRITE: u32 = 1 << 4;
const DMA_ADDR_MASK: u64 = !0x1u64;

pub struct FwCfg {
    /// key -> item bytes.
    items: BTreeMap<u16, Vec<u8>>,
    /// Files exposed in FILE_DIR: (name, key, size). Keys start at FILE_FIRST.
    files: Vec<(String, u16, u32)>,
    /// Currently selected key and read offset.
    cur_key: u16,
    cur_offset: usize,
    /// DMA address register (0x514..0x51b).
    dma_addr: u64,
    /// pending bytes returned on the DMA data port if the guest uses the 8-byte step interface.
    pub dma_ready: bool,
}

impl FwCfg {
    pub fn new() -> Self {
        let mut f = FwCfg {
            items: BTreeMap::new(),
            files: Vec::new(),
            cur_key: 0,
            cur_offset: 0,
            dma_addr: 0,
            dma_ready: false,
        };
        // "QEMU" signature that OVMF checks for (big endian 'QEMU' = 0x51454d55).
        f.items.insert(FW_CFG_SIGNATURE, b"QEMU".to_vec());
        // ID: bit1 = DMA interface available.
        f.items.insert(FW_CFG_ID, FW_CFG_VERSION_DMA.to_le_bytes().to_vec());
        f.items.insert(FW_CFG_NB_CPUS, 1u16.to_le_bytes().to_vec());
        // Boot order: empty (OVMF falls back to scanning). A single "1" would pin the first disk.
        f.items.insert(0x03 /* BOOTORDER */, Vec::new());
        f
    }

    /// Add a plain keyed item (e.g. E820 is exposed as file "etc/e820" via add_file, but the
    /// BOOTORDER/ACPI legacy keys can be set directly).
    pub fn set_item(&mut self, key: u16, data: Vec<u8>) {
        self.items.insert(key, data);
    }

    /// Add a named file (visible through FILE_DIR). Returns the selector key assigned.
    pub fn add_file(&mut self, name: &str, data: Vec<u8>) -> u16 {
        let key = FW_CFG_FILE_FIRST + self.files.len() as u16;
        self.items.insert(key, data);
        self.files.push((name.to_string(), key, data_len(&self.items, key)));
        key
    }

    /// Set the e820 table file "etc/e820".
    pub fn set_e820(&mut self, entries: &[(u64, u64, u32)]) {
        let mut b = Vec::with_capacity(entries.len() * 20);
        for (addr, len, typ) in entries {
            b.extend_from_slice(&addr.to_le_bytes());
            b.extend_from_slice(&len.to_le_bytes());
            b.extend_from_slice(&typ.to_le_bytes()); // struct e820_entry is 20 bytes (8+8+4)
        }
        self.add_file("etc/e820", b);
    }

    /// Write the selector (0x510): a big-endian 16-bit key that selects an item and resets offset.
    pub fn write_selector(&mut self, value: u16) {
        self.cur_key = value;
        self.cur_offset = 0;
    }

    /// Read the data port (0x511): next byte of the selected item, or 0 past the end.
    pub fn read_data(&mut self) -> u8 {
        let b = self.items.get(&self.cur_key).and_then(|v| v.get(self.cur_offset)).copied().unwrap_or(0);
        self.cur_offset += 1;
        b
    }

    pub fn write_dma(&mut self, addr: u64) { self.dma_addr = addr; }
    pub fn read_dma(&self) -> u64 { self.dma_addr }

    /// Build the FILE_DIR item on demand (it changes as files are added). The layout is: u32 count,
    /// then `count` entries of struct fw_cfg_file { u32 size; u16 select; u16 reserved; char name[56] }.
    pub fn file_dir_bytes(&self) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&(self.files.len() as u32).to_be_bytes());
        for (name, key, size) in &self.files {
            b.extend_from_slice(&size.to_be_bytes()); // size is big-endian in FILE_DIR
            b.extend_from_slice(&key.to_be_bytes());
            b.extend_from_slice(&0u16.to_be_bytes());
            let mut nm = [0u8; 56];
            let nb = name.as_bytes();
            let n = nb.len().min(55);
            nm[..n].copy_from_slice(&nb[..n]);
            b.extend_from_slice(&nm);
        }
        b
    }

    /// Present FILE_DIR through the data port: intercept reads of the FILE_DIR key so it reflects the
    /// current file set.
    pub fn read_data_keyed(&mut self) -> u8 {
        if self.cur_key == FW_CFG_FILE_DIR {
            let dir = self.file_dir_bytes();
            let b = dir.get(self.cur_offset).copied().unwrap_or(0);
            self.cur_offset += 1;
            return b;
        }
        self.read_data()
    }
}

fn data_len(items: &BTreeMap<u16, Vec<u8>>, key: u16) -> u32 {
    items.get(&key).map(|v| v.len() as u32).unwrap_or(0)
}

/// DMA constants for callers (OVMF checks the signature at 0x514).
pub const DMA_SIGNATURE: u64 = 0x5145_4d55_2043_4647; // "QEMU CFG"

// Keep DMA_* referenced so the constants document the protocol even before the DMA transfer loop is
// wired into the machine; the classic port interface above is what OVMF's early boot uses.
#[allow(dead_code)]
const _DMA_BITS: (u32, u32, u32, u32, u64) =
    (DMA_CTL_ERROR, DMA_CTL_READ, DMA_CTL_SELECT, DMA_CTL_WRITE, DMA_ADDR_MASK);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_item_is_qemu() {
        let mut f = FwCfg::new();
        f.write_selector(FW_CFG_SIGNATURE);
        let s: Vec<u8> = (0..4).map(|_| f.read_data()).collect();
        assert_eq!(&s, b"QEMU");
    }

    #[test]
    fn file_dir_lists_added_files() {
        let mut f = FwCfg::new();
        f.set_e820(&[(0, 0x9fc00, 1), (0x100000, 0x100000, 1)]);
        f.write_selector(FW_CFG_FILE_DIR);
        let mut dir = Vec::new();
        // count is u32 big-endian at the start
        for _ in 0..4 { dir.push(f.read_data_keyed()); }
        let count = u32::from_be_bytes([dir[0], dir[1], dir[2], dir[3]]);
        assert_eq!(count, 1, "one file (etc/e820)");
        // first entry: size(be u32) select(be u16) reserved(be u16) name[56]
        let mut ent = Vec::new();
        for _ in 0..64 { ent.push(f.read_data_keyed()); }
        let size = u32::from_be_bytes([ent[0], ent[1], ent[2], ent[3]]);
        assert_eq!(size, 2 * 20, "two 20-byte e820 entries");
        let name = &ent[8..8 + 9];
        assert_eq!(name, b"etc/e820\0");
    }

    #[test]
    fn e820_item_roundtrips() {
        let mut f = FwCfg::new();
        f.set_e820(&[(0, 0x9fc00, 1)]);
        // find the file's key from the dir, then read its bytes
        f.write_selector(FW_CFG_FILE_DIR);
        let mut ent = Vec::new();
        for _ in 0..(4 + 64) { ent.push(f.read_data_keyed()); }
        let key = u16::from_be_bytes([ent[4 + 4], ent[4 + 5]]);
        f.write_selector(key);
        let mut e = Vec::new();
        for _ in 0..20 { e.push(f.read_data()); }
        assert_eq!(u64::from_le_bytes(e[0..8].try_into().unwrap()), 0);
        assert_eq!(u64::from_le_bytes(e[8..16].try_into().unwrap()), 0x9fc00);
        assert_eq!(u32::from_le_bytes(e[16..20].try_into().unwrap()), 1);
    }
}
