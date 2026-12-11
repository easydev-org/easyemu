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
// FW_CFG_ID bit for the classic versioned interface.
const FW_CFG_VERSION: u32 = 0x01;

// DMA control register bits (qemu_fw_cfg.h FWCfgDmaAccess).
const DMA_CTL_ERROR: u32 = 1 << 0;
const DMA_CTL_READ: u32 = 1 << 1;
const DMA_CTL_SKIP: u32 = 1 << 2;
const DMA_CTL_SELECT: u32 = 1 << 3;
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
        // ID: advertise ONLY FW_CFG_VERSION (0x01), NOT the DMA interface bit (0x02). MEASURED: if we
        // advertise DMA, OVMF's DXE uses it and places the FWCfgDmaAccess descriptor in firmware memory
        // that (until it parses the file directory) it places above our RAM, so the transfer fails and
        // firmware deadloops. Without the DMA bit OVMF uses the classic selector/data ports (0x510/0x511)
        // for every fw_cfg item, which we fully implement - the robust path.
        // FW_CFG_ID: advertise the classic versioned interface (bit0). The DMA bit (bit1) is opt-in via
        // EASYEMU_FWCFG_DMA=1: when enabled OVMF places its FWCfgDmaAccess descriptor just past RAM
        // (measured 0xc0ec8100, ~15 MB above the 3 GiB RAM end) which is unmapped here, so the transfer
        // fails and firmware deadloops. The classic selector/data ports work for every item, and the
        // ACPI table-loader is processed over them. (A proper DMA fix needs OVMF to place the descriptor
        // inside mapped RAM; tracked separately.)
        let id = if std::env::var_os("EASYEMU_FWCFG_DMA").is_some() {
            FW_CFG_VERSION | FW_CFG_VERSION_DMA
        } else {
            FW_CFG_VERSION
        };
        f.items.insert(FW_CFG_ID, id.to_le_bytes().to_vec());
        f.items.insert(FW_CFG_NB_CPUS, 1u16.to_le_bytes().to_vec());
        f
    }

    /// Set FW_CFG_RAM_SIZE (key 0x0003): OVMF's PEI phase reads this 8-byte value to size RAM
    /// before it has parsed any memory map. Without it OVMF assumes a huge RAM size and allocates
    /// its fw_cfg DMA descriptor at a bogus high address (measured: 0x90f18100 > our 1 GiB), so the
    /// DMA transfer fails and firmware deadloops. qemu sets it via fw_cfg_add_i64(0x0003).
    pub fn set_ram_size(&mut self, bytes: u64) {
        self.items.insert(0x03, bytes.to_le_bytes().to_vec());
    }

    /// Set FW_CFG_NOGRAPHIC (key 0x0004): OVMF reads this to choose its console. When set (1) and
    /// there is no usable GOP, firmware writes its console/UI to the serial port. qemu sets it to
    /// `!enable_graphics` (hw/nvram/fw_cfg.c). We set it when the machine has no display so OVMF's
    /// boot messages are visible on COM1 (matching qemu -nographic).
    pub fn set_nographic(&mut self, nographic: bool) {
        self.items
            .insert(0x04, (nographic as u16).to_le_bytes().to_vec());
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
        self.files
            .push((name.to_string(), key, data_len(&self.items, key)));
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
        let b = self
            .items
            .get(&self.cur_key)
            .and_then(|v| v.get(self.cur_offset))
            .copied()
            .unwrap_or(0);
        self.cur_offset += 1;
        b
    }

    pub fn cur_key(&self) -> u16 {
        self.cur_key
    }
    pub fn cur_offset(&self) -> usize {
        self.cur_offset
    }
    pub fn write_dma(&mut self, addr: u64) {
        self.dma_addr = addr;
    }
    pub fn read_dma(&self) -> u64 {
        self.dma_addr
    }

    /// Set the high 32 bits of the DMA address register (write to 0x514, 4-byte access).
    pub fn set_dma_high(&mut self, high: u32) {
        self.dma_addr = (high as u64) << 32;
    }

    /// Set the low 32 bits and return the complete address (write to 0x518 triggers the transfer).
    pub fn set_dma_low(&mut self, low: u32) -> u64 {
        self.dma_addr = (self.dma_addr & 0xFFFF_FFFF_0000_0000) | low as u64;
        self.dma_addr
    }

    /// Perform a fw_cfg DMA transfer as qemu's `fw_cfg_dma_transfer` does (hw/nvram/fw_cfg.c).
    ///
    /// The guest fills a `FWCfgDmaAccess` at `dma_addr` (all fields big-endian):
    ///   struct { __be32 control; __be32 length; __be64 address; }  (16 bytes)
    /// We read it, optionally SELECT an item (control>>16), then READ/WRITE/SKIP `length` bytes
    /// between guest memory at `address` and the selected item, and finally write back `control`
    /// (with the ERROR bit if anything failed). Returns the control value written back.
    pub fn dma_transfer(&mut self, mem: &vm_memory::GuestMemoryMmap) -> u32 {
        use vm_memory::{Bytes, GuestAddress};
        let dma_addr = std::mem::take(&mut self.dma_addr);
        let mut hdr = [0u8; 16];
        if mem.read_slice(&mut hdr, GuestAddress(dma_addr)).is_err() {
            // Cannot read the descriptor: report ERROR at control.
            tracing::warn!(
                dma_addr = format!("{:#x}", dma_addr),
                "fw_cfg DMA: cannot read descriptor"
            );
            let ctl = DMA_CTL_ERROR.to_be_bytes();
            let _ = mem.write_slice(&ctl, GuestAddress(dma_addr));
            return DMA_CTL_ERROR;
        }
        let mut control = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let mut length = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        let address = u64::from_be_bytes([
            hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
        ]);
        if tracing::enabled!(tracing::Level::DEBUG) {
            tracing::debug!(
                dma_addr = format!("{:#x}", dma_addr),
                control = format!("{:#x}", control),
                length,
                address = format!("{:#x}", address),
                "fw_cfg DMA DESC"
            );
        }

        if control & DMA_CTL_SELECT != 0 {
            self.write_selector((control >> 16) as u16);
        }
        if tracing::enabled!(tracing::Level::DEBUG) {
            tracing::debug!(
                key = format!("{:#x}", self.cur_key),
                len = length,
                ctl = format!("{:#x}", control),
                "fw_cfg DMA"
            );
        }
        let is_read = control & DMA_CTL_READ != 0;
        let is_write = control & DMA_CTL_WRITE != 0;
        if !is_read && !is_write && control & DMA_CTL_SKIP == 0 {
            length = 0;
        }
        control &= !(DMA_CTL_ERROR | DMA_CTL_READ | DMA_CTL_WRITE | DMA_CTL_SKIP | DMA_CTL_SELECT);

        let mut addr = address;
        let mut remaining = length as usize;
        // For FILE_DIR, generate the directory bytes on demand.
        let item_snapshot: Option<Vec<u8>> = if self.cur_key == FW_CFG_FILE_DIR {
            Some(self.file_dir_bytes())
        } else {
            self.items.get(&self.cur_key).cloned()
        };
        while remaining > 0 {
            let avail: &[u8] = match &item_snapshot {
                Some(v) if self.cur_offset < v.len() => &v[self.cur_offset..],
                _ => {
                    // Past the end / invalid item: reads return zeros, writes are an error.
                    if is_read {
                        let zeros = vec![0u8; remaining];
                        if mem.write_slice(&zeros, GuestAddress(addr)).is_err() {
                            control |= DMA_CTL_ERROR;
                        }
                    }
                    if is_write {
                        control |= DMA_CTL_ERROR;
                    }
                    break;
                }
            };
            let n = remaining.min(avail.len());
            if is_read {
                if mem.write_slice(&avail[..n], GuestAddress(addr)).is_err() {
                    control |= DMA_CTL_ERROR;
                }
            }
            if is_write {
                let mut buf = vec![0u8; n];
                if mem.read_slice(&mut buf, GuestAddress(addr)).is_err() {
                    control |= DMA_CTL_ERROR;
                } else {
                    // Store the guest-written bytes back into the selected item (qemu fw_cfg supports
                    // writable items; OVMF writes the processed ACPI tables back through this path).
                    let entry = self.items.entry(self.cur_key).or_insert_with(Vec::new);
                    let start = self.cur_offset;
                    if entry.len() < start + n {
                        entry.resize(start + n, 0);
                    }
                    entry[start..start + n].copy_from_slice(&buf);
                }
            }
            self.cur_offset += n;
            addr += n as u64;
            remaining -= n;
        }
        let ctl = control.to_be_bytes();
        let _ = mem.write_slice(&ctl, GuestAddress(dma_addr));
        control
    }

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
const _DMA_BITS: (u32, u32, u32, u32, u64) = (
    DMA_CTL_ERROR,
    DMA_CTL_READ,
    DMA_CTL_SELECT,
    DMA_CTL_WRITE,
    DMA_ADDR_MASK,
);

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
        for _ in 0..4 {
            dir.push(f.read_data_keyed());
        }
        let count = u32::from_be_bytes([dir[0], dir[1], dir[2], dir[3]]);
        assert_eq!(count, 1, "one file (etc/e820)");
        // first entry: size(be u32) select(be u16) reserved(be u16) name[56]
        let mut ent = Vec::new();
        for _ in 0..64 {
            ent.push(f.read_data_keyed());
        }
        let size = u32::from_be_bytes([ent[0], ent[1], ent[2], ent[3]]);
        assert_eq!(size, 2 * 20, "two 20-byte e820 entries");
        let name = &ent[8..8 + 9];
        assert_eq!(name, b"etc/e820\0");
    }

    #[test]
    fn dma_read_transfers_item_into_guest_memory() {
        use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};
        let mut f = FwCfg::new();
        f.set_e820(&[(0x100000, 0x100000, 1)]);
        // Find the e820 key via FILE_DIR.
        f.write_selector(FW_CFG_FILE_DIR);
        let mut ent = Vec::new();
        for _ in 0..(4 + 64) {
            ent.push(f.read_data_keyed());
        }
        let key = u16::from_be_bytes([ent[4 + 4], ent[4 + 5]]);
        f.write_selector(key);
        let m = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        // Build FWCfgDmaAccess at 0x1000: control=SELECT(key)<<16 | READ, length=20, address=0x2000.
        let mut hdr = [0u8; 16];
        let control: u32 = ((key as u32) << 16) | DMA_CTL_SELECT | DMA_CTL_READ;
        hdr[0..4].copy_from_slice(&control.to_be_bytes());
        hdr[4..8].copy_from_slice(&20u32.to_be_bytes());
        hdr[8..16].copy_from_slice(&0x2000u64.to_be_bytes());
        m.write_slice(&hdr, GuestAddress(0x1000)).unwrap();
        f.write_dma(0x1000);
        let ctl = f.dma_transfer(&m);
        assert_eq!(ctl & DMA_CTL_ERROR, 0, "no error");
        let mut e = [0u8; 20];
        m.read_slice(&mut e, GuestAddress(0x2000)).unwrap();
        assert_eq!(u64::from_le_bytes(e[0..8].try_into().unwrap()), 0x100000);
        assert_eq!(u64::from_le_bytes(e[8..16].try_into().unwrap()), 0x100000);
        assert_eq!(u32::from_le_bytes(e[16..20].try_into().unwrap()), 1);
    }

    #[test]
    fn e820_item_roundtrips() {
        let mut f = FwCfg::new();
        f.set_e820(&[(0, 0x9fc00, 1)]);
        // find the file's key from the dir, then read its bytes
        f.write_selector(FW_CFG_FILE_DIR);
        let mut ent = Vec::new();
        for _ in 0..(4 + 64) {
            ent.push(f.read_data_keyed());
        }
        let key = u16::from_be_bytes([ent[4 + 4], ent[4 + 5]]);
        f.write_selector(key);
        let mut e = Vec::new();
        for _ in 0..20 {
            e.push(f.read_data());
        }
        assert_eq!(u64::from_le_bytes(e[0..8].try_into().unwrap()), 0);
        assert_eq!(u64::from_le_bytes(e[8..16].try_into().unwrap()), 0x9fc00);
        assert_eq!(u32::from_le_bytes(e[16..20].try_into().unwrap()), 1);
    }
}

#[cfg(test)]
mod dir_dump_test {
    use super::*;
    #[test]
    fn dump_pc_dir() {
        let mut f = FwCfg::new();
        f.set_e820(&[(0, 0x9fc00, 1)]);
        f.add_file("etc/acpi/tables", vec![0u8; 200]);
        f.add_file("etc/acpi/rsdp", vec![0u8; 36]);
        let d = f.file_dir_bytes();
        eprintln!(
            "DIR len={} count={}",
            d.len(),
            u32::from_be_bytes([d[0], d[1], d[2], d[3]])
        );
        let mut off = 4;
        for i in 0..3 {
            let size = u32::from_be_bytes([d[off], d[off + 1], d[off + 2], d[off + 3]]);
            let sel = u16::from_be_bytes([d[off + 4], d[off + 5]]);
            let name = &d[off + 8..off + 64];
            eprintln!(
                "entry {i}: size={size} sel={sel:#x} name={:?}",
                String::from_utf8_lossy(name)
            );
            off += 64;
        }
    }
}

#[cfg(test)]
mod filedir_tests {
    use super::*;
    #[test]
    fn filedir_lists_acpi_names() {
        let mut f = FwCfg::new();
        f.add_file("etc/acpi/tables", vec![1,2,3,4]);
        f.add_file("etc/acpi/rsdp", vec![0;20]);
        f.add_file("etc/table-loader", vec![9;128]);
        let d = f.file_dir_bytes();
        let count = u32::from_be_bytes([d[0],d[1],d[2],d[3]]) as usize;
        println!("file count={}", count);
        let mut off=4;
        for _ in 0..count {
            let size=u32::from_be_bytes([d[off],d[off+1],d[off+2],d[off+3]]);
            let sel=u16::from_be_bytes([d[off+4],d[off+5]]);
            let name=String::from_utf8_lossy(&d[off+8..off+8+56]).trim_end_matches('\0').to_string();
            println!("  size={} sel={:#x} name={:?}", size, sel, name);
            off+=64;
        }
    }
}
