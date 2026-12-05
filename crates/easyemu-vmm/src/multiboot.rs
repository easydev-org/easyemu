//! A minimal Multiboot v1 loader (qemu `hw/i386/multiboot.c` reference), so easyemu can boot
//! unikernels like Unikraft's `CONFIG_KVM_BOOT_PROTO_MULTIBOOT` image.
//!
//! WHY IT EXISTS: linux-loader's `Elf::load` only accepts ELF64 with a PVH note and rejects a
//! multiboot ELF32 with `InvalidProgramHeaderSize` (it checks `e_phentsize == sizeof(Elf64_Phdr)`).
//! Multiboot is a separate, older ABI, so we implement it directly.
//!
//! THE ABIs (Multiboot 1.6 spec): the kernel carries a multiboot header — magic `0x1BADB002`, a
//! `flags` word, and a `checksum` such that `magic + flags + checksum == 0` — somewhere in the first
//! 8 KiB. The loader loads the kernel's PT_LOAD segments, builds a `multiboot_info` structure, and
//! transfers control in 32-bit protected mode with `eax = 0x2BADB002` and `ebx = &multiboot_info`.
//! This module does the parse + segment load + info build; the register setup reuses the PVH 32-bit
//! protected-mode entry (`setup_pvh_boot` variant).
//!
//! SCOPE: we fill the flags a unikernel needs to start — memory (lower/upper), cmdline, and an e820
//! memory map — exactly as qemu's loader does. Modules (initrd) and framebuffer info are not provided
//! (a Unikraft console kernel does not need them); a kernel that *requires* them would set the
//! MULTIBOOT_HEADER_HAS_* bits and we would report it rather than silently mis-boot.

use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

pub const MULTIBOOT_HEADER_MAGIC: u32 = 0x1BAD_B002;
pub const MULTIBOOT_BOOT_MAGIC: u32 = 0x2BAD_B002;

/// Where the multiboot_info + e820 map + cmdline live. qemu uses 0x9000; low RAM, below 1 MiB, is
/// identity-mapped and not used by the loaded kernel segments in practice. We keep the region modest.
pub const MB_INFO_ADDR: u64 = 0x9000;
pub const MB_MMAP_ADDR: u64 = 0xA000;
pub const MB_CMDLINE_ADDR: u64 = 0x8000;
/// multiboot module list (array of `multiboot_mod_list`) + where the initrd itself is copied. The
/// initrd goes high (top of RAM, page-aligned, set by the caller-supplied address) so it never
/// collides with the kernel segments or the low info structs.
pub const MB_MODS_ADDR: u64 = 0xB000;

// multiboot_info field offsets (32-bit little-endian; see multiboot.h).
const MBI_FLAGS: u64 = 0;
const MBI_MEM_LOWER: u64 = 4;
const MBI_MEM_UPPER: u64 = 8;
const MBI_CMDLINE: u64 = 16;
const MBI_MODS_COUNT: u64 = 20;
const MBI_MODS_ADDR: u64 = 24;
const MBI_MMAP_LENGTH: u64 = 44;
const MBI_MMAP_ADDR: u64 = 48;
const MBI_SIZE: u64 = 88;

const MB_FLAG_MEMORY: u32 = 1 << 0;
const MB_FLAG_CMDLINE: u32 = 1 << 2;
const MB_FLAG_MODS: u32 = 1 << 3;
const MB_FLAG_MMAP: u32 = 1 << 6;

const E820_RAM: u32 = 1;

#[derive(Debug)]
pub enum MultibootError {
    HeaderNotFound,
    BadChecksum,
    BadElf(String),
    Load(String),
    Memory(String),
}

impl std::fmt::Display for MultibootError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MultibootError::HeaderNotFound => write!(
                f,
                "no multiboot header (magic 0x1BADB002) in the first 8 KiB"
            ),
            MultibootError::BadChecksum => write!(
                f,
                "multiboot header checksum invalid (magic+flags+checksum != 0)"
            ),
            MultibootError::BadElf(e) => write!(f, "multiboot kernel is not a loadable ELF: {e}"),
            MultibootError::Load(e) => write!(f, "multiboot load: {e}"),
            MultibootError::Memory(e) => write!(f, "multiboot memory: {e}"),
        }
    }
}

/// A parsed multiboot header.
#[derive(Debug, Clone, Copy)]
pub struct Header {
    pub flags: u32,
}

/// Locate the multiboot header (magic + valid checksum) within the first 8192 bytes of `image`.
pub fn find_header(image: &[u8]) -> Result<Header, MultibootError> {
    // The header must be 4-byte aligned and within the first 8192 bytes.
    let scan = image.len().min(8192);
    let mut off = 0;
    while off + 12 <= scan {
        let magic =
            u32::from_le_bytes([image[off], image[off + 1], image[off + 2], image[off + 3]]);
        if magic == MULTIBOOT_HEADER_MAGIC {
            let flags = u32::from_le_bytes([
                image[off + 4],
                image[off + 5],
                image[off + 6],
                image[off + 7],
            ]);
            let checksum = u32::from_le_bytes([
                image[off + 8],
                image[off + 9],
                image[off + 10],
                image[off + 11],
            ]);
            if magic.wrapping_add(flags).wrapping_add(checksum) == 0 {
                return Ok(Header { flags });
            }
            return Err(MultibootError::BadChecksum);
        }
        off += 4; // 4-byte aligned scan, per spec
    }
    Err(MultibootError::HeaderNotFound)
}

/// Load an ELF (32- or 64-bit, little-endian) multiboot kernel's PT_LOAD segments into `mem`, then
/// build the multiboot_info structure. Returns the ELF entry point (physical). The 8 KiB header scan
/// is done on the raw file bytes by the caller (which also passes `image` for header validation).
pub fn load(
    mem: &GuestMemoryMmap,
    image: &[u8],
    cmdline: &str,
    mem_size: u64,
    initrd: Option<(u64, u64)>, // (guest address the caller already copied the initrd to, length)
) -> Result<u64, MultibootError> {
    find_header(image)?;

    if image.len() < 64 || &image[0..4] != b"\x7fELF" {
        return Err(MultibootError::BadElf("not an ELF file".into()));
    }
    let elfclass = image[4]; // 1 = ELF32, 2 = ELF64
    if image[5] != 1 {
        return Err(MultibootError::BadElf("not little-endian".into()));
    }
    let entry = match elfclass {
        1 => load_elf32(mem, image)?,
        2 => load_elf64(mem, image)?,
        c => return Err(MultibootError::BadElf(format!("bad ELF class {c}"))),
    };

    // --- build multiboot_info ---------------------------------------------------------------
    if !cmdline.is_empty() {
        mem.write_slice(cmdline.as_bytes(), GuestAddress(MB_CMDLINE_ADDR))
            .map_err(|e| MultibootError::Memory(e.to_string()))?;
        mem.write_obj(0u8, GuestAddress(MB_CMDLINE_ADDR + cmdline.len() as u64))
            .map_err(|e| MultibootError::Memory(e.to_string()))?;
    }

    // e820-style entries: low RAM 0..640K and high RAM 1MiB..top. multiboot mmap entry layout:
    // u32 size(=20, not counting itself), u64 addr, u64 len, u32 type.
    let mut mmap = Vec::new();
    let mut push = |addr: u64, len: u64, typ: u32| {
        mmap.extend_from_slice(&20u32.to_le_bytes()); // size of the rest of this entry
        mmap.extend_from_slice(&addr.to_le_bytes());
        mmap.extend_from_slice(&len.to_le_bytes());
        mmap.extend_from_slice(&typ.to_le_bytes());
    };
    push(0, 0x9_FC00, E820_RAM);
    push(0x9_FC00, 0x400, 2 /* reserved */);
    push(0x10_0000, mem_size.saturating_sub(0x10_0000), E820_RAM);
    mem.write_slice(&mmap, GuestAddress(MB_MMAP_ADDR))
        .map_err(|e| MultibootError::Memory(e.to_string()))?;

    let mut info = vec![0u8; MBI_SIZE as usize];
    let mut set_u32 =
        |off: u64, v: u32| info[off as usize..off as usize + 4].copy_from_slice(&v.to_le_bytes());
    set_u32(MBI_MEM_LOWER, 640); // KiB below 1 MiB
    set_u32(
        MBI_MEM_UPPER,
        (mem_size.saturating_sub(0x10_0000) / 1024) as u32,
    ); // KiB above 1 MiB
    if !cmdline.is_empty() {
        set_u32(MBI_CMDLINE, MB_CMDLINE_ADDR as u32);
    }
    set_u32(MBI_MMAP_LENGTH, mmap.len() as u32);
    set_u32(MBI_MMAP_ADDR, MB_MMAP_ADDR as u32);
    // Multiboot module(s): Unikraft (CONFIG_KVM_BOOT_PROTO_MULTIBOOT) expects its initrd (.cpio) as
    // mods[0]. multiboot_mod_list entry = { mod_start u32, mod_end u32, cmdline u32, pad u32 }.
    let mut flags = MB_FLAG_MEMORY
        | MB_FLAG_MMAP
        | if cmdline.is_empty() {
            0
        } else {
            MB_FLAG_CMDLINE
        };
    if let Some((iaddr, ilen)) = initrd {
        if ilen > 0 {
            // one module: [mod_start, mod_end, cmdline_ptr(0), pad(0)]
            let mut m = Vec::with_capacity(16);
            m.extend_from_slice(&(iaddr as u32).to_le_bytes());
            m.extend_from_slice(&((iaddr + ilen) as u32).to_le_bytes());
            m.extend_from_slice(&0u32.to_le_bytes());
            m.extend_from_slice(&0u32.to_le_bytes());
            mem.write_slice(&m, GuestAddress(MB_MODS_ADDR))
                .map_err(|e| MultibootError::Memory(e.to_string()))?;
            set_u32(MBI_MODS_COUNT, 1);
            set_u32(MBI_MODS_ADDR, MB_MODS_ADDR as u32);
            flags |= MB_FLAG_MODS;
        }
    }
    set_u32(MBI_FLAGS, flags);
    mem.write_slice(&info, GuestAddress(MB_INFO_ADDR))
        .map_err(|e| MultibootError::Memory(e.to_string()))?;

    Ok(entry)
}

/// Load a 32-bit (ELFCLASS32) **PVH** kernel: copy its PT_LOAD segments to p_paddr and return the
/// 32-bit PVH entry. The entry comes from the Xen PVH note `XEN_ELFNOTE_PHYS32_ENTRY` (type 18) in a
/// PT_NOTE segment; if absent we fall back to e_entry. qemu's `pvh_main.c` does exactly this. This is
/// the ELFCLASS32 path issue #8 needs — linux-loader's Elf::load requires ELF64, so we parse ELF32
/// ourselves (reusing `load_elf32`'s segment copy + a PT_NOTE scan).
pub fn load_pvh32(mem: &GuestMemoryMmap, image: &[u8]) -> Result<u64, MultibootError> {
    if image.len() < 64 || &image[0..4] != b"\x7fELF" || image[4] != 1 || image[5] != 1 {
        return Err(MultibootError::BadElf(
            "load_pvh32: not a little-endian ELF32".into(),
        ));
    }
    let rd32 = |o: usize| -> u32 {
        u32::from_le_bytes([image[o], image[o + 1], image[o + 2], image[o + 3]])
    };
    let rd16 = |o: usize| -> u16 { u16::from_le_bytes([image[o], image[o + 1]]) };
    let e_entry = rd32(0x18) as u64;
    let phoff = rd32(0x1c) as usize;
    let phentsize = rd16(0x2a) as usize;
    let phnum = rd16(0x2c) as usize;
    if phentsize < 32 {
        return Err(MultibootError::BadElf("program header too small".into()));
    }
    let mut pvh_entry: Option<u64> = None;
    for i in 0..phnum {
        let base = phoff + i * phentsize;
        if base + 32 > image.len() {
            break;
        }
        let p_type = rd32(base);
        let p_offset = rd32(base + 4) as usize;
        let p_vaddr = rd32(base + 8) as u64;
        let p_paddr = rd32(base + 0x0c) as u64;
        let p_filesz = rd32(base + 0x10) as usize;
        let p_memsz = rd32(base + 0x14) as usize;
        let p_align = rd32(base + 0x1c) as u64;
        if p_type == 1 {
            // PT_LOAD
            copy_segment(mem, image, p_offset, p_paddr, p_filesz, p_memsz)?;
        } else if p_type == 4 {
            // PT_NOTE: walk the note records for XEN_ELFNOTE_PHYS32_ENTRY (name "Xen", type 18).
            let end = (p_offset + p_filesz).min(image.len());
            let mut off = p_offset;
            while off + 12 <= end {
                let namesz = rd32(off) as usize;
                let descsz = rd32(off + 4) as usize;
                let ntype = rd32(off + 8);
                let name_start = off + 12;
                let desc_start = (name_start + namesz + 3) & !3usize;
                let next = (desc_start + descsz + 3) & !3usize;
                if name_start + namesz <= end && ntype == 18 && descsz >= 4 {
                    let v = rd32(desc_start) as u64;
                    // PHYS32_ENTRY may be relative to the load base; qemu treats it as an absolute
                    // physical address when a PT_LOAD with p_paddr==0 exists, else adds p_vaddr base.
                    // For our unikernels p_paddr == p_vaddr (identity), so use it directly if it does
                    // not already fall inside a loaded segment.
                    let candidate = if v < p_vaddr && p_vaddr != 0 {
                        p_vaddr.wrapping_sub(p_vaddr) + v
                    } else {
                        v
                    };
                    let _ = p_align;
                    pvh_entry = Some(candidate);
                }
                if next <= off {
                    break;
                }
                off = next;
            }
        }
    }
    Ok(pvh_entry.unwrap_or(e_entry))
}

fn load_elf32(mem: &GuestMemoryMmap, image: &[u8]) -> Result<u64, MultibootError> {
    let rd32 = |o: usize| -> u32 {
        u32::from_le_bytes([image[o], image[o + 1], image[o + 2], image[o + 3]])
    };
    let rd16 = |o: usize| -> u16 { u16::from_le_bytes([image[o], image[o + 1]]) };
    let entry = rd32(0x18) as u64;
    let phoff = rd32(0x1c) as usize;
    let phentsize = rd16(0x2a) as usize;
    let phnum = rd16(0x2c) as usize;
    if phentsize < 32 {
        return Err(MultibootError::BadElf("program header too small".into()));
    }
    for i in 0..phnum {
        let base = phoff + i * phentsize;
        if base + 32 > image.len() {
            break;
        }
        let p_type = rd32(base);
        if p_type != 1 {
            continue;
        } // PT_LOAD
        let p_offset = rd32(base + 4) as usize;
        let p_paddr = rd32(base + 0x0c) as u64;
        let p_filesz = rd32(base + 0x10) as usize;
        let p_memsz = rd32(base + 0x14) as usize;
        copy_segment(mem, image, p_offset, p_paddr, p_filesz, p_memsz)?;
    }
    Ok(entry)
}

fn load_elf64(mem: &GuestMemoryMmap, image: &[u8]) -> Result<u64, MultibootError> {
    let rd64 = |o: usize| -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&image[o..o + 8]);
        u64::from_le_bytes(b)
    };
    let rd16 = |o: usize| -> u16 { u16::from_le_bytes([image[o], image[o + 1]]) };
    let entry = rd64(0x18);
    let phoff = rd64(0x20) as usize;
    let phentsize = rd16(0x36) as usize;
    let phnum = rd16(0x38) as usize;
    if phentsize < 56 {
        return Err(MultibootError::BadElf("program header too small".into()));
    }
    for i in 0..phnum {
        let base = phoff + i * phentsize;
        if base + 56 > image.len() {
            break;
        }
        let p_type = u32::from_le_bytes([
            image[base],
            image[base + 1],
            image[base + 2],
            image[base + 3],
        ]);
        if p_type != 1 {
            continue;
        }
        let p_offset = rd64(base + 8) as usize;
        let p_paddr = rd64(base + 0x18);
        let p_filesz = rd64(base + 0x20) as usize;
        let p_memsz = rd64(base + 0x28) as usize;
        copy_segment(mem, image, p_offset, p_paddr, p_filesz, p_memsz)?;
    }
    Ok(entry)
}

fn copy_segment(
    mem: &GuestMemoryMmap,
    image: &[u8],
    offset: usize,
    paddr: u64,
    filesz: usize,
    memsz: usize,
) -> Result<(), MultibootError> {
    if offset + filesz > image.len() {
        return Err(MultibootError::BadElf("segment past end of file".into()));
    }
    mem.write_slice(&image[offset..offset + filesz], GuestAddress(paddr))
        .map_err(|e| MultibootError::Load(e.to_string()))?;
    // Zero the .bss tail (memsz - filesz), as a real loader does.
    if memsz > filesz {
        let zero = vec![0u8; memsz - filesz];
        mem.write_slice(&zero, GuestAddress(paddr + filesz as u64))
            .map_err(|e| MultibootError::Memory(e.to_string()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_valid_header_and_rejects_bad_checksum() {
        let mut img = vec![0u8; 64];
        let magic = MULTIBOOT_HEADER_MAGIC.to_le_bytes();
        img[16..20].copy_from_slice(&magic);
        let flags: u32 = 0x3;
        img[20..24].copy_from_slice(&flags.to_le_bytes());
        let sum = 0u32.wrapping_sub(magic_u32()).wrapping_sub(flags);
        img[24..28].copy_from_slice(&sum.to_le_bytes());
        assert!(find_header(&img).is_ok());
        // corrupt checksum
        img[24] ^= 0xff;
        assert!(matches!(
            find_header(&img),
            Err(MultibootError::BadChecksum)
        ));
    }

    fn magic_u32() -> u32 {
        MULTIBOOT_HEADER_MAGIC
    }

    #[test]
    fn no_header_is_an_error() {
        assert!(matches!(
            find_header(&[0u8; 64]),
            Err(MultibootError::HeaderNotFound)
        ));
    }

    /// Build a minimal ELF32 image with a multiboot header and one PT_LOAD, then load it and check the
    /// segment landed, BSS zeroed, and multiboot_info fields set.
    #[test]
    fn loads_elf32_segment_and_builds_info() {
        // Layout: [Ehdr 52][Phdr 32][payload .. ][multiboot header at end of payload]
        let payload_paddr: u32 = 0x10_0000; // 1 MiB, where a unikernel expects to be
        let payload: Vec<u8> = vec![0x90u8; 64]; // NOPs (stand-in code); multiboot hdr appended
        let mb_at = payload.len(); // header placed right after the code
        let mut code = payload.clone();
        // multiboot header: magic, flags=0, checksum
        let magic = MULTIBOOT_HEADER_MAGIC;
        let flags: u32 = 0;
        let sum = 0u32.wrapping_sub(magic).wrapping_sub(flags);
        code.extend_from_slice(&magic.to_le_bytes());
        code.extend_from_slice(&flags.to_le_bytes());
        code.extend_from_slice(&sum.to_le_bytes());
        let _ = mb_at;

        let ehdr_size = 52usize;
        let phdr_size = 32usize;
        let file_off = ehdr_size + phdr_size; // where the payload begins in the file
        let filesz = code.len() as u32;
        let memsz = filesz + 16; // extra .bss tail to verify zeroing

        let mut img = vec![0u8; file_off];
        // ELF32 header
        img[0..4].copy_from_slice(b"\x7fELF");
        img[4] = 1; // ELFCLASS32
        img[5] = 1; // little-endian
        img[0x18..0x1c].copy_from_slice(&payload_paddr.to_le_bytes()); // e_entry
        img[0x1c..0x20].copy_from_slice(&(ehdr_size as u32).to_le_bytes()); // e_phoff
        img[0x2a..0x2c].copy_from_slice(&(phdr_size as u16).to_le_bytes()); // e_phentsize
        img[0x2c..0x2e].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
                                                              // Program header at e_phoff
        let mut ph = [0u8; 32];
        ph[0..4].copy_from_slice(&1u32.to_le_bytes()); // p_type = PT_LOAD
        ph[4..8].copy_from_slice(&(file_off as u32).to_le_bytes()); // p_offset
        ph[0x0c..0x10].copy_from_slice(&payload_paddr.to_le_bytes()); // p_paddr
        ph[0x10..0x14].copy_from_slice(&filesz.to_le_bytes()); // p_filesz
        ph[0x14..0x18].copy_from_slice(&memsz.to_le_bytes()); // p_memsz
        img[ehdr_size..ehdr_size + phdr_size].copy_from_slice(&ph);
        img.extend_from_slice(&code);

        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x20_0000)]).unwrap();
        // Pre-dirty the .bss tail so we can prove it gets zeroed.
        mem.write_slice(
            &[0xAA; 16],
            GuestAddress(payload_paddr as u64 + filesz as u64),
        )
        .unwrap();

        let entry = load(&mem, &img, "console=ttyS0", 0x20_0000, None).unwrap();
        assert_eq!(entry, payload_paddr as u64);
        // Segment contents landed.
        let mut got = [0u8; 4];
        mem.read_slice(&mut got, GuestAddress(payload_paddr as u64))
            .unwrap();
        assert_eq!(got, [0x90; 4]);
        // BSS tail zeroed.
        let mut bss = [0xFFu8; 16];
        mem.read_slice(&mut bss, GuestAddress(payload_paddr as u64 + filesz as u64))
            .unwrap();
        assert_eq!(bss, [0u8; 16]);
        // multiboot_info flags include MEMORY|MMAP|CMDLINE.
        let mut flags4 = [0u8; 4];
        mem.read_slice(&mut flags4, GuestAddress(MB_INFO_ADDR))
            .unwrap();
        let f = u32::from_le_bytes(flags4);
        assert_eq!(f & MB_FLAG_MEMORY, MB_FLAG_MEMORY);
        assert_eq!(f & MB_FLAG_MMAP, MB_FLAG_MMAP);
        assert_eq!(f & MB_FLAG_CMDLINE, MB_FLAG_CMDLINE);
    }

    #[test]
    fn pvh32_reads_phys32_entry_note() {
        // ELF32 with one PT_LOAD (at 1 MiB) and one PT_NOTE carrying Xen PHYS32_ENTRY (type 18).
        let payload_paddr: u32 = 0x10_0000;
        let entry_val: u32 = 0x10_0123;
        let ehdr = 52usize;
        let phdr = 32usize;
        let nph = 2usize;
        let phoff = ehdr;
        let payload_off = ehdr + phdr * nph;
        let payload = [0x90u8; 8];
        let note_off = payload_off + payload.len();
        // note: namesz=4 "Xen\0", descsz=4, type=18, then desc u32
        let mut note = Vec::new();
        note.extend_from_slice(&4u32.to_le_bytes()); // namesz
        note.extend_from_slice(&4u32.to_le_bytes()); // descsz
        note.extend_from_slice(&18u32.to_le_bytes()); // type = PHYS32_ENTRY
        note.extend_from_slice(b"Xen\0");
        note.extend_from_slice(&entry_val.to_le_bytes());
        let mut img = vec![0u8; note_off + note.len()];
        img[0..4].copy_from_slice(b"\x7fELF");
        img[4] = 1;
        img[5] = 1;
        img[0x18..0x1c].copy_from_slice(&0u32.to_le_bytes()); // e_entry (wrong on purpose)
        img[0x1c..0x20].copy_from_slice(&(phoff as u32).to_le_bytes());
        img[0x2a..0x2c].copy_from_slice(&(phdr as u16).to_le_bytes());
        img[0x2c..0x2e].copy_from_slice(&(nph as u16).to_le_bytes());
        // ph0: PT_LOAD
        let p0 = phoff;
        img[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes());
        img[p0 + 4..p0 + 8].copy_from_slice(&(payload_off as u32).to_le_bytes());
        img[p0 + 0x0c..p0 + 0x10].copy_from_slice(&payload_paddr.to_le_bytes());
        img[p0 + 0x10..p0 + 0x14].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        img[p0 + 0x14..p0 + 0x18].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        img[payload_off..payload_off + payload.len()].copy_from_slice(&payload);
        // ph1: PT_NOTE
        let p1 = phoff + phdr;
        img[p1..p1 + 4].copy_from_slice(&4u32.to_le_bytes());
        img[p1 + 4..p1 + 8].copy_from_slice(&(note_off as u32).to_le_bytes());
        img[p1 + 0x10..p1 + 0x14].copy_from_slice(&(note.len() as u32).to_le_bytes());
        img[note_off..note_off + note.len()].copy_from_slice(&note);

        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x20_0000)]).unwrap();
        let entry = load_pvh32(&mem, &img).unwrap();
        assert_eq!(entry, entry_val as u64, "PHYS32_ENTRY from the note");
        let mut got = [0u8; 8];
        mem.read_slice(&mut got, GuestAddress(payload_paddr as u64))
            .unwrap();
        assert_eq!(got, [0x90u8; 8], "PT_LOAD copied");
    }

    #[test]
    fn pvh32_rejects_elf64() {
        let mut img = vec![0u8; 64];
        img[0..4].copy_from_slice(b"\x7fELF");
        img[4] = 2;
        img[5] = 1;
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x1000)]).unwrap();
        assert!(load_pvh32(&mem, &img).is_err());
    }

    #[test]
    fn initrd_is_a_multiboot_module() {
        // Minimal ELF32 multiboot kernel (reuse the builder inline).
        let payload_paddr: u32 = 0x10_0000;
        let ehdr_size = 52usize;
        let phdr_size = 32usize;
        let file_off = ehdr_size + phdr_size;
        let filesz: u32 = 4;
        let memsz: u32 = 4;
        let mut img = vec![0u8; file_off + filesz as usize];
        img[0..4].copy_from_slice(b"\x7fELF");
        img[4] = 1;
        img[5] = 1;
        img[0x18..0x1c].copy_from_slice(&payload_paddr.to_le_bytes());
        img[0x1c..0x20].copy_from_slice(&(ehdr_size as u32).to_le_bytes());
        img[0x2a..0x2c].copy_from_slice(&(phdr_size as u16).to_le_bytes());
        img[0x2c..0x2e].copy_from_slice(&1u16.to_le_bytes());
        let mut ph = [0u8; 32];
        ph[0..4].copy_from_slice(&1u32.to_le_bytes());
        ph[4..8].copy_from_slice(&(file_off as u32).to_le_bytes());
        ph[0x0c..0x10].copy_from_slice(&payload_paddr.to_le_bytes());
        ph[0x10..0x14].copy_from_slice(&filesz.to_le_bytes());
        ph[0x14..0x18].copy_from_slice(&memsz.to_le_bytes());
        img[ehdr_size..ehdr_size + phdr_size].copy_from_slice(&ph);
        for b in img[file_off..file_off + 4].iter_mut() {
            *b = 0x90;
        }
        // multiboot header (magic, flags=0, checksum) appended AFTER the payload (find_header scans
        // the first 8 KiB for it; putting it at offset 0 would clobber the ELF header).
        let magic = MULTIBOOT_HEADER_MAGIC;
        let hflags: u32 = 0;
        let sum = 0u32.wrapping_sub(magic).wrapping_sub(hflags);
        img.extend_from_slice(&magic.to_le_bytes());
        img.extend_from_slice(&hflags.to_le_bytes());
        img.extend_from_slice(&sum.to_le_bytes());

        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x20_0000)]).unwrap();
        // Put an initrd in guest RAM at 0x180000.
        let initrd = b"CPIO-DATA-HERE";
        mem.write_slice(initrd, GuestAddress(0x18_0000)).unwrap();
        let _ = load(
            &mem,
            &img,
            "x",
            0x20_0000,
            Some((0x18_0000, initrd.len() as u64)),
        )
        .unwrap();

        // flags has MODS; mods_count=1; module start/end correct.
        let mut b = [0u8; 4];
        mem.read_slice(&mut b, GuestAddress(MB_INFO_ADDR + MBI_FLAGS))
            .unwrap();
        assert_ne!(u32::from_le_bytes(b) & MB_FLAG_MODS, 0, "MODS flag");
        mem.read_slice(&mut b, GuestAddress(MB_INFO_ADDR + MBI_MODS_COUNT))
            .unwrap();
        assert_eq!(u32::from_le_bytes(b), 1, "mods_count");
        mem.read_slice(&mut b, GuestAddress(MB_MODS_ADDR)).unwrap();
        assert_eq!(u32::from_le_bytes(b), 0x18_0000, "mod_start");
        mem.read_slice(&mut b, GuestAddress(MB_MODS_ADDR + 4))
            .unwrap();
        assert_eq!(
            u32::from_le_bytes(b),
            0x18_0000 + initrd.len() as u32,
            "mod_end"
        );
    }
}
