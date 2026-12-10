//! OVMF (UEFI) firmware loading for the `pc` machine.
//!
//! The firmware is split exactly like qemu's 4 MiB layout: a 528 KiB VARS region (writable NVRAM)
//! followed by a 3.5 MiB CODE region, together filling the top 4 MiB of the 32-bit address space
//! (0xFFC00000 .. 0x100000000). The x86 reset vector lives in the last 16 bytes of the CODE region,
//! which therefore lands at the architectural reset address 0xFFFFFFF0 - a real CPU fetch at
//! 0xFFFFFFF0 runs OVMF's reset stub. We copy VARS then CODE into one 4 MiB guest-physical region.

pub const VARS_SIZE: u64 = 0x84000; // 528 KiB
pub const CODE_SIZE: u64 = 0x37C000; // 3.5 MiB
pub const FIRMWARE_SIZE: u64 = VARS_SIZE + CODE_SIZE; // 0x400000 (4 MiB)
/// Guest-physical base of the firmware region: the top 4 MiB below 4 GiB.
pub const FIRMWARE_BASE: u64 = 0x1_0000_0000 - FIRMWARE_SIZE; // 0xFFC00000
/// The architectural x86 reset vector (CS.base 0xFFFF0000 : IP 0xFFF0).
pub const RESET_VECTOR: u64 = 0xFFFF_FFF0;

/// Read OVMF CODE + VARS from disk into a single flash image laid out VARS|CODE, sized to the actual
/// firmware (not a hardcoded 4 MiB). Returns (image, guest base) where base = 1GiB*4 - image_len so the
/// architectural reset vector 0xFFFFFFF0 lands in the image's final 16 bytes. MEASURED: the macOS
/// firmware is a 2 MiB build (128 KiB VARS + ~1.9 MiB CODE) and the published macos.rom is 1.9 MiB; the
/// old fixed 4 MiB layout put CODE at the wrong offset, so the reset stub fetched garbage and the
/// screen stayed black. Supporting the real size lets a 2 MiB OVMF boot.
pub fn load_sized(code_path: &str, vars_path: &str) -> std::io::Result<(Vec<u8>, u64)> {
    let (image, base, _vlen) = load_sized_ex(code_path, vars_path)?;
    Ok((image, base))
}

/// Like `load_sized` but also returns the length of the VARS region (the low `vlen` bytes of the
/// image) so the owner can write guest-modified variables back to `vars_path` on exit (qemu parity:
/// qemu's pflash backend flushes the variable store; without this a guest's SetVariable — e.g.
/// Windows bootmgr recording Boot0000/BootOrder and boot success — is lost, so OVMF starts every run
/// from a pristine store).
pub fn load_sized_ex(code_path: &str, vars_path: &str) -> std::io::Result<(Vec<u8>, u64, usize)> {
    let code = std::fs::read(code_path)?;
    let vars = std::fs::read(vars_path)?;
    // Total flash size: round (vars+code) up to a power of two >= 1 MiB, capped at 4 MiB. The default
    // OVMF (3.5 MiB code + 528 KiB vars) lands on 4 MiB as before; a 2 MiB build lands on 2 MiB.
    let need = vars.len() + code.len();
    let mut total: usize = 1 << 20;
    while total < need && total < (4 << 20) {
        total <<= 1;
    }
    let base = 0x1_0000_0000u64 - total as u64;
    let mut image = vec![0xFFu8; total];
    // qemu layout (hw/i386/pc_sysfw.c): VARS (flash1) is mapped BELOW, CODE (flash0) at the very top
    // so its last 16 bytes are the reset vector at 0xFFFFFFF0. Fill VARS at the low end, CODE at the
    // high end — identical to qemu.
    let vlen = vars.len().min(total);
    image[..vlen].copy_from_slice(&vars[..vlen]);
    let clen = code.len().min(total.saturating_sub(vlen));
    let cstart = total - clen;
    image[cstart..].copy_from_slice(&code[code.len() - clen..]);
    Ok((image, base, vlen))
}

/// Read OVMF CODE + VARS from disk into a single 4 MiB image laid out VARS|CODE.
pub fn load(code_path: &str, vars_path: &str) -> std::io::Result<Vec<u8>> {
    let code = std::fs::read(code_path)?;
    let vars = std::fs::read(vars_path)?;
    // Accept either a full 4 MiB split image or exact-size regions; pad/truncate to the split sizes.
    let mut image = vec![0xFFu8; FIRMWARE_SIZE as usize]; // flash defaults to 0xFF (erased)
    let vlen = vars.len().min(VARS_SIZE as usize);
    image[..vlen].copy_from_slice(&vars[..vlen]);
    let clen = code.len().min(CODE_SIZE as usize);
    image[VARS_SIZE as usize..VARS_SIZE as usize + clen].copy_from_slice(&code[..clen]);
    Ok(image)
}

/// The reset vector must land in the last 16 bytes of the image; verify the layout is sane.
pub fn reset_vector_in_image() -> u64 {
    FIRMWARE_BASE + FIRMWARE_SIZE - 16
}

/// A flat legacy-BIOS image (e.g. SeaBIOS `bios-256k.bin`, 256 KiB). Returns (image, guest base).
/// The image is loaded so its LAST byte is at 0xFFFFFFFF, i.e. base = 0x1_0000_0000 - len, which puts
/// the architectural reset vector 0xFFFFFFF0 inside the image's final 16 bytes. SeaBIOS then runs from
/// reset, scans for a bootable MBR disk and boots a BIOS-only guest (NetBSD's published disk).
pub fn load_bios(code_path: &str) -> std::io::Result<(Vec<u8>, u64)> {
    let img = std::fs::read(code_path)?;
    if img.is_empty() || img.len() > 0x10_0000 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("BIOS image {code_path} has implausible size {} (want <= 1 MiB)", img.len()),
        ));
    }
    let base = 0x1_0000_0000u64 - img.len() as u64;
    Ok((img, base))
}
