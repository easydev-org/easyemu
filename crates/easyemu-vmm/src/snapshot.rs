//! Pause-to-snapshot and restore of a running microvm's state (Cloud Hypervisor / Firecracker shape).
//!
//! WHAT IS CAPTURED: the BSP vCPU's architectural state (general regs, control/segment regs, LAPIC,
//! FPU/XSAVE) plus the guest RAM. Restored into a freshly-created VMM, this reproduces the paused machine.
//!
//! THE PROTOCOL: the snapshot runs ON THE RUN THREAD, because that thread owns the `VcpuFd` (a VcpuFd
//! cannot be reconstructed from a dup'd raw fd — it owns the kvm_run mmap). The daemon requests a
//! snapshot through [`request_save`]; the run loop, at the top of its next iteration (outside KVM_RUN),
//! services it and writes the file; the caller polls [`take_result`]. This keeps all vCPU ioctls on the
//! owning thread, which is the only sound way to use `get_regs()`/`get_lapic()` etc.
//!
//! The ioctl/struct handling uses kvm-ioctls' typed `VcpuFd` methods, so request numbers and sizes are
//! always correct — no hand-computed `_IO` encodings.

use std::sync::Mutex;

use kvm_ioctls::VcpuFd;

const SNAP_MAGIC: &[u8; 8] = b"EESNAP02";
const RAM_CHUNK: usize = 1 << 20;

#[derive(Debug)]
pub enum SnapshotError {
    Io(String),
    Kvm(String),
    Format(String),
}

impl std::fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SnapshotError::Io(e) => write!(f, "snapshot io: {e}"),
            SnapshotError::Kvm(e) => write!(f, "snapshot kvm: {e}"),
            SnapshotError::Format(e) => write!(f, "snapshot format: {e}"),
        }
    }
}
impl std::error::Error for SnapshotError {}

/// A pending snapshot request handled on the run thread.
enum Req {
    Save(String),
    Load(String),
}
struct Slot {
    req: Option<Req>,
    result: Option<Result<(), String>>,
    ram: (usize, u64),
}
static SLOT: Mutex<Option<Slot>> = Mutex::new(None);

/// Ask the run loop to save a snapshot to `path`. Services on the run thread; result via `take_result`.
pub fn request_save(path: &str, ram: (usize, u64)) {
    let mut g = SLOT.lock().unwrap_or_else(|e| e.into_inner());
    *g = Some(Slot {
        req: Some(Req::Save(path.to_string())),
        result: None,
        ram,
    });
}

/// Ask the run loop to restore from `path`.
pub fn request_load(path: &str, ram: (usize, u64)) {
    let mut g = SLOT.lock().unwrap_or_else(|e| e.into_inner());
    *g = Some(Slot {
        req: Some(Req::Load(path.to_string())),
        result: None,
        ram,
    });
}

/// The result of the last requested snapshot op, if it has completed (clears it).
pub fn take_result() -> Option<Result<(), String>> {
    let mut g = SLOT.lock().unwrap_or_else(|e| e.into_inner());
    g.as_mut().and_then(|s| s.result.take())
}

/// Called by the run loop each iteration (outside KVM_RUN). If a snapshot op is pending, service it with
/// this thread's `vcpu` and record the result.
pub fn service(vcpu: &VcpuFd) {
    let (req, ram) = {
        let mut g = SLOT.lock().unwrap_or_else(|e| e.into_inner());
        match g.as_mut() {
            Some(s) if s.req.is_some() => (s.req.take(), s.ram),
            _ => return,
        }
    };
    let res = match req {
        Some(Req::Save(path)) => save(vcpu, &path, ram).map_err(|e| e.to_string()),
        Some(Req::Load(path)) => load(vcpu, &path, ram).map_err(|e| e.to_string()),
        None => Ok(()),
    };
    let mut g = SLOT.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(s) = g.as_mut() {
        s.result = Some(res);
    }
}

fn save(vcpu: &VcpuFd, path: &str, (ram_host, ram_len): (usize, u64)) -> Result<(), SnapshotError> {
    use std::io::Write;
    let regs = vcpu
        .get_regs()
        .map_err(|e| SnapshotError::Kvm(e.to_string()))?;
    let sregs = vcpu
        .get_sregs()
        .map_err(|e| SnapshotError::Kvm(e.to_string()))?;
    let fpu = vcpu
        .get_fpu()
        .map_err(|e| SnapshotError::Kvm(e.to_string()))?;
    let lapic = vcpu
        .get_lapic()
        .map_err(|e| SnapshotError::Kvm(e.to_string()))?;
    let xsave = vcpu.get_xsave().ok();

    let mut out = std::io::BufWriter::new(
        std::fs::File::create(path).map_err(|e| SnapshotError::Io(e.to_string()))?,
    );
    let mut w = |b: &[u8]| {
        out.write_all(b)
            .map_err(|e| SnapshotError::Io(e.to_string()))
    };
    w(SNAP_MAGIC)?;
    w(&(ram_len).to_le_bytes())?;
    // regs
    w(&write_struct_bytes(&regs))?;
    w(&write_struct_bytes(&sregs))?;
    w(&write_struct_bytes(&fpu))?;
    w(&write_struct_bytes(&lapic))?;
    // xsave: length-prefixed, 0 if unsupported.
    match &xsave {
        Some(x) => {
            // SAFETY: kvm_xsave is a POD struct; reading its bytes for serialization is sound.
            let n = std::mem::size_of::<kvm_bindings::kvm_xsave>();
            // SAFETY: kvm_xsave is a POD struct; reading its bytes for serialization is sound.
            let b = unsafe { std::slice::from_raw_parts(x as *const _ as *const u8, n) };
            w(&(n as u32).to_le_bytes())?;
            w(b)?;
        }
        None => {
            w(&0u32.to_le_bytes())?;
        }
    }
    // RAM
    if ram_host != 0 && ram_len > 0 {
        let base = ram_host as *const u8;
        let mut off = 0u64;
        while off < ram_len {
            let n = ((ram_len - off) as usize).min(RAM_CHUNK);
            // SAFETY: base+off..+n inside the owned guest-RAM mapping.
            let s = unsafe { std::slice::from_raw_parts(base.add(off as usize), n) };
            w(s)?;
            off += n as u64;
        }
    }
    out.flush().map_err(|e| SnapshotError::Io(e.to_string()))?;
    Ok(())
}

fn load(vcpu: &VcpuFd, path: &str, (ram_host, ram_len): (usize, u64)) -> Result<(), SnapshotError> {
    use std::io::Read;
    let mut f = std::io::BufReader::new(
        std::fs::File::open(path).map_err(|e| SnapshotError::Io(e.to_string()))?,
    );
    let mut magic = [0u8; 8];
    f.read_exact(&mut magic)
        .map_err(|e| SnapshotError::Io(e.to_string()))?;
    if &magic != SNAP_MAGIC {
        return Err(SnapshotError::Format("bad magic".into()));
    }
    let mut lb = [0u8; 8];
    f.read_exact(&mut lb)
        .map_err(|e| SnapshotError::Io(e.to_string()))?;
    if u64::from_le_bytes(lb) != ram_len {
        return Err(SnapshotError::Format("RAM size mismatch".into()));
    }
    let regs: kvm_bindings::kvm_regs = read_struct(&mut f)?;
    let sregs: kvm_bindings::kvm_sregs = read_struct(&mut f)?;
    let fpu: kvm_bindings::kvm_fpu = read_struct(&mut f)?;
    let lapic: kvm_bindings::kvm_lapic_state = read_struct(&mut f)?;
    let mut xl = [0u8; 4];
    f.read_exact(&mut xl)
        .map_err(|e| SnapshotError::Io(e.to_string()))?;
    let xn = u32::from_le_bytes(xl) as usize;
    let xsave = if xn > 0 {
        let mut b = vec![0u8; xn];
        f.read_exact(&mut b)
            .map_err(|e| SnapshotError::Io(e.to_string()))?;
        Some(b)
    } else {
        None
    };

    vcpu.set_sregs(&sregs)
        .map_err(|e| SnapshotError::Kvm(e.to_string()))?;
    vcpu.set_regs(&regs)
        .map_err(|e| SnapshotError::Kvm(e.to_string()))?;
    vcpu.set_fpu(&fpu)
        .map_err(|e| SnapshotError::Kvm(e.to_string()))?;
    vcpu.set_lapic(&lapic)
        .map_err(|e| SnapshotError::Kvm(e.to_string()))?;
    if let Some(b) = xsave {
        if b.len() == std::mem::size_of::<kvm_bindings::kvm_xsave>() {
            // SAFETY: `b` is exactly kvm_xsave-sized (checked) and initialized from the file.
            let xs: &kvm_bindings::kvm_xsave = unsafe { &*(b.as_ptr() as *const _) };
            // SAFETY: `xs` is a kvm_xsave read back from a matching KVM_GET_XSAVE; set_xsave only reads it.
            let _ = unsafe { vcpu.set_xsave(xs) };
        }
    }
    if ram_host != 0 && ram_len > 0 {
        let base = ram_host as *mut u8;
        let mut off = 0u64;
        while off < ram_len {
            let m = ((ram_len - off) as usize).min(RAM_CHUNK);
            // SAFETY: base+off..+m inside the owned guest-RAM mapping.
            let s = unsafe { std::slice::from_raw_parts_mut(base.add(off as usize), m) };
            f.read_exact(s)
                .map_err(|e| SnapshotError::Io(e.to_string()))?;
            off += m as u64;
        }
    }
    Ok(())
}

/// Serialize a plain-old-data KVM struct to bytes.
fn struct_bytes<T: Copy>(v: &T) -> Vec<u8> {
    let p = v as *const T as *const u8;
    let n = std::mem::size_of::<T>();
    // SAFETY: a POD KVM struct; reading its bytes for serialization is sound.
    unsafe { std::slice::from_raw_parts(p, n).to_vec() }
}
/// Prefix `v`'s bytes with a u32 length (what save writes per struct).
fn write_struct_bytes<T: Copy>(v: &T) -> Vec<u8> {
    let b = struct_bytes(v);
    let mut out = Vec::with_capacity(4 + b.len());
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(&b);
    out
}
fn read_struct<R: std::io::Read, T: Copy + Default>(r: &mut R) -> Result<T, SnapshotError> {
    let mut lb = [0u8; 4];
    r.read_exact(&mut lb)
        .map_err(|e| SnapshotError::Io(e.to_string()))?;
    let n = u32::from_le_bytes(lb) as usize;
    if n != std::mem::size_of::<T>() {
        return Err(SnapshotError::Format(format!(
            "struct size {n} != expected {}",
            std::mem::size_of::<T>()
        )));
    }
    let mut out = T::default();
    let p = &mut out as *mut T as *mut u8;
    // SAFETY: `out` is `size_of::<T>()` bytes of POD; filling exactly that many bytes is sound.
    let buf = unsafe { std::slice::from_raw_parts_mut(p, n) };
    r.read_exact(buf)
        .map_err(|e| SnapshotError::Io(e.to_string()))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn struct_roundtrip_preserves_bytes() {
        let mut v: kvm_bindings::kvm_regs = Default::default();
        v.rip = 0xdead_beef;
        v.rsp = 0x1234;
        let buf = write_struct_bytes(&v);
        let back: kvm_bindings::kvm_regs = read_struct(&mut &buf[..]).unwrap();
        assert_eq!(back.rip, 0xdead_beef);
        assert_eq!(back.rsp, 0x1234);
    }
}
