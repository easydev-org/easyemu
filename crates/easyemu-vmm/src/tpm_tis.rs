//! TPM 2.0 TIS (TPM Interface Specification) device over MMIO, backed by an external `swtpm` socket.
//!
//! SCOPE: the register/state machine of the TCG PC Client TPM Interface Specification, exactly as
//! qemu's `hw/tpm/tpm_tis_common.c` implements it, plus a backend that relays the guest's TPM
//! command/response byte stream to a `swtpm socket` emulator over a unix socket. This is the same
//! split qemu uses: the VMM owns the TIS interface (the guest-visible FIFO/STS/ACCESS registers) and
//! the actual TPM implementation lives in swtpm (libtpms), which the VMM talks to.
//!
//! WHY swtpm: embedding a TPM implementation (all the PCRs, key hierarchies, crypto) is a huge, security
//! sensitive surface we do not want to own. qemu externalizes it to swtpm and so do we; the VMM only
//! speaks the TPM 2.0 wire protocol (a length-prefixed command in, a length-prefixed response out).
//!
//! TRANSPORT LAYOUT (per TCG PTP spec, family 2.0, Rev 00.43): a 4 KiB region per locality; the guest
//! accesses locality 0 at the base address. Registers (byte offsets within a locality):
//!   0x00 ACCESS      0x08 INT_ENABLE   0x0c INT_VECTOR  0x10 INT_STATUS
//!   0x14 INTF_CAP    0x18 STS          0x24 DATA_FIFO   0x30 INTERFACE_ID
//!   0x80..0xc0 DATA_XFIFO  0xf00 DID_VID  0xf04 RID
//! The guest drives a command by: request locality, write TPM_STS.commandReady, write the command
//! bytes to DATA_FIFO, write TPM_STS.tpmGo; then it polls STS.dataAvail and reads the response bytes.
//!
//! INTERRUPTS: TIS can signal completion with an interrupt. We raise the device GSI through the same
//! `irq_pending`/`deassert` convention the other virtio/mmio devices use, so the run loop drives it.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;

// ---- Register offsets within a locality (TCG PTP 2.0, "TPM TIS register space") ----
const REG_ACCESS: u64 = 0x00;
const REG_INT_ENABLE: u64 = 0x08;
const REG_INT_VECTOR: u64 = 0x0c;
const REG_INT_STATUS: u64 = 0x10;
const REG_INTF_CAPABILITY: u64 = 0x14;
const REG_STS: u64 = 0x18;
const REG_DATA_FIFO: u64 = 0x24;
const REG_INTERFACE_ID: u64 = 0x30;
const REG_DATA_XFIFO: u64 = 0x80;
const REG_DATA_XFIFO_END: u64 = 0xbc;
const REG_DID_VID: u64 = 0xf00;
const REG_RID: u64 = 0xf04;

// ACCESS register bits.
const ACCESS_TPM_REG_VALID_STS: u32 = 1 << 7;
const ACCESS_ACTIVE_LOCALITY: u32 = 1 << 5;
const ACCESS_BEEN_SEIZED: u32 = 1 << 4;
const ACCESS_SEIZE: u32 = 1 << 3;
const ACCESS_PENDING_REQUEST: u32 = 1 << 2;
const ACCESS_REQUEST_USE: u32 = 1 << 1;
const ACCESS_TPM_ESTABLISHMENT: u32 = 1 << 0;

// STS register bits.
const STS_TPM_FAMILY2_0: u32 = 1 << 26;
const STS_RESET_ESTABLISHMENT_BIT: u32 = 1 << 25;
const STS_COMMAND_CANCEL: u32 = 1 << 24;
const STS_VALID: u32 = 1 << 7;
const STS_COMMAND_READY: u32 = 1 << 6;
const STS_TPM_GO: u32 = 1 << 5;
const STS_DATA_AVAILABLE: u32 = 1 << 4;
const STS_EXPECT: u32 = 1 << 3;
const STS_SELFTEST_DONE: u32 = 1 << 2;
const STS_RESPONSE_RETRY: u32 = 1 << 1;

// INT_ENABLE / INT_STATUS bits.
const INT_ENABLED: u32 = 1 << 31;
const INT_DATA_AVAILABLE: u32 = 1 << 0;
const INT_STS_VALID: u32 = 1 << 1;
const INT_LOCALITY_CHANGED: u32 = 1 << 2;
const INT_COMMAND_READY: u32 = 1 << 7;
const INT_POLARITY_MASK: u32 = 3 << 3;
const INT_POLARITY_LOW_LEVEL: u32 = 1 << 3;
const INTERRUPTS_SUPPORTED: u32 =
    INT_LOCALITY_CHANGED | INT_COMMAND_READY | INT_STS_VALID | INT_DATA_AVAILABLE;

// INTF_CAPABILITY / INTERFACE_ID values for a TPM 2.0 TIS.
const CAP_INTERRUPT_LOW_LEVEL: u32 = 1 << 4;
const CAP_BURST_COUNT_DYNAMIC: u32 = 0 << 8;
const CAP_DATA_TRANSFER_64B: u32 = 3 << 9;
const CAP_INTERFACE_VERSION1_3_FOR_TPM2_0: u32 = 3 << 28;
const CAPABILITIES_SUPPORTED2_0: u32 = CAP_INTERRUPT_LOW_LEVEL
    | CAP_BURST_COUNT_DYNAMIC
    | CAP_DATA_TRANSFER_64B
    | CAP_INTERFACE_VERSION1_3_FOR_TPM2_0
    | INTERRUPTS_SUPPORTED;

const IFACE_ID_CAP_5_LOCALITIES: u32 = 1 << 8;
const IFACE_ID_CAP_TIS_SUPPORTED: u32 = 1 << 13;
const IFACE_ID_INT_SEL_LOCK: u32 = 1 << 19;
const IFACE_ID_SUPPORTED_FLAGS2_0: u32 = IFACE_ID_CAP_5_LOCALITIES | IFACE_ID_CAP_TIS_SUPPORTED;

const TPM_DID: u32 = 0x0001;
const TPM_VID: u32 = 0x0001; // PCI_VENDOR_ID_IBM
const TPM_RID: u32 = 0x0001;

const NUM_LOCALITIES: usize = 5;
const BUFFER_MAX: usize = 4096;
/// Bits of STS that survive an sts_set (selftest-done + family). Matches qemu.
const STS_KEEP: u32 = STS_SELFTEST_DONE | STS_TPM_FAMILY2_0;

#[derive(Clone, Copy, PartialEq, Eq)]
enum LocState {
    Idle,
    Ready,
    Completion,
    Execution,
    Reception,
}

#[derive(Clone, Copy)]
struct Locality {
    access: u8,
    sts: u32,
    inte: u32,
    ints: u32,
    state: LocState,
}

impl Locality {
    fn new() -> Self {
        Locality {
            access: ACCESS_TPM_REG_VALID_STS as u8,
            sts: STS_TPM_FAMILY2_0,
            inte: INT_POLARITY_LOW_LEVEL,
            ints: 0,
            state: LocState::Idle,
        }
    }
}

/// The TPM TIS device. `gsi` is the interrupt line it asserts on command completion.
pub struct TpmTis {
    loc: [Locality; NUM_LOCALITIES],
    active_locty: Option<usize>,
    buffer: [u8; BUFFER_MAX],
    rw_offset: usize,
    /// The connected swtpm data socket, or None if the backend is unavailable (device probes but every
    /// command fails with a TPM error, so the guest reports a broken TPM rather than hanging).
    sock: Option<UnixStream>,
    pub gsi: u32,
    pub irq_pending: bool,
    pub deassert: bool,
}

impl TpmTis {
    /// Connect to a running `swtpm socket` emulator's data socket at `path`. If the connect fails the
    /// device still exposes a valid TIS interface (so the guest's tpm_tis driver binds) but the backend
    /// is reported absent in ACCESS, honestly.
    pub fn connect(path: &str, gsi: u32) -> std::io::Result<Self> {
        let sock = match UnixStream::connect(path) {
            Ok(s) => Some(s),
            Err(e) => {
                tracing::warn!(path, err = %e, "TPM: could not connect to swtpm socket; TPM present but non-functional");
                None
            }
        };
        Ok(TpmTis {
            loc: [Locality::new(); NUM_LOCALITIES],
            active_locty: None,
            buffer: [0u8; BUFFER_MAX],
            rw_offset: 0,
            sock,
            gsi,
            irq_pending: false,
            deassert: false,
        })
    }

    /// Build a TIS device over an already-connected backend stream (used after `connect`, and by
    /// integration tests that bring their own swtpm socket).
    pub fn with_stream(sock: UnixStream, gsi: u32) -> Self {
        TpmTis {
            loc: [Locality::new(); NUM_LOCALITIES],
            active_locty: None,
            buffer: [0u8; BUFFER_MAX],
            rw_offset: 0,
            sock: Some(sock),
            gsi,
            irq_pending: false,
            deassert: false,
        }
    }

    /// Whether a real swtpm backend is connected (used by tests / diagnostics).
    pub fn has_backend(&self) -> bool {
        self.sock.is_some()
    }

    fn sts_set(&mut self, locty: usize, flags: u32) {
        let l = &mut self.loc[locty];
        l.sts &= STS_KEEP;
        l.sts |= flags;
    }

    fn raise_irq(&mut self, locty: usize, mask: u32) {
        if let Some(l) = self.loc.get_mut(locty) {
            if (l.inte & INT_ENABLED) != 0 && (l.inte & mask) != 0 {
                l.ints |= mask;
                self.irq_pending = true;
                self.deassert = false;
            }
        }
    }

    fn any_other_requests_use(&self, locty: usize) -> bool {
        self.loc
            .iter()
            .enumerate()
            .any(|(i, l)| i != locty && (l.access as u32 & ACCESS_REQUEST_USE) != 0)
    }

    fn new_active_locality(&mut self, new: Option<usize>) {
        let change = self.active_locty != new;
        if change {
            if let Some(old) = self.active_locty {
                // Give up the old locality's active flag.
                self.loc[old].access &= !((ACCESS_ACTIVE_LOCALITY | ACCESS_REQUEST_USE) as u8);
            }
        }
        self.active_locty = new;
        if let Some(n) = new {
            self.loc[n].access |= ACCESS_ACTIVE_LOCALITY as u8;
            self.loc[n].access &= !((ACCESS_REQUEST_USE | ACCESS_SEIZE) as u8);
        }
        if change {
            let a = new.unwrap_or(0);
            self.raise_irq(a, INT_LOCALITY_CHANGED);
        }
    }

    /// Send the buffered command to swtpm and load the response into the buffer (synchronously). A
    /// real completion sets STS.valid|dataAvail and raises the completion interrupt.
    fn tpm_send(&mut self, locty: usize) {
        self.loc[locty].state = LocState::Execution;
        let in_len = self.rw_offset;
        let mut resp = Vec::new();
        if let Some(sock) = self.sock.as_mut() {
            // swtpm's unixio data channel is the raw TPM command/response stream (no length prefix):
            // a single write of the command, then reads until the TPM2 response header's `size` bytes
            // (bytes 2..6) have arrived.
            if sock.write_all(&self.buffer[..in_len]).is_err() {
                tracing::warn!("TPM: write to swtpm failed");
            } else {
                match read_tpm_response(sock) {
                    Ok(bytes) => resp = bytes,
                    Err(e) => tracing::warn!(err = %e, "TPM: read from swtpm failed"),
                }
            }
        }
        if resp.is_empty() {
            // Synthesize a TPM 2.0 error response: TPM_ST_NO_SESSIONS (0x8001), size 10, TPM_RC_FAILURE.
            resp.extend_from_slice(&[0x80, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x01, 0x01]);
        }
        let n = resp.len().min(BUFFER_MAX);
        self.buffer[..n].copy_from_slice(&resp[..n]);
        self.rw_offset = 0;
        self.sts_set(locty, STS_VALID | STS_DATA_AVAILABLE);
        self.loc[locty].state = LocState::Completion;
        self.raise_irq(locty, INT_DATA_AVAILABLE | INT_STS_VALID);
    }

    fn data_read(&mut self, locty: usize) -> u8 {
        if (self.loc[locty].sts & STS_DATA_AVAILABLE) == 0 {
            return 0xff;
        }
        let len = tpm_cmd_size(&self.buffer).min(BUFFER_MAX);
        let mut ret = 0xff;
        if self.rw_offset < len {
            ret = self.buffer[self.rw_offset];
            self.rw_offset += 1;
        }
        if self.rw_offset >= len {
            self.sts_set(locty, STS_VALID);
            self.raise_irq(locty, INT_STS_VALID);
        }
        ret
    }

    // ---- MMIO read ----
    pub fn read(&mut self, offset: u64, data: &mut [u8]) {
        let locty = locality_from(offset);
        let off = offset & 0xffc;
        let shift = ((offset & 0x3) * 8) as u32;
        let size = data.len();
        let mut val: u32 = 0xffff_ffff;
        match off {
            REG_ACCESS => {
                val = self.loc[locty].access as u32 & !ACCESS_SEIZE;
                if self.any_other_requests_use(locty) {
                    val |= ACCESS_PENDING_REQUEST;
                }
                if !self.has_backend() {
                    val |= ACCESS_TPM_ESTABLISHMENT;
                }
            }
            REG_INT_ENABLE => val = self.loc[locty].inte,
            REG_INT_VECTOR => val = self.gsi,
            REG_INT_STATUS => val = self.loc[locty].ints,
            REG_INTF_CAPABILITY => val = CAPABILITIES_SUPPORTED2_0,
            REG_STS => {
                if self.active_locty == Some(locty) {
                    if (self.loc[locty].sts & STS_DATA_AVAILABLE) != 0 {
                        let len = tpm_cmd_size(&self.buffer).min(BUFFER_MAX);
                        let burst = len.saturating_sub(self.rw_offset) as u32;
                        val = (burst << 8) | self.loc[locty].sts;
                    } else {
                        let mut avail = (BUFFER_MAX - self.rw_offset) as u32;
                        if size == 1 && avail > 0xff {
                            avail = 0xff;
                        }
                        val = (avail << 8) | self.loc[locty].sts;
                    }
                } else {
                    // Not the active locality: qemu returns 0 (val stays 0xffff_ffff masked below only
                    // when active). Match qemu: val was initialized to all-ones but the STS case sets 0
                    // when the locality is not active; callers see 0.
                    val = 0;
                }
            }
            REG_DATA_FIFO | REG_DATA_XFIFO..=REG_DATA_XFIFO_END => {
                if self.active_locty == Some(locty) {
                    let mut n = size;
                    // Do not read past the FIFO window on a given access.
                    if n > (4 - (offset & 0x3)) as usize {
                        n = (4 - (offset & 0x3)) as usize;
                    }
                    val = 0;
                    for i in 0..n {
                        let v = if self.loc[locty].state == LocState::Completion {
                            self.data_read(locty)
                        } else {
                            0xff
                        };
                        val |= (v as u32) << (8 * i);
                    }
                    // shift was folded into the per-byte assembly above.
                    write_le(data, val, 0);
                    return;
                } else {
                    val = 0;
                }
            }
            REG_INTERFACE_ID => val = IFACE_ID_SUPPORTED_FLAGS2_0,
            REG_DID_VID => val = (TPM_DID << 16) | TPM_VID,
            REG_RID => val = TPM_RID,
            _ => {}
        }
        write_le(data, val >> shift, 0);
    }

    // ---- MMIO write ----
    pub fn write(&mut self, offset: u64, data: &[u8]) {
        let locty = locality_from(offset);
        if locty == 4 {
            return; // locality 4 is reserved by the spec; ignore writes (qemu does the same)
        }
        let off = offset & 0xffc;
        let shift = ((offset & 0x3) * 8) as u32;
        let size = data.len().min(4);
        let raw = read_le(data, size);
        let mask: u32 = match size {
            1 => 0xff,
            2 => 0xffff,
            _ => 0xffff_ffff,
        };
        let val = (raw & mask) << shift;

        match off {
            REG_ACCESS => {
                let mut val = val;
                if (val & ACCESS_SEIZE) != 0 {
                    val &= !(ACCESS_REQUEST_USE | ACCESS_ACTIVE_LOCALITY);
                }
                if (val & ACCESS_ACTIVE_LOCALITY) != 0 {
                    if self.active_locty == Some(locty) {
                        // Release: hand off to the highest locality requesting use, else none.
                        let mut next = None;
                        for c in (0..NUM_LOCALITIES).rev() {
                            if (self.loc[c].access as u32 & ACCESS_REQUEST_USE) != 0 {
                                next = Some(c);
                                break;
                            }
                        }
                        self.new_active_locality(next);
                    } else {
                        self.loc[locty].access &= !(ACCESS_REQUEST_USE as u8);
                    }
                }
                if (val & ACCESS_BEEN_SEIZED) != 0 {
                    self.loc[locty].access &= !(ACCESS_BEEN_SEIZED as u8);
                }
                if (val & ACCESS_REQUEST_USE) != 0 && self.active_locty != Some(locty) {
                    if self.active_locty.is_some() {
                        self.loc[locty].access |= ACCESS_REQUEST_USE as u8;
                    } else {
                        self.new_active_locality(Some(locty));
                    }
                }
            }
            REG_INT_ENABLE => {
                let l = &mut self.loc[locty];
                l.inte &= mask;
                l.inte |= val & (INT_ENABLED | INT_POLARITY_MASK | INTERRUPTS_SUPPORTED);
            }
            REG_INT_VECTOR => { /* hard-wired, ignore */ }
            REG_INT_STATUS => {
                if (val & INTERRUPTS_SUPPORTED) != 0
                    && (self.loc[locty].ints & INTERRUPTS_SUPPORTED) != 0
                {
                    self.loc[locty].ints &= !val;
                    if self.loc[locty].ints == 0 {
                        self.deassert = true;
                    }
                }
                self.loc[locty].ints &= !(val & INTERRUPTS_SUPPORTED);
            }
            REG_STS => {
                if self.active_locty != Some(locty) {
                    return;
                }
                if (val & STS_COMMAND_CANCEL) != 0 {
                    // Best effort: we service commands synchronously, so nothing to cancel.
                }
                if (val & STS_RESET_ESTABLISHMENT_BIT) != 0 {
                    if locty == 3 || locty == 4 {
                        self.loc[locty].access &= !(ACCESS_TPM_ESTABLISHMENT as u8);
                    }
                }
                let val = val & (STS_COMMAND_READY | STS_TPM_GO | STS_RESPONSE_RETRY);
                if val == STS_COMMAND_READY {
                    match self.loc[locty].state {
                        LocState::Ready => self.rw_offset = 0,
                        LocState::Idle => {
                            self.sts_set(locty, STS_COMMAND_READY);
                            self.loc[locty].state = LocState::Ready;
                            self.raise_irq(locty, INT_COMMAND_READY);
                        }
                        LocState::Execution | LocState::Reception => {
                            // Abort the running command and go ready.
                            self.loc[locty].state = LocState::Ready;
                            self.sts_set(locty, STS_COMMAND_READY);
                            self.raise_irq(locty, INT_COMMAND_READY);
                        }
                        LocState::Completion => {
                            self.rw_offset = 0;
                            self.loc[locty].state = LocState::Ready;
                            if (self.loc[locty].sts & STS_COMMAND_READY) == 0 {
                                self.sts_set(locty, STS_COMMAND_READY);
                                self.raise_irq(locty, INT_COMMAND_READY);
                            }
                            self.loc[locty].sts &= !STS_DATA_AVAILABLE;
                        }
                    }
                } else if val == STS_TPM_GO {
                    if self.loc[locty].state == LocState::Reception
                        && (self.loc[locty].sts & STS_EXPECT) == 0
                    {
                        self.tpm_send(locty);
                    }
                } else if val == STS_RESPONSE_RETRY {
                    if self.loc[locty].state == LocState::Completion {
                        self.rw_offset = 0;
                        self.sts_set(locty, STS_VALID | STS_DATA_AVAILABLE);
                    }
                }
            }
            REG_DATA_FIFO | REG_DATA_XFIFO..=REG_DATA_XFIFO_END => {
                if self.active_locty != Some(locty) {
                    return;
                }
                match self.loc[locty].state {
                    LocState::Idle | LocState::Execution | LocState::Completion => {}
                    _ => {
                        if self.loc[locty].state == LocState::Ready {
                            self.loc[locty].state = LocState::Reception;
                            self.sts_set(locty, STS_EXPECT | STS_VALID);
                        }
                        // Write `size` bytes, low byte first (the register shift is already applied).
                        let mut x = val >> shift;
                        let mut n = size;
                        if n as u64 > 4 - (offset & 0x3) {
                            n = (4 - (offset & 0x3)) as usize;
                        }
                        while (self.loc[locty].sts & STS_EXPECT) != 0 && n > 0 {
                            if self.rw_offset < BUFFER_MAX {
                                self.buffer[self.rw_offset] = (x & 0xff) as u8;
                                self.rw_offset += 1;
                                x >>= 8;
                                n -= 1;
                            } else {
                                self.sts_set(locty, STS_VALID);
                            }
                        }
                        // Complete packet detection (header size field at bytes 2..6).
                        if self.rw_offset > 5 && (self.loc[locty].sts & STS_EXPECT) != 0 {
                            let need_irq = (self.loc[locty].sts & STS_VALID) == 0;
                            let len = tpm_cmd_size(&self.buffer);
                            if len > self.rw_offset {
                                self.sts_set(locty, STS_EXPECT | STS_VALID);
                            } else {
                                self.sts_set(locty, STS_VALID);
                            }
                            if need_irq {
                                self.raise_irq(locty, INT_STS_VALID);
                            }
                        }
                    }
                }
            }
            REG_INTERFACE_ID => {
                if (val & IFACE_ID_INT_SEL_LOCK) != 0 {
                    for l in self.loc.iter_mut() {
                        l.access |= ACCESS_TPM_REG_VALID_STS as u8; // keep valid; iface_id lock is benign
                    }
                }
            }
            _ => {}
        }
    }
}

/// TPM 2.0 command/response header: tag u16, size u32, so the total length is bytes 2..6.
fn tpm_cmd_size(buf: &[u8; BUFFER_MAX]) -> usize {
    if buf.len() < 6 {
        return 0;
    }
    u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]) as usize
}

fn locality_from(addr: u64) -> usize {
    ((addr >> 12) & 0x7) as usize
}

fn write_le(data: &mut [u8], val: u32, dst: usize) {
    let b = val.to_le_bytes();
    for (k, out) in data.iter_mut().enumerate() {
        *out = b.get(dst + k).copied().unwrap_or(0);
    }
}

fn read_le(data: &[u8], size: usize) -> u32 {
    let mut v = [0u8; 4];
    for i in 0..size.min(4).min(data.len()) {
        v[i] = data[i];
    }
    u32::from_le_bytes(v)
}

/// Read one TPM 2.0 response from swtpm: the unixio data channel carries the raw response, whose
/// length is encoded in the header's `size` field (big-endian, bytes 2..6). Read the 6-byte prefix,
/// then the remainder.
fn read_tpm_response(sock: &mut UnixStream) -> std::io::Result<Vec<u8>> {
    let mut hdr = [0u8; 6];
    sock.read_exact(&mut hdr)?;
    let size = u32::from_be_bytes([hdr[2], hdr[3], hdr[4], hdr[5]]) as usize;
    if size < 6 || size > 65536 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("bad TPM response size {size}"),
        ));
    }
    let mut body = vec![0u8; size - 6];
    sock.read_exact(&mut body)?;
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&body);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rd(d: &mut TpmTis, off: u64) -> u32 {
        let mut b = [0u8; 4];
        d.read(off, &mut b);
        u32::from_le_bytes(b)
    }

    #[test]
    fn probe_registers() {
        let mut d = TpmTis::connect("/nonexistent-swTpm-socket", 5).unwrap();
        assert!(!d.has_backend());
        // DID_VID reads as tiny-zero-style identity, RID, INTF_CAP non-zero for TPM 2.0.
        assert_eq!(rd(&mut d, REG_DID_VID), (TPM_DID << 16) | TPM_VID);
        assert_eq!(rd(&mut d, REG_RID), TPM_RID);
        assert_ne!(rd(&mut d, REG_INTF_CAPABILITY), 0);
        assert_eq!(rd(&mut d, REG_INTERFACE_ID), IFACE_ID_SUPPORTED_FLAGS2_0);
        // Activate locality 0 (the driver does this first); STS then reports the TPM 2.0 family bits.
        d.write(REG_ACCESS, &(ACCESS_REQUEST_USE as u32).to_le_bytes());
        assert_ne!(rd(&mut d, REG_STS) & STS_TPM_FAMILY2_0, 0);
    }

    /// End-to-end against a REAL swtpm: spawn `swtpm socket`, connect, drive the TIS handshake, and
    /// verify a real TPM2_GetCapability response. Ignored by default (needs the swtpm binary); run with
    /// `cargo test -- --ignored tpm_real_backend`. This is the check that proves the device relays a
    /// real command to a real TPM, not just the local stub path.
    #[test]
    #[ignore]
    fn real_backend_get_capability() {
        let dir = format!("/tmp/easyemu-tpmtest-{}", std::process::id());
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = format!("{dir}/sock");
        let mut child = match std::process::Command::new("swtpm")
            .args([
                "socket",
                "--tpm2",
                "--tpmstate",
                &format!("dir={dir}"),
                "--server",
                &format!("type=unixio,path={sock}"),
                "--ctrl",
                &format!("type=unixio,path={dir}/ctrl"),
                "--flags",
                "not-need-init,startup-clear",
            ])
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                eprintln!("swtpm not available ({e}); skipping");
                return;
            }
        };
        // Wait for the socket to appear.
        for _ in 0..100 {
            if std::path::Path::new(&sock).exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let stream = UnixStream::connect(&sock).expect("connect swtpm");
        let mut t = TpmTis::with_stream(stream, 8);
        // locality 0, commandReady.
        t.write(REG_ACCESS, &(ACCESS_REQUEST_USE as u32).to_le_bytes());
        t.write(REG_STS, &(STS_COMMAND_READY as u32).to_le_bytes());
        // TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES=6, TPM_PT_MANUFACTURER=0x105, 1).
        let mut cmd = Vec::new();
        cmd.extend_from_slice(&0x8001u16.to_be_bytes());
        cmd.extend_from_slice(&22u32.to_be_bytes());
        cmd.extend_from_slice(&0x17au32.to_be_bytes());
        cmd.extend_from_slice(&6u32.to_be_bytes());
        cmd.extend_from_slice(&0x105u32.to_be_bytes());
        cmd.extend_from_slice(&1u32.to_be_bytes());
        for chunk in cmd.chunks(4) {
            t.write(REG_DATA_FIFO, chunk);
        }
        t.write(REG_STS, &(STS_TPM_GO as u32).to_le_bytes());
        let mut s = [0u8; 4];
        t.read(REG_STS, &mut s);
        assert_ne!(
            u32::from_le_bytes(s) & STS_DATA_AVAILABLE,
            0,
            "dataAvail not set"
        );
        let mut resp = Vec::new();
        let mut need = 6;
        while resp.len() < need {
            let mut b = [0u8; 4];
            t.read(REG_DATA_FIFO, &mut b);
            resp.extend_from_slice(&b);
            if resp.len() >= 6 {
                need = u32::from_be_bytes([resp[2], resp[3], resp[4], resp[5]]) as usize;
            }
        }
        resp.truncate(need);
        assert_eq!(&resp[0..2], &[0x80, 0x01], "tag");
        assert_eq!(
            u32::from_be_bytes([resp[6], resp[7], resp[8], resp[9]]),
            0,
            "rc"
        );
        // Header(10) + moreData(1) + count(4) + property(4) = value at offset 19..23; the manufacturer
        // is a 4-byte big-endian id (swtpm reports "IBM" = 0x49424d00).
        let mfg = u32::from_be_bytes([resp[19], resp[20], resp[21], resp[22]]);
        eprintln!(
            "TPM_PT_MANUFACTURER = {mfg:#x} ({})",
            String::from_utf8_lossy(&mfg.to_be_bytes())
        );
        assert_eq!(mfg, 0x4942_4d00, "swtpm manufacturer id");
        let _ = child.kill();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_backend_still_completes_with_error_response() {
        // A command with no backend must produce a syntactically valid TPM error response, not hang.
        let mut d = TpmTis::connect("/nonexistent-swTpm-socket", 5).unwrap();
        // Request locality 0.
        d.write(REG_ACCESS, &(ACCESS_REQUEST_USE as u32).to_le_bytes());
        // commandReady.
        d.write(REG_STS, &(STS_COMMAND_READY as u32).to_le_bytes());
        // A minimal (bogus) TPM2 command: tag 0x8001, size 10, cmd 0x144, body u16.
        let cmd = [0x80u8, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x01, 0x44, 0x00, 0x00];
        // A TIS data register is at most 4 bytes; real drivers write the command in 4-byte chunks.
        for chunk in cmd.chunks(4) {
            d.write(REG_DATA_FIFO, chunk);
        }
        // tpmGo.
        d.write(REG_STS, &(STS_TPM_GO as u32).to_le_bytes());
        // STS.dataAvail now set.
        assert_ne!(rd(&mut d, REG_STS) & STS_DATA_AVAILABLE, 0);
        // The synthesized error response header: tag 0x8001, size 10, rc 0x101. Read in 4-byte
        // chunks (a TIS data register is at most 4 bytes per access).
        let mut hdr = Vec::new();
        while hdr.len() < 10 {
            let mut b = [0u8; 4];
            d.read(REG_DATA_FIFO, &mut b);
            hdr.extend_from_slice(&b);
        }
        assert_eq!(&hdr[0..2], &[0x80, 0x01]);
        assert_eq!(u32::from_be_bytes([hdr[2], hdr[3], hdr[4], hdr[5]]), 10);
        assert_eq!(&hdr[6..10], &[0x00, 0x00, 0x01, 0x01]); // TPM_RC_FAILURE
    }
}
