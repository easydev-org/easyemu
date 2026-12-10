//! Minimal GDB remote-serial-protocol (RSP) stub for debugging a guest (e.g. Windows bootmgfw.efi).
//!
//! DESIGN: the RSP listener runs on a background thread that only ACCEPTS the connection and then
//! coordinates with the vCPU run loop through a small shared `GdbShared`. All register/memory access
//! happens ON the run-loop thread (it owns the `VcpuFd`), so there is no cross-thread vcpu borrow and
//! no KVM thread-safety hazard: when the run loop hits a breakpoint or a step completes (or the initial
//! halt), it calls `service_until_continue`, which drives the RSP conversation inline. While that call
//! blocks, KVM_RUN is not re-entered, so the guest is genuinely stopped.
//!
//! Breakpoints use KVM hardware breakpoints (KVM_GUESTDBG_USE_HW_BP + a DR0..DR3 slot), so guest code
//! bytes are never modified (important: the same disk/firmware must keep working unmodified).
//!
//! Enabled with EASYEMU_GDB=<listen-addr> e.g. EASYEMU_GDB=127.0.0.1:1234. The stub starts in a halted
//! state only if EASYEMU_GDB_HALT=1; otherwise it runs until the first breakpoint/step.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

/// Commands the run-loop thread consumes while servicing the RSP connection.
#[derive(Default)]
pub struct GdbShared {
    /// Up to 4 hardware execution breakpoints (guest virtual addresses).
    pub breakpoints: [u64; 4],
    /// Whether each breakpoint slot is armed.
    pub bp_armed: [bool; 4],
    /// Single-step one instruction then stop again.
    pub single_step: bool,
    /// True while the guest is held stopped and we are servicing the client.
    pub paused: bool,
    /// True if the current stop was caused by a breakpoint/step (so gdb is blocked in `continue`
    /// and needs an unsolicited stop reply); false for the initial attach (gdb sends `?`).
    pub stop_is_bp: bool,
    /// Software-breakpoint bookkeeping: for each of the 4 bp slots, the original byte we overwrote
    /// with 0xCC (None until the page is mapped and patched), and whether it is currently patched.
    pub sw_orig: [Option<u8>; 4],
    pub sw_patched: [bool; 4],
    /// Conditional breakpoint: when `bp_cond_reg[i] >= 0`, the breakpoint only STOPS the guest if
    /// GPR `bp_cond_reg[i]` equals `bp_cond_val[i]`. On a non-matching hit the loop transparently
    /// steps past the int3 and continues (no RSP round-trip) — essential for hot paths (a function
    /// called thousands of times where we only care about one call, e.g. BcdUtilGetBootOption for a
    /// specific element). Set via the `Z` packet extension `Z0,<addr>,<kind>;<reg>;<val>`.
    pub bp_cond_reg: [i8; 4],
    pub bp_cond_val: [u64; 4],
    /// Set when a SW breakpoint has been hit and its original byte restored (so the loop must
    /// re-patch it when the client continues).
    pub sw_needs_rearm: [bool; 4],
    /// Set by the RSP thread when it has a live client that wants control.
    pub attached: bool,
}

/// What the client asked us to do when it left the service loop.
#[derive(Clone, Copy, PartialEq)]
pub enum Resume {
    /// Continue running the guest.
    Continue,
    /// Step one instruction then stop again.
    Step,
}

pub type Shared = Arc<Mutex<GdbShared>>;

/// Which stop reason we are servicing (affects the initial RSP packet).
#[derive(Clone, Copy)]
pub enum StopReason {
    /// First entry, before anything ran.
    Initial,
    /// A hardware breakpoint fired.
    Breakpoint(u64),
    /// A single-step completed.
    Step,
}

/// Register order the x86-64 GDB stub expects (gdb's `g` packet): all 16 GPRs, then rip, then
/// eflags, then segment bases, then the rest. We only fill the ones gdb needs to unwind/step.
pub struct Regs {
    pub rax: u64, pub rbx: u64, pub rcx: u64, pub rdx: u64,
    pub rsi: u64, pub rdi: u64, pub rbp: u64, pub rsp: u64,
    pub r8: u64, pub r9: u64, pub r10: u64, pub r11: u64,
    pub r12: u64, pub r13: u64, pub r14: u64, pub r15: u64,
    pub rip: u64, pub eflags: u64,
}

/// Start the RSP listener on a background thread. Returns the shared state the run loop uses, or
/// None if EASYEMU_GDB is unset / the address is invalid.
pub fn maybe_start() -> Option<Shared> {
    let addr = std::env::var("EASYEMU_GDB").ok()?;
    let listener = match TcpListener::bind(&addr) {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!(addr = %addr, err = %e, "gdbstub: bind failed");
            return None;
        }
    };
    let shared: Shared = Arc::new(Mutex::new(GdbShared::default()));
    let sh2 = shared.clone();
    std::thread::spawn(move || {
        tracing::info!(addr = %addr, "gdbstub: listening (RSP). Attach gdb with: target remote <host>:<port>");
        for stream in listener.incoming() {
            match stream {
                Ok(s) => {
                    tracing::info!("gdbstub: client connected");
                    { let mut g = sh2.lock().unwrap(); g.attached = true; g.paused = true; g.stop_is_bp = false; }
                    // The actual protocol is driven from the run-loop thread; here we only mark
                    // attachment. We keep the stream by handing it to the loop via a one-shot slot.
                    // Simplest correct approach: store the stream in a global parking lot the loop
                    // picks up. We use a thread-local-less static Mutex<Option<TcpStream>>.
                    *PENDING.lock().unwrap() = Some(s);
                    crate::wake();
                }
                Err(e) => tracing::warn!(err = %e, "gdbstub: accept failed"),
            }
        }
    });
    Some(shared)
}

/// A connected TcpStream waiting to be picked up by the run-loop thread.
pub static PENDING: Mutex<Option<TcpStream>> = Mutex::new(None);

fn checksum(b: &[u8]) -> u8 {
    b.iter().fold(0u8, |a, &c| a.wrapping_add(c))
}

fn send_pkt(s: &mut TcpStream, body: &[u8]) {
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(b'$');
    let mut sum = 0u8;
    for &c in body {
        sum = sum.wrapping_add(c);
        if c == b'#' || c == b'$' || c == b'}' {
            out.push(b'}');
            out.push(c ^ 0x20);
        } else {
            out.push(c);
        }
    }
    out.push(b'#');
    out.extend_from_slice(format!("{:02x}", sum).as_bytes());
    let _ = s.write_all(&out);
    let _ = s.flush();
}

fn recv_pkt(s: &mut TcpStream) -> Option<Vec<u8>> {
    // Ignore bytes until '$', then read until '#' + 2 checksum hex.
    let mut b = [0u8; 1];
    loop {
        s.read_exact(&mut b).ok()?;
        if b[0] == b'$' {
            break;
        }
        if b[0] == 0x03 {
            // Ctrl-C interrupt
            return Some(vec![0x03]);
        }
    }
    let mut body = Vec::new();
    loop {
        s.read_exact(&mut b).ok()?;
        if b[0] == b'#' {
            let mut ck = [0u8; 2];
            s.read_exact(&mut ck).ok()?;
            break;
        }
        if b[0] == b'}' {
            s.read_exact(&mut b).ok()?;
            body.push(b[0] ^ 0x20);
        } else {
            body.push(b[0]);
        }
    }
    let _ = s.write_all(b"+");
    Some(body)
}

fn hex_u64(regs: &[u8], i: usize) -> u64 {
    let mut v = 0u64;
    for k in 0..8 {
        let idx = i * 8 + k;
        let hi = hexval(regs[idx * 2]);
        let lo = hexval(regs[idx * 2 + 1]);
        v |= (((hi << 4) | lo) as u64) << (k * 8);
    }
    v
}

fn hexval(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => 0,
    }
}

fn hexbytes(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() / 2);
    let mut i = 0;
    while i + 1 < s.len() {
        out.push((hexval(s[i]) << 4) | hexval(s[i + 1]));
        i += 2;
    }
    out
}

fn hexstr(buf: &[u8]) -> Vec<u8> {
    let mut o = Vec::with_capacity(buf.len() * 2);
    for &b in buf {
        o.extend_from_slice(format!("{:02x}", b).as_bytes());
    }
    o
}

/// Build the `g` packet at gdb's EXACT x86-64 byte offsets (from `maint print raw-registers`):
/// rax0 rbx8 rcx16 rdx24 rsi32 rdi40 rbp48 rsp56 r8:64.. r15:120, rip@128(8), eflags@136(4),
/// cs@140 ss@144 ds@148 es@152 fs@156 gs@160 (each 4), st0..st7@164.. (10 each), fpu ctrl@244..268,
/// orig_rax@552(8). We emit a 560-byte buffer with the known values placed correctly and the rest 0,
/// which is what gdb's regcache expects for this architecture.
fn regs_to_g(r: &Regs) -> Vec<u8> {
    let mut b = vec![0u8; 560];
    let put = |b: &mut [u8], off: usize, v: u64, n: usize| {
        let bytes = v.to_le_bytes();
        b[off..off + n].copy_from_slice(&bytes[..n]);
    };
    let gpr = [
        r.rax, r.rbx, r.rcx, r.rdx, r.rsi, r.rdi, r.rbp, r.rsp,
        r.r8, r.r9, r.r10, r.r11, r.r12, r.r13, r.r14, r.r15,
    ];
    for (i, &v) in gpr.iter().enumerate() {
        put(&mut b, i * 8, v, 8);
    }
    put(&mut b, 128, r.rip, 8);
    put(&mut b, 136, r.eflags, 4);
    // cs,ss,ds,es,fs,gs selectors (4 bytes each)
    put(&mut b, 140, 0x33, 4);
    put(&mut b, 144, 0x2b, 4);
    put(&mut b, 148, 0x23, 4);
    put(&mut b, 152, 0x23, 4);
    put(&mut b, 156, 0x23, 4);
    put(&mut b, 160, 0x23, 4);
    hexstr(&b)
}

/// Serve the RSP conversation until the client issues a continue (returns the shared-state changes it
/// made: breakpoints, step). `get_regs`/`get_mem`/`set_mem` are closures so this module stays decoupled
/// from KVM types; the caller supplies them bound to the actual vcpu.
pub fn service(
    stream: &mut TcpStream,
    shared: &Shared,
    reason: StopReason,
    regs: &Regs,
    read_mem: &dyn Fn(u64, usize) -> Vec<u8>,
    write_mem: &dyn Fn(u64, &[u8]),
) -> Resume {
    // For a breakpoint/step stop (not the initial halt), gdb is blocked in `continue` waiting for an
    // unsolicited stop reply — send it now, before reading any command.
    if !matches!(reason, StopReason::Initial) {
        send_pkt(stream, b"S05");
    }
    loop {
        let pkt = match recv_pkt(stream) {
            Some(p) => p,
            None => return Resume::Continue, // client gone
        };
        if pkt.is_empty() {
            continue;
        }
        let cmd = pkt[0];
        match cmd {
            b'?' => {
                let body = match reason {
                    StopReason::Initial => b"S05".to_vec(),
                    StopReason::Breakpoint(_) => b"S05".to_vec(),
                    StopReason::Step => b"S05".to_vec(),
                };
                send_pkt(stream, &body);
            }
            b'g' => {
                send_pkt(stream, &regs_to_g(regs));
            }
            b'p' => {
                // p<regnum>: read one register (hex). Map 0..15 GPR, 16=rip, 17=eflags.
                let n = std::str::from_utf8(&pkt[1..])
                    .ok()
                    .and_then(|s| usize::from_str_radix(s, 16).ok())
                    .unwrap_or(0);
                let g = regs_to_g(regs);
                if n < 18 {
                    send_pkt(stream, &g[n * 16..(n + 1) * 16]);
                } else {
                    send_pkt(stream, b"0000000000000000");
                }
            }
            b'm' => {
                // m<addr>,<len>
                if let Some(comma) = pkt.iter().position(|&c| c == b',') {
                    let addr_s = std::str::from_utf8(&pkt[1..comma]).unwrap_or("0");
                    let len_s = std::str::from_utf8(&pkt[comma + 1..]).unwrap_or("0");
                    let addr = u64::from_str_radix(addr_s, 16).unwrap_or(0);
                    let len = usize::from_str_radix(len_s, 16).unwrap_or(0).min(4096);
                    let mem = read_mem(addr, len);
                    send_pkt(stream, &hexstr(&mem));
                } else {
                    send_pkt(stream, b"E01");
                }
            }
            b'M' => {
                // M<addr>,<len>:<hexdata>
                if let Some(colon) = pkt.iter().position(|&c| c == b':') {
                    let head = &pkt[1..colon];
                    if let Some(comma) = head.iter().position(|&c| c == b',') {
                        let addr = u64::from_str_radix(std::str::from_utf8(&head[..comma]).unwrap_or("0"), 16).unwrap_or(0);
                        let data = hexbytes(&pkt[colon + 1..]);
                        write_mem(addr, &data);
                        send_pkt(stream, b"OK");
                    } else {
                        send_pkt(stream, b"E01");
                    }
                }
            }
            b'Z' | b'z' => {
                // Z0/z0,<addr>,<kind>  or Z1/z1 (hw). Parse address as the field between the first and
                // second commas (NOT the whole tail: from_str_radix stops at the trailing ",kind").
                let body = &pkt[1..];
                let parts: Vec<&[u8]> = body.split(|&c| c == b',').collect();
                if parts.len() >= 2 {
                    let addr = u64::from_str_radix(
                        std::str::from_utf8(parts[1]).unwrap_or("0").trim(),
                        16,
                    )
                    .unwrap_or(0);
                    // Optional condition appended to the kind field after ';': "<kind>;<reg>;<val>"
                    // (reg is a GDB GPR index 0..15, val is hex). Only that reg==val stops the guest.
                    let mut cond_reg: i8 = -1;
                    let mut cond_val: u64 = 0;
                    if parts.len() >= 3 {
                        let kind_tail = parts[2];
                        if let Some(sc) = kind_tail.iter().position(|&c| c == b';') {
                            let rest = &kind_tail[sc + 1..];
                            if let Some(sc2) = rest.iter().position(|&c| c == b';') {
                                if let Ok(r) = std::str::from_utf8(&rest[..sc2]).unwrap_or("").trim().parse::<i8>() {
                                    cond_reg = r;
                                    cond_val = u64::from_str_radix(
                                        std::str::from_utf8(&rest[sc2 + 1..]).unwrap_or("0").trim(), 16).unwrap_or(0);
                                }
                            }
                        }
                    }
                    let inset = cmd == b'Z';
                    let mut sh = shared.lock().unwrap();
                    if inset {
                        for i in 0..4 {
                            if !sh.bp_armed[i] {
                                sh.breakpoints[i] = addr;
                                sh.bp_armed[i] = true;
                                sh.bp_cond_reg[i] = cond_reg;
                                sh.bp_cond_val[i] = cond_val;
                                break;
                            }
                        }
                    } else {
                        for i in 0..4 {
                            if sh.bp_armed[i] && sh.breakpoints[i] == addr {
                                sh.bp_armed[i] = false;
                            }
                        }
                    }
                    drop(sh);
                    send_pkt(stream, b"OK");
                } else {
                    send_pkt(stream, b"E01");
                }
            }
            b'c' => {
                // Continue: no reply now; the run-loop resumes and, on the next breakpoint/step,
                // re-enters service() which sends the unsolicited stop packet.
                return Resume::Continue;
            }
            b's' => {
                shared.lock().unwrap().single_step = true;
                return Resume::Step;
            }
            b'k' => {
                crate::request_shutdown();
                return Resume::Continue;
            }
            b'q' => {
                // qSupported, qC, etc. Reply with a minimal capability string. Do NOT advertise
                // swbreak+/hwbreak+ (that makes gdb follow up with vMustReplyEmpty sequencing we'd
                // have to service mid-run). Keep it minimal so gdb uses Z0/z0 (addr breakpoints).
                if pkt.starts_with(b"qSupported") {
                    send_pkt(stream, b"PacketSize=1000");
                } else if pkt.starts_with(b"qAttached") {
                    send_pkt(stream, b"1");
                } else if pkt.starts_with(b"qTStatus") || pkt.starts_with(b"qOffsets") {
                    send_pkt(stream, b"");
                } else {
                    send_pkt(stream, b"");
                }
            }
            b'v' => {
                // vMustReplyEmpty / vCont? / vKill etc. — reply empty (not a timeout).
                send_pkt(stream, b"");
            }
            b'H' | b'T' | b'D' => {
                send_pkt(stream, b"OK");
            }
            _ => {
                send_pkt(stream, b"");
            }
        }
    }
}
