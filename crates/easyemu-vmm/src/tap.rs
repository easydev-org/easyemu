//! Linux TAP device plumbing for the virtio-net backend.
//!
//! THE MODEL (qemu `-netdev tap` / easyvm `internal/net`): the VMM opens a persistent TAP interface
//! by name (`/dev/net/tun` + TUNSETIFF), attaches it to a host bridge, and passes raw Ethernet frames
//! between that fd and the guest's virtio-net queues. The host owns all IP services on the bridge
//! (DHCP/DNS/NAT via dnsmasq/iptables, or another VM) — the VMM is only the wire. This is why we do
//! NOT synthesise DHCP/ARP in tap mode: doing so would fight the real DHCP server on the bridge.
//!
//! PRIVILEGES: opening a TAP needs `/dev/net/tun` and CAP_NET_ADMIN (for TUNSETIFF and to slave it to
//! a bridge). Both are checked loudly at open time (`errno` names the missing capability) rather than
//! failing later as a silent no-network guest.
//!
//! NONBLOCKING: the fd is set O_NONBLOCK. The TX path (run-loop thread) writes and tolerates EAGAIN
//! (the tap queue is full → the frame is dropped, exactly like a real NIC under backpressure). A
//! dedicated reader thread blocks in `poll(2)` on the fd and hands frames to the guest RX queue; it
//! never spins.

use std::io;
use std::os::unix::io::RawFd;

/// An open TAP interface. Reads and writes are on the same fd from different threads (independent
/// directions on a character device, so this is safe at the OS level; we use raw `libc::read/write`
/// to avoid needing `&mut`).
pub struct Tap {
    fd: RawFd,
    name: String,
}

// ifreq is 40 bytes on Linux (16-byte name + union, padded); TUNSETIFF reads the first 16+2 bytes.
const IFNAMSIZ: usize = 16;
const IFF_TAP: u16 = 0x0002;
const IFF_NO_PI: u16 = 0x1000; // no 4-byte packet-info prefix: we want raw Ethernet frames
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;

impl Tap {
    /// Open (creating if needed) the persistent TAP interface `name` and set it nonblocking.
    ///
    /// A TAP opened with TUNSETIFF on an interface that already exists just attaches to it; the host
    /// is responsible for `ip link set <name> master <bridge>` and `ip link set <name> up` (done by
    /// the caller/deploy script, exactly as easyvm's `net.Up` does). We deliberately do NOT configure
    /// the bridge here: address assignment is a host policy decision, and keeping it out of the VMM
    /// is what lets the same binary run unprivileged-minus-tun.
    pub fn open(name: &str) -> io::Result<Tap> {
        if name.len() >= IFNAMSIZ {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("tap name {name:?} must be < {IFNAMSIZ} bytes"),
            ));
        }
        let path = std::ffi::CString::new("/dev/net/tun").unwrap();
        // SAFETY: `path` is a valid NUL-terminated CString kept alive for the call; open() only reads it.
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if fd < 0 {
            let e = io::Error::last_os_error();
            return Err(io::Error::new(
                e.kind(),
                format!("open /dev/net/tun: {e} — the container needs `--device /dev/net/tun`"),
            ));
        }
        // ifreq: name[16] then u16 flags. Zero the whole 40-byte struct for the union.
        let mut ifr = [0u8; 40];
        ifr[..name.len()].copy_from_slice(name.as_bytes());
        let flags = (IFF_TAP | IFF_NO_PI).to_le_bytes();
        ifr[IFNAMSIZ..IFNAMSIZ + 2].copy_from_slice(&flags);
        // SAFETY: `fd` is an open tap fd and `ifr` is a valid, owned 40-byte ifreq; the return code is checked below.
        let rc = unsafe { libc::ioctl(fd, TUNSETIFF as _, ifr.as_mut_ptr()) };
        if rc < 0 {
            let e = io::Error::last_os_error();
            // SAFETY: `fd` was just returned by open() and is not used after this close.
            unsafe { libc::close(fd) };
            return Err(io::Error::new(
                e.kind(),
                format!("TUNSETIFF {name}: {e} — the container needs CAP_NET_ADMIN"),
            ));
        }
        // Nonblocking: the TX path must never stall the vCPU on a full tap queue.
        // SAFETY: `fd` is valid; fcntl F_GETFL/F_SETFL take no pointers and the results are handled.
        unsafe {
            let fl = libc::fcntl(fd, libc::F_GETFL);
            if fl >= 0 {
                libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
            }
        }
        // NOTE ON OFFLOADS: we open WITHOUT IFF_VNET_HDR, so frames on this fd are plain Ethernet — no
        // 12-byte virtio-net header. That means the tap cannot do checksum/GSO offload for us, so the
        // virtio-net device must NOT advertise CSUM/TSO to the guest when a tap is attached (the guest
        // would then send frames with partial checksums expecting the device to finish them, and the
        // host — seeing bad TCP/UDP checksums — silently drops them; ARP still works because it has no
        // checksum, which is exactly the "L2/L3 fine but TCP SYNs vanish" symptom). `VirtioNetMmio`
        // masks those features off when `tap` is Some; see `device_features`.
        Ok(Tap {
            fd,
            name: name.to_string(),
        })
    }

    pub fn raw_fd(&self) -> RawFd {
        self.fd
    }
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Write one raw Ethernet frame to the tap. `EAGAIN` means the tap ring is full; we drop the frame
    /// (a real NIC does the same under backpressure) and return Ok(false) so the caller can log it.
    pub fn write_frame(&self, frame: &[u8]) -> io::Result<bool> {
        // SAFETY: `frame.as_ptr()`/`frame.len()` describe a live slice for the duration of the call; result is checked.
        let n = unsafe { libc::write(self.fd, frame.as_ptr() as *const _, frame.len()) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::WouldBlock {
                return Ok(false);
            }
            return Err(e);
        }
        Ok(n as usize == frame.len())
    }

    /// Block until one frame is available (poll), then read it. Returns the frame bytes. Used by the
    /// dedicated reader thread; `poll` keeps it slept instead of spinning.
    pub fn read_frame_blocking(&self) -> io::Result<Vec<u8>> {
        let mut pfd = libc::pollfd {
            fd: self.fd,
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            // SAFETY: `pfd` is a single owned, initialized pollfd; poll() reads/writes only within it; result is checked.
            let rc = unsafe { libc::poll(&mut pfd, 1, -1) };
            if rc < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            if pfd.revents & libc::POLLIN == 0 {
                continue;
            }
            // 64 KiB covers a max Ethernet frame with room; a TAP read is one frame.
            let mut buf = vec![0u8; 65536];
            // SAFETY: `buf` is an owned 64 KiB Vec and (ptr,len) are consistent; read() writes at most len bytes.
            let n = unsafe { libc::read(self.fd, buf.as_mut_ptr() as *mut _, buf.len()) };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            buf.truncate(n as usize);
            return Ok(buf);
        }
    }
}

impl Tap {
    /// Spawn a background thread that reads frames from this tap and pushes them into `inbox`, waking
    /// the vCPU via `wake` after each batch. The thread owns a dup'd fd so the `Tap` can stay on the
    /// run-loop side for TX; both ends of a TAP are independent, so this is a plain split of one
    /// character device in two directions.
    pub fn spawn_reader<F>(
        &self,
        inbox: std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<Vec<u8>>>>,
        wake: F,
    ) where
        F: Fn() + Send + 'static,
    {
        // SAFETY: `self.fd` is a valid open fd; dup() returns a new fd or -1, both handled.
        let fd = unsafe { libc::dup(self.fd) };
        if fd < 0 {
            tracing::warn!("tap reader: dup failed");
            return;
        }
        let name = self.name.clone();
        std::thread::spawn(move || {
            let tapr = Tap { fd, name };
            loop {
                match tapr.read_frame_blocking() {
                    Ok(frame) if !frame.is_empty() => {
                        inbox.lock().unwrap().push_back(frame);
                        wake();
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!(err = %e, "tap reader stopped");
                        break;
                    }
                }
            }
        });
    }
}

#[cfg(test)]
impl Tap {
    /// A Tap that owns no fd, for unit tests that only exercise the inbox path (attach_tap needs a
    /// Tap value but not a real device). Never reads/writes.
    pub fn dummy_for_test() -> Tap {
        Tap {
            fd: -1,
            name: "test".into(),
        }
    }
}

impl Drop for Tap {
    fn drop(&mut self) {
        // Closing the fd detaches from the (persistent) interface but leaves the interface itself;
        // the host removes it (`ip link del`), exactly like qemu/easyvm.
        // SAFETY: `self.fd` is a valid open fd owned by this Tap; close() only consumes it, and the fd is checked >= 0.
        if self.fd >= 0 {
            // SAFETY: `self.fd` is a valid open fd owned by this Tap; close() only consumes it.
            unsafe { libc::close(self.fd) };
        }
    }
}
