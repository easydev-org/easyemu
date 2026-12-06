//! Dedicated virtio-blk I/O worker: the device runs on its OWN thread so the guest vCPU can keep
//! running and post many requests while I/O is in flight (the root cause of the throughput gap was
//! that the synchronous device processed each request on the vCPU thread INSIDE the MMIO exit, so the
//! guest could never run ahead to build depth). The kick reaches the worker via a KVM_IOEVENTFD
//! (datamatch=0u32 => len==4 matches the guest's "notify queue 0"); the worker submits the whole
//! currently-available batch to io_uring WITHOUT waiting, reaps completions non-blocking on the next
//! loop, posts used-ring entries, and flags the vCPU to raise the completion IRQ (which sets
//! interrupt_status so the guest's ISR drains rather than treating it as spurious).

use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use vm_memory::{Bytes, GuestAddress, GuestMemoryBackend, GuestMemoryMmap};
use virtio_queue::{QueueOwnedT as _, QueueT as _};

use crate::virtio_ring::{Desc, QUEUE_MAX};

const SECTOR: u64 = 512;

#[derive(Clone, Copy, Default)]
pub struct Geom {
    pub size: u16,
    pub desc: u64,
    pub avail: u64,
    pub used: u64,
    pub ready: bool,
    pub dirty: bool,
}

pub struct Shared {
    pub geom: Mutex<Geom>,
    pub irq_req: AtomicBool,
}

pub struct BlkWorker {
    pub shared: Arc<Shared>,
    notify: Option<vmm_sys_util::eventfd::EventFd>,
}

impl BlkWorker {
    pub fn set_geometry(&self, size: u16, desc: u64, avail: u64, used: u64, ready: bool) {
        {
            let mut g = self.shared.geom.lock().unwrap_or_else(|e| e.into_inner());
            *g = Geom { size, desc, avail, used, ready, dirty: true };
        }
        if let Some(n) = self.notify.as_ref() {
            let _ = n.write(1);
        }
    }
}

pub fn spawn(
    mem: Arc<GuestMemoryMmap>,
    fd_buf: RawFd,
    fd_dir: Option<RawFd>,
    notify_fd: RawFd,
    shared: Arc<Shared>,
) -> std::io::Result<BlkWorker> {
    let notify = vmm_sys_util::eventfd::EventFd::new(libc::EFD_NONBLOCK).ok();
    let wake_fd = notify.as_ref().map(|e| e.as_raw_fd());
    let shared_w = shared.clone();
    std::thread::Builder::new()
        .name("virtio-blk-io".into())
        .spawn(move || worker_main(mem, fd_buf, fd_dir, notify_fd, wake_fd, shared_w))?;
    Ok(BlkWorker { shared, notify })
}

fn worker_main(
    mem: Arc<GuestMemoryMmap>,
    fd_buf: RawFd,
    fd_dir: Option<RawFd>,
    notify_fd: RawFd,
    wake_fd: Option<RawFd>,
    shared: Arc<Shared>,
) {
    let mut ring = match io_uring::IoUring::new(QUEUE_MAX as u32) {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(err = %e, "virtio-blk worker: io_uring create failed");
            return;
        }
    };
    let mut q = virtio_queue::Queue::new(QUEUE_MAX).expect("valid");
    let mut first = true;
    let mut inflight: Vec<(u16, u64, bool, u32)> = Vec::new();

    loop {
        // Wait for a kick (notify_fd) or a geometry nudge (wake_fd), but with a SHORT timeout so we also
        // poll io_uring completions regularly even if the guest is quiet.
        if let Some(w) = wake_fd {
            let mut b = [0u8; 8];
            // SAFETY: nonblocking eventfd read; drains the counter.
            unsafe {
                libc::read(w, b.as_mut_ptr() as *mut _, 8);
            }
        }
        {
            let mut fds = [
                libc::pollfd { fd: notify_fd, events: libc::POLLIN, revents: 0 },
                libc::pollfd { fd: -1, events: 0, revents: 0 },
            ];
            let nf = if let Some(w) = wake_fd {
                fds[1] = libc::pollfd { fd: w, events: libc::POLLIN, revents: 0 };
                2
            } else {
                1
            };
            // SAFETY: valid array; short 1ms timeout bounds completion-reap latency.
            let rc = unsafe { libc::poll(fds.as_mut_ptr(), nf as libc::nfds_t, 1) };
            if rc > 0 {
                for pfd in fds.iter().take(nf) {
                    if pfd.revents & libc::POLLIN != 0 {
                        let mut b = [0u8; 8];
                        // SAFETY: eventfd counter read.
                        unsafe {
                            libc::read(pfd.fd, b.as_mut_ptr() as *mut _, 8);
                        }
                    }
                }
            }
        }
        // Apply geometry if changed.
        {
            let mut g = shared.geom.lock().unwrap_or_else(|e| e.into_inner());
            if g.dirty || first {
                let _ = q.try_set_size(g.size.max(1).min(QUEUE_MAX));
                let _ = q.try_set_desc_table_address(GuestAddress(g.desc));
                let _ = q.try_set_avail_ring_address(GuestAddress(g.avail));
                let _ = q.try_set_used_ring_address(GuestAddress(g.used));
                q.set_ready(g.ready);
                g.dirty = false;
                first = false;
            }
            if !g.ready {
                continue;
            }
        }

        // 1) Reap any ready completions (non-blocking), post used entries.
        let mut posted = false;
        {
            let mut cq = ring.completion();
            cq.sync();
            while let Some(cqe) = cq.next() {
                let head = cqe.user_data() as u16;
                let ok = cqe.result() >= 0;
                if let Some(pos) = inflight.iter().position(|(h, _, _, _)| *h == head) {
                    let (h, addr, sw, used) = inflight.remove(pos);
                    if sw {
                        let _ = mem.write_obj(if ok { 0u8 } else { 1u8 }, GuestAddress(addr));
                    }
                    let _ = q.add_used(&*mem, h, used);
                    posted = true;
                }
            }
        }

        // 2) Drain all currently-available chains and SUBMIT them (no wait) — the guest keeps running and
        //    adding more, so this batch can be large. Non-overlappable chains served inline.
        let mut chains: Vec<(u16, Vec<Desc>)> = Vec::new();
        if let Ok(iter) = q.iter(&*mem) {
            for chain in iter {
                let head = chain.head_index();
                let descs: Vec<Desc> = chain
                    .map(|d| Desc { addr: d.addr().0, len: d.len(), flags: d.flags(), next: d.next() })
                    .collect();
                chains.push((head, descs));
            }
        }
        if !chains.is_empty() {
            {
                let mut sq = ring.submission();
                for (head, chain) in &chains {
                    if chain.len() < 2 {
                        let _ = q.add_used(&*mem, *head, 0);
                        posted = true;
                        continue;
                    }
                    let mut hdr = [0u8; 16];
                    let _ = mem.read_slice(&mut hdr, GuestAddress(chain[0].addr));
                    let req_type = crate::virtio_ring::le_u32(&hdr, 0).unwrap_or(u32::MAX);
                    let sector = crate::virtio_ring::le_u64(&hdr, 8).unwrap_or(0);
                    let status_desc = *chain.last().unwrap();
                    let data = &chain[1..chain.len() - 1];
                    let is_in = req_type == 0;
                    let is_out = req_type == 1;
                    let mut overlapped = false;
                    if (is_in || is_out) && data.len() == 1 {
                        let d = data[0];
                        let mut slices = GuestMemoryBackend::get_slices(&*mem, GuestAddress(d.addr), d.len as usize);
                        let f0 = slices.next();
                        if matches!((&f0, slices.next()), (Some(Ok(_)), None)) {
                            if let Some(Ok(vs)) = f0 {
                                let (ptr, glen) = if is_out {
                                    let g = vs.ptr_guard();
                                    (g.as_ptr() as *const u8 as usize, g.len())
                                } else {
                                    let g = vs.ptr_guard_mut();
                                    (g.as_ptr() as *const u8 as usize, g.len())
                                };
                                if glen >= d.len as usize {
                                    let off = sector * SECTOR;
                                    let aligned = ptr % 4096 == 0 && (d.len as u64) % 4096 == 0 && off % 4096 == 0;
                                    let fd = if aligned { fd_dir.unwrap_or(fd_buf) } else { fd_buf };
                                    let f = io_uring::types::Fd(fd);
                                    let entry = if is_out {
                                        io_uring::opcode::Write::new(f, ptr as *const u8, d.len).offset(off).build()
                                    } else {
                                        io_uring::opcode::Read::new(f, ptr as *mut u8, d.len).offset(off).build()
                                    }
                                    .user_data(*head as u64);
                                    // SAFETY: guest buffer is a stable mmap for the VM lifetime.
                                    if unsafe { sq.push(&entry) }.is_ok() {
                                        let used = if is_in { d.len + 1 } else { 1 };
                                        inflight.push((*head, status_desc.addr, status_desc.flags & 2 != 0, used));
                                        overlapped = true;
                                    }
                                }
                            }
                        }
                    }
                    if !overlapped {
                        let used = inline_complete(&*mem, fd_buf, chain);
                        if status_desc.flags & 2 != 0 {
                            let _ = mem.write_obj(0u8, GuestAddress(status_desc.addr));
                        }
                        let _ = q.add_used(&*mem, *head, used);
                        posted = true;
                    }
                }
            }
            let _ = ring.submit();
        }

        if posted {
            shared.irq_req.store(true, Ordering::SeqCst);
            crate::notify_wake();
        }
    }
}

/// Serve a non-overlappable chain synchronously via pread/pwrite; return used length.
fn inline_complete(mem: &GuestMemoryMmap, fd: RawFd, chain: &[Desc]) -> u32 {
    if chain.len() < 2 {
        return 0;
    }
    let mut hdr = [0u8; 16];
    let _ = mem.read_slice(&mut hdr, GuestAddress(chain[0].addr));
    let req_type = crate::virtio_ring::le_u32(&hdr, 0).unwrap_or(u32::MAX);
    let sector = crate::virtio_ring::le_u64(&hdr, 8).unwrap_or(0);
    let status_desc = *chain.last().unwrap();
    let data = &chain[1..chain.len() - 1];
    let mut status = 0u8;
    match req_type {
        0 | 1 => {
            let is_in = req_type == 0;
            let mut off = sector * SECTOR;
            for d in data {
                let mut buf = vec![0u8; d.len as usize];
                // SAFETY: pread/pwrite on a valid fd into/from a local buffer.
                let r = unsafe {
                    if is_in {
                        libc::pread(fd, buf.as_mut_ptr() as *mut _, buf.len(), off as libc::off_t)
                    } else {
                        let _ = mem.read_slice(&mut buf, GuestAddress(d.addr));
                        libc::pwrite(fd, buf.as_ptr() as *const _, buf.len(), off as libc::off_t)
                    }
                };
                if r < 0 {
                    status = 1;
                    break;
                }
                if is_in {
                    let _ = mem.write_slice(&buf, GuestAddress(d.addr));
                }
                off += d.len as u64;
            }
        }
        4 => {
            // SAFETY: fsync on a valid fd.
            unsafe {
                libc::fsync(fd);
            }
        }
        _ => status = 2,
    }
    if status_desc.flags & 2 != 0 {
        let _ = mem.write_obj(status, GuestAddress(status_desc.addr));
    }
    if req_type == 0 {
        data.iter().map(|d| d.len).sum::<u32>() + 1
    } else {
        1
    }
}
