//! Shared virtio split-queue plumbing, built on the rust-vmm `virtio-queue` crate.
//!
//! All three microvm virtio-mmio devices (blk / net / gpu) drive a split virtqueue with the same
//! mechanics: program desc/avail/used addresses through the MMIO transport registers, then on a
//! queue-notify walk every newly-available descriptor chain, service it, and post each chain's
//! used-ring entry. Previously each device carried its own copy of `struct Desc` / `read_desc` /
//! `collect_chain` / used-ring bookkeeping (three near-identical walkers plus hand-rolled indirect
//! descriptor expansion). This module replaces those with one adapter over
//! `virtio_queue::{Queue, DescriptorChain}`, so the descriptor/indirect semantics live in a single
//! place (the reference implementation) instead of three copies that can drift apart.
//!
//! The `Queue` object itself is owned by `Ring` and mutated in place, because the crate tracks the
//! `next_avail`/`next_used` cursors across calls — rebuilding it每次 would restart the used index
//! and make the guest re-submit the same descriptor forever.

use vm_memory::GuestMemoryMmap;

pub use virtio_queue::{Queue, QueueOwnedT, QueueT};

/// Maximum queue size we advertise (guests choose a power of two ≤ this, then write QueueNum).
pub const QUEUE_MAX: u16 = 256;

/// One split virtqueue: the rust-vmm `Queue` (which owns the avail/used cursors) plus the three
/// 64-bit addresses the driver programs incrementally as low/high halves through the transport.
pub struct Ring {
    q: Queue,
    /// Driver-selected queue size (power of two, ≤ QUEUE_MAX).
    pub num: u32,
    /// Whether the driver set QueueReady (queue is usable).
    pub ready: bool,
    pub desc: u64,
    pub avail: u64,
    pub used: u64,
    /// Reusable batch for `drain`: the OUTER Vec and each inner `Vec<Desc>` keep their capacity
    /// across calls (we clear, not drop), so after warm-up the virtio hot path does no per-chain
    /// heap allocation. This matters for small (e.g. 1 MiB) requests where per-request overhead
    /// dominated throughput (measured: 1 MiB ~1.3 GB/s vs 4 MiB ~2.7 GB/s before this).
    batch: Vec<(u16, Vec<Desc>)>,
}

impl Default for Ring {
    fn default() -> Self {
        Ring {
            q: Queue::new(QUEUE_MAX).expect("valid"),
            num: 0,
            ready: false,
            desc: 0,
            avail: 0,
            used: 0,
            batch: Vec::new(),
        }
    }
}

impl Clone for Ring {
    fn clone(&self) -> Self {
        // Clone via the crate's state (Queue isn't Clone). Used only in tests / diagnostics.
        let st = self.q.state();
        let q = Queue::try_from(st).unwrap_or_else(|_| Queue::new(QUEUE_MAX).expect("valid"));
        Ring {
            q,
            num: self.num,
            ready: self.ready,
            desc: self.desc,
            avail: self.avail,
            used: self.used,
            batch: Vec::new(),
        }
    }
}

impl Ring {
    pub fn new() -> Self {
        Self::default()
    }

    /// (next_avail, next_used) device cursors — for diagnostics: a persistent gap means the guest
    /// posted requests the device did not consume.
    pub fn indices(&self) -> (u16, u16) {
        use virtio_queue::QueueOwnedT;
        (self.q.next_avail(), self.q.next_used())
    }

    /// Driver wrote QueueNum. Store it and (re)apply to the queue, clamping to QUEUE_MAX.
    pub fn set_num(&mut self, num: u32) {
        self.num = num;
        let sz = num.min(QUEUE_MAX as u32) as u16;
        if sz != 0 {
            let _ = self.q.try_set_size(sz);
        }
    }

    /// Driver wrote QueueReady (virtio 1.2 4.2.3.4: writing 0 resets the queue state).
    pub fn set_ready(&mut self, ready: bool) {
        if ready {
            self.q.set_ready(true);
            self.ready = true;
        } else {
            // Full reset: fresh Queue, zeroed transport addresses (matches qemu virtio-mmio).
            *self = Ring::default();
        }
    }

    /// Apply the (possibly partially) programmed addresses to the queue. Called before every drain.
    fn sync(&mut self) {
        let _ = self
            .q
            .try_set_desc_table_address(vm_memory::GuestAddress(self.desc));
        let _ = self
            .q
            .try_set_avail_ring_address(vm_memory::GuestAddress(self.avail));
        let _ = self
            .q
            .try_set_used_ring_address(vm_memory::GuestAddress(self.used));
    }

    /// Drain every newly-available descriptor chain, calling `serve(head, &chain)` for each and
    /// posting its used-ring entry with the length the closure returns. `serve` returns `Some(len)`
    /// to complete the chain, or `None` to leave it un-consumed and stop (no progress possible now).
    pub fn drain<F>(&mut self, mem: &GuestMemoryMmap, mut serve: F) -> Drained
    where
        F: FnMut(u16, &[Desc]) -> Option<u32>,
    {
        self.sync();
        // Reuse self.batch: clear (keep capacities) then refill. Avoids per-chain Vec allocation.
        let mut used_slots = 0usize;
        if let Ok(iter) = self.q.iter(mem) {
            let mut qi = 0usize;
            for chain in iter {
                let head = chain.head_index();
                if qi < self.batch.len() {
                    let (h, v) = &mut self.batch[qi];
                    *h = head;
                    v.clear();
                    for d in chain {
                        v.push(Desc { addr: d.addr().0, len: d.len(), flags: d.flags(), next: d.next() });
                    }
                } else {
                    let descs: Vec<Desc> = chain
                        .map(|d| Desc { addr: d.addr().0, len: d.len(), flags: d.flags(), next: d.next() })
                        .collect();
                    self.batch.push((head, descs));
                }
                qi += 1;
                used_slots = qi;
            }
        }
        let batch = &self.batch[..used_slots];
        let mut serviced = 0u32;
        let mut any_used = false;
        for (head, chain) in batch.iter() {
            match serve(*head, chain) {
                Some(used_len) => {
                    if self.q.add_used(mem, *head, used_len).is_ok() {
                        serviced += 1;
                        any_used = true;
                    } else {
                        break;
                    }
                }
                None => break,
            }
        }
        Drained { serviced, any_used }
    }

    /// Serve up to `limit` avail buffers, in order, and STOP there — leaving any further guest-posted
    /// buffers untouched in the avail ring. This is essential for a device that produces fewer items
    /// than the guest has posted (e.g. virtio-net RX: the guest posts 256 empty buffers, the tap has
    /// 2 frames). The plain `drain` would collect ALL buffers from the iterator (advancing the queue's
    /// next_avail past every one) and then `break` when the closure returns None for extras, silently
    /// DESTROYING the unfilled buffers — after which the guest, seeing its buffers vanish, stops
    /// refilling and RX stalls. `limit` must be the number of items the device can actually produce.
    pub fn drain_limited<F>(&mut self, mem: &GuestMemoryMmap, limit: usize, mut serve: F) -> Drained
    where
        F: FnMut(u16, &[Desc]) -> Option<u32>,
    {
        if limit == 0 {
            return Drained {
                serviced: 0,
                any_used: false,
            };
        }
        self.sync();
        let mut batch: Vec<(u16, Vec<Desc>)> = Vec::new();
        if let Ok(iter) = self.q.iter(mem) {
            for chain in iter.take(limit) {
                let head = chain.head_index();
                let descs: Vec<Desc> = chain
                    .map(|d| Desc {
                        addr: d.addr().0,
                        len: d.len(),
                        flags: d.flags(),
                        next: d.next(),
                    })
                    .collect();
                batch.push((head, descs));
            }
        }
        let mut serviced = 0u32;
        let mut any_used = false;
        for (head, chain) in &batch {
            match serve(*head, chain) {
                Some(used_len) => {
                    if self.q.add_used(mem, *head, used_len).is_ok() {
                        serviced += 1;
                        any_used = true;
                    } else {
                        break;
                    }
                }
                None => break,
            }
        }
        Drained { serviced, any_used }
    }

    /// True if the guest has posted avail entries not yet consumed by the device.
    pub fn has_avail(&mut self, mem: &GuestMemoryMmap) -> bool {
        self.sync();
        if let Ok(mut it) = self.q.iter(mem) {
            it.next().is_some()
        } else {
            false
        }
    }

    /// Collect every currently-available chain into `out` (head + descriptors), advancing the queue's
    /// avail cursor — but WITHOUT posting used entries. Used for asynchronous I/O: the device takes the
    /// batch, submits it, and posts used entries later as completions arrive.
    pub fn collect_avail(&mut self, mem: &GuestMemoryMmap, out: &mut Vec<(u16, Vec<Desc>)>) {
        self.sync();
        if let Ok(iter) = self.q.iter(mem) {
            for chain in iter {
                let head = chain.head_index();
                let descs: Vec<Desc> = chain
                    .map(|d| Desc { addr: d.addr().0, len: d.len(), flags: d.flags(), next: d.next() })
                    .collect();
                out.push((head, descs));
            }
        }
    }

    /// Post one used-ring entry (for an asynchronously completed request) and advance the used cursor.
    pub fn post_used(&mut self, mem: &GuestMemoryMmap, head: u16, len: u32) -> bool {
        self.q.add_used(mem, head, len).is_ok()
    }

    /// Collect a single chain starting at `head` (expanding indirect tables), or empty.
    pub fn collect_chain(&mut self, mem: &GuestMemoryMmap, head: u16) -> Vec<Desc> {
        self.sync();
        if let Ok(iter) = self.q.iter(mem) {
            for chain in iter {
                if chain.head_index() == head {
                    return chain
                        .map(|d| Desc {
                            addr: d.addr().0,
                            len: d.len(),
                            flags: d.flags(),
                            next: d.next(),
                        })
                        .collect();
                }
            }
        }
        Vec::new()
    }
}

/// A single descriptor in a chain, flattened so device code reads uniformly.
#[derive(Clone, Copy)]
pub struct Desc {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

impl Desc {
    pub fn write_only(&self) -> bool {
        self.flags & 0x2 != 0
    }
    pub fn readable(&self) -> bool {
        self.flags & 0x2 == 0
    }
}

/// Result of one device-queue pass.
pub struct Drained {
    pub serviced: u32,
    pub any_used: bool,
}

/// Post a used-ring entry on a `Ring` (thin wrapper so `virtio_blk` can complete async I/O without
/// reaching into the ring's inner queue). Returns whether the entry was recorded.
pub fn virtio_ring_add_used(ring: &mut Ring, mem: &GuestMemoryMmap, head: u16, len: u32) -> bool {
    ring.post_used(mem, head, len)
}

/// Read up to `d.len` bytes from a device-readable buffer `d` into a fresh `Vec`.
pub fn read_desc(mem: &GuestMemoryMmap, d: &Desc) -> Vec<u8> {
    let mut v = vec![0u8; d.len as usize];
    if mem
        .read_slice(&mut v, vm_memory::GuestAddress(d.addr))
        .is_err()
    {
        return Vec::new();
    }
    v
}

/// Read a fixed-size `[u8; N]` from the start of buffer `d` (for headers), or `None` if too short.
pub fn read_desc_n<const N: usize>(mem: &GuestMemoryMmap, d: &Desc) -> Option<[u8; N]> {
    if (d.len as usize) < N {
        return None;
    }
    let mut b = [0u8; N];
    mem.read_slice(&mut b, vm_memory::GuestAddress(d.addr))
        .ok()?;
    Some(b)
}

/// Write `buf` into a device-writable buffer `d` at guest offset 0, truncated to `d.len`.
pub fn write_desc(mem: &GuestMemoryMmap, d: &Desc, buf: &[u8]) -> usize {
    let n = buf.len().min(d.len as usize);
    let _ = mem.write_slice(&buf[..n], vm_memory::GuestAddress(d.addr));
    n
}

use vm_memory::Bytes as _;

// = ZERO-PANIC FIXED-WIDTH READS ==========================================================
//
// A guest can hand a device a buffer shorter than a structure field expects. The old idiom
// `u32::from_le_bytes(buf[off..off+4].try_into().unwrap())` PANICS if the buffer is short — and a
// guest choosing a short descriptor is exactly the input that makes it. These helpers read a field at
// a byte offset and return None if it does not fit, so a malformed request becomes a clean "ignore"
// rather than a crash. They also read FIXED-SIZE ARRAYS without any slice-indexing panic even when the
// bounds are obviously fine, removing the assertion entirely rather than trusting the author.
pub fn le_u16(buf: &[u8], off: usize) -> Option<u16> {
    buf.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}
pub fn le_u32(buf: &[u8], off: usize) -> Option<u32> {
    buf.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
pub fn le_u64(buf: &[u8], off: usize) -> Option<u64> {
    buf.get(off..off + 8).map(|s| {
        let mut a = [0u8; 8];
        a.copy_from_slice(s);
        u64::from_le_bytes(a)
    })
}

#[cfg(test)]
mod helper_tests {
    use super::*;
    #[test]
    fn le_reads_are_bounds_checked() {
        let b = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        assert_eq!(le_u16(&b, 0), Some(0x0201));
        assert_eq!(le_u32(&b, 0), Some(0x04030201));
        assert_eq!(le_u64(&b, 0), Some(0x0807060504030201));
        // out of range -> None, never a panic
        assert_eq!(le_u32(&b, 6), None);
        assert_eq!(le_u64(&b, 1), None);
        assert_eq!(le_u16(&[], 0), None);
    }
}
