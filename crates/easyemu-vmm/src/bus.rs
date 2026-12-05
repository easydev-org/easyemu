//! Address-space bus for MMIO and PIO devices, following Cloud Hypervisor's `vm-device::bus`.
//!
//! THE MODEL (Cloud Hypervisor `vm-device/src/bus.rs`): devices implement [`BusDevice`]; a [`Bus`]
//! routes a guest access to the device whose registered range contains the address. The device only
//! ever sees a byte `offset` into its own range, never the absolute address, so the same device can be
//! placed anywhere.
//!
//! WHY `read`/`write` RETURN `()` AND NOT `Result` (this is deliberate, and it is CH's design): a
//! guest can put ANY address on the bus, so "the access is invalid" is guest-controlled input, not a
//! VMM fault. A device that hits a bad access logs it and does nothing — the guest sees the bus
//! default (0x00 read / write dropped) and carries on. Only `Bus::read`/`Bus::write` return a Result,
//! and the caller (the exit handler) turns an unassigned address into a `debug!` and a filled buffer,
//! never a panic. This is exactly how CH keeps a malicious/buggy guest from taking down the VMM.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock, Weak};

use thiserror::Error;

/// Default value a read returns for an assigned range whose byte the device did not write.
const BUS_DEFAULT_READ_VALUE: u8 = 0x00;
/// Value a read returns for an address no device owns (POR-style "nothing here").
const BUS_UNASSIGNED_READ_VALUE: u8 = 0xff;

/// A device that lives somewhere in an address space and responds to reads/writes at a byte offset.
///
/// Implementors MUST NOT panic on any guest-controlled input (bad offsets, short buffers); log and
/// ignore instead. `base` is the device's range start (informational); `offset` is relative to it.
pub trait BusDevice: Send {
    /// Read `data.len()` bytes at `offset`. The bus pre-fills `data` with the bus default, so a device
    /// that models only some bytes can leave the rest untouched.
    fn read(&mut self, _base: u64, _offset: u64, _data: &mut [u8]) {}

    /// Write `data` at `offset`. A device that needs the write to settle before the vCPU continues can
    /// return a barrier (CH uses this for DMA-style devices); most return `None`.
    fn write(&mut self, _base: u64, _offset: u64, _data: &[u8]) {}

    /// A legacy IRQ line this device asserts (PIO bus only), if any. Default: none.
    fn irq_line(&self) -> Option<u32> {
        None
    }
}

/// Error from bus operations that operate on the address map (insert/remove), not on guest access.
#[derive(Error, Debug)]
pub enum BusError {
    #[error("range {base:#x} (len {len:#x}) overlaps an existing device")]
    Overlap { base: u64, len: u64 },
    #[error("range {base:#x} (len {len:#x}) overflows the address space")]
    RangeOverflow { base: u64, len: u64 },
    #[error("zero-sized range at {base:#x}")]
    ZeroSized { base: u64 },
    #[error("no device assigned to address {0:#x}")]
    Unassigned(u64),
}

type Result<T> = std::result::Result<T, BusError>;

#[derive(Debug, Clone, Copy)]
struct Range {
    base: u64,
    len: u64,
}

/// Routes guest accesses to devices by address range.
#[derive(Default)]
pub struct Bus {
    // Keyed by range start; each entry holds a WEAK ref so the owner of the device (the MicroVm) can
    // still drop it (e.g. hot-unplug) and the bus entry simply stops resolving.
    devices: RwLock<BTreeMap<u64, (Range, Weak<RwLock<dyn BusDevice>>)>>,
}

impl Bus {
    pub fn new() -> Self {
        Bus {
            devices: RwLock::new(BTreeMap::new()),
        }
    }

    /// Register a device occupying `[base, base+len)`.
    pub fn insert(&self, device: Arc<RwLock<dyn BusDevice>>, base: u64, len: u64) -> Result<()> {
        if len == 0 {
            return Err(BusError::ZeroSized { base });
        }
        if base.checked_add(len).is_none() {
            return Err(BusError::RangeOverflow { base, len });
        }
        let mut devs = self.devices.write().unwrap_or_else(|e| e.into_inner());
        // Reject overlap with any existing device.
        for (r, _) in devs.values() {
            if r.base < base.saturating_add(len) && base < r.base.saturating_add(r.len) {
                return Err(BusError::Overlap { base, len });
            }
        }
        devs.insert(base, (Range { base, len }, Arc::downgrade(&device)));
        Ok(())
    }

    /// Remove whatever is registered starting at `base`.
    pub fn remove(&self, base: u64) -> Result<()> {
        let mut devs = self.devices.write().unwrap_or_else(|e| e.into_inner());
        devs.remove(&base)
            .map(|_| ())
            .ok_or(BusError::Unassigned(base))
    }

    /// Resolve an address to `(base, offset, device)`.
    fn resolve(&self, addr: u64) -> Option<(u64, u64, Arc<RwLock<dyn BusDevice>>)> {
        let devs = self.devices.read().unwrap_or_else(|e| e.into_inner());
        // The device containing `addr` starts at the greatest base <= addr.
        let (_, (range, weak)) = devs.range(..=addr).next_back()?;
        let offset = addr - range.base;
        if offset >= range.len {
            return None;
        }
        let dev = weak.upgrade()?;
        Some((range.base, offset, dev))
    }

    /// Read `data.len()` bytes at `addr`. Fills with the bus default before dispatch, and the
    /// unassigned value if nothing owns the range. Never panics.
    pub fn read(&self, addr: u64, data: &mut [u8]) -> Result<()> {
        if let Some((base, offset, dev)) = self.resolve(addr) {
            data.fill(BUS_DEFAULT_READ_VALUE);
            dev.write()
                .unwrap_or_else(|e| e.into_inner())
                .read(base, offset, data);
            Ok(())
        } else {
            data.fill(BUS_UNASSIGNED_READ_VALUE);
            Err(BusError::Unassigned(addr))
        }
    }

    /// Write `data` at `addr`. Never panics.
    pub fn write(&self, addr: u64, data: &[u8]) -> Result<()> {
        if let Some((base, offset, dev)) = self.resolve(addr) {
            dev.write()
                .unwrap_or_else(|e| e.into_inner())
                .write(base, offset, data);
            Ok(())
        } else {
            Err(BusError::Unassigned(addr))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU8, Ordering};

    struct Counter(Arc<AtomicU8>);
    impl BusDevice for Counter {
        fn read(&mut self, _base: u64, offset: u64, data: &mut [u8]) {
            for (i, b) in data.iter_mut().enumerate() {
                *b = (offset as u8).wrapping_add(i as u8);
            }
        }
        fn write(&mut self, _base: u64, offset: u64, data: &[u8]) {
            self.0
                .store((offset as u8).wrapping_add(data[0]), Ordering::Relaxed);
        }
    }

    #[test]
    fn routes_by_range_and_offset() {
        let bus = Bus::new();
        let seen = Arc::new(AtomicU8::new(0));
        let dev: Arc<RwLock<dyn BusDevice>> = Arc::new(RwLock::new(Counter(seen.clone())));
        // The bus holds only a Weak ref (so the owner can drop the device); keep `dev` alive here.
        bus.insert(dev.clone(), 0x1000, 0x100).unwrap();
        let mut buf = [0u8; 4];
        bus.read(0x1002, &mut buf).unwrap();
        assert_eq!(buf, [2, 3, 4, 5]); // offset-relative
        bus.write(0x1005, &[10]).unwrap();
        assert_eq!(seen.load(Ordering::Relaxed), 15); // 5 + 10
    }

    #[test]
    fn unassigned_read_fills_ff_without_panic() {
        let bus = Bus::new();
        let mut buf = [0u8; 4];
        assert!(matches!(
            bus.read(0xdead, &mut buf),
            Err(BusError::Unassigned(0xdead))
        ));
        assert_eq!(buf, [0xff; 4]);
        assert!(bus.write(0xdead, &[1]).is_err());
    }

    #[test]
    fn rejects_overlap_and_zero_len() {
        let bus = Bus::new();
        let mk = || -> Arc<RwLock<dyn BusDevice>> {
            Arc::new(RwLock::new(Counter(Arc::new(AtomicU8::new(0)))))
        };
        bus.insert(mk(), 0x1000, 0x100).unwrap();
        assert!(matches!(
            bus.insert(mk(), 0x1080, 0x100),
            Err(BusError::Overlap { .. })
        ));
        assert!(matches!(
            bus.insert(mk(), 0x2000, 0),
            Err(BusError::ZeroSized { .. })
        ));
    }
}
