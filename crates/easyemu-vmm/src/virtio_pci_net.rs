//! A modern virtio-pci transport for virtio-net, wrapping the shared [`VirtioNetMmio`] core.
//!
//! WHY: the pc machine lacks any NIC, so a stock Ubuntu image blocks in
//! `systemd-networkd-wait-online` (it waits forever for a link that never exists). qemu's q35 reference
//! always presents a virtio-net NIC, so adding one here makes the pc machine's device set match the
//! reference and lets the guest bring the interface up normally. Layout is byte-for-byte the same
//! modern transport as `virtio_pci_gpu` / `virtio_pci_blk`: BAR0 holds CAP_COMMON_CFG / CAP_NOTIFY_CFG
//! / CAP_ISR_CFG / CAP_DEVICE_CFG windows with four PCI vendor capabilities in config space at 0x40.
//! virtio-net has TWO virtqueues (0 = receiveq, 1 = transmitq), so num_queues = 2.

#![allow(clippy::absurd_extreme_comparisons)] // virtio-pci caps range starts at COMMON_OFF=0
use crate::pci::{Bar, PciDevice};
use crate::virtio_net::{Queue, VirtioNetMmio, QUEUE_MAX};
use crate::GuestMem;

// BAR0 layout (same silicon as the gpu/blk transports).
const COMMON_OFF: u64 = 0x0000; // struct virtio_pci_common_cfg
const NOTIFY_OFF: u64 = 0x1000; // queue notify (u16 per queue)
const ISR_OFF: u64 = 0x2000; // interrupt status (u8)
const DEVICE_CFG_OFF: u64 = 0x3000; // virtio-net config space
const BAR0_SIZE: u64 = 0x4000;

const NUM_QUEUES: u16 = 2;

pub struct VirtioPciNet {
    core: VirtioNetMmio,
    queue_select: u16,
}

impl VirtioPciNet {
    pub fn new(gsi: u32) -> Self {
        VirtioPciNet {
            core: VirtioNetMmio::new(gsi),
            queue_select: 0,
        }
    }

    fn u16_at(data: &[u8]) -> u16 {
        u16::from_le_bytes([data[0], *data.get(1).unwrap_or(&0)])
    }
    fn u32_at(data: &[u8]) -> u32 {
        u32::from_le_bytes([
            data[0],
            *data.get(1).unwrap_or(&0),
            *data.get(2).unwrap_or(&0),
            *data.get(3).unwrap_or(&0),
        ])
    }

    fn read_common(&self, off: u64, data: &mut [u8]) {
        // struct virtio_pci_common_cfg real offsets (linux/virtio_pci.h): msix_config@0x10 (u16),
        // num_queues@0x12 (u16), device_status@0x14 (u8), config_generation@0x15 (u8),
        // queue_select@0x16 (u16), queue_size@0x18 (u16), queue_msix_vector@0x1a, queue_enable@0x1c,
        // queue_notify_off@0x1e, queue_desc@0x20 (u64), queue_driver@0x28 (u64), queue_device@0x30 (u64).
        let q = &self.core.queues[(self.queue_select as usize).min(1)];
        let mut img = [0u8; 0x40];
        img[0x00..0x04].copy_from_slice(&self.core.device_features_sel.to_le_bytes());
        img[0x04..0x08].copy_from_slice(&self.core.device_features().to_le_bytes());
        img[0x08..0x0c].copy_from_slice(&self.core.driver_features_sel.to_le_bytes());
        let df = if self.core.driver_features_sel == 0 {
            (self.core.driver_features & 0xffff_ffff) as u32
        } else {
            (self.core.driver_features >> 32) as u32
        };
        img[0x0c..0x10].copy_from_slice(&df.to_le_bytes());
        img[0x10..0x12].copy_from_slice(&0u16.to_le_bytes()); // msix_config
        img[0x12..0x14].copy_from_slice(&NUM_QUEUES.to_le_bytes()); // num_queues
        img[0x14] = self.core.status as u8;
        img[0x15] = self.core.config_generation as u8;
        img[0x16..0x18].copy_from_slice(&self.queue_select.to_le_bytes());
        let qsize = if q.num == 0 {
            QUEUE_MAX as u16
        } else {
            q.num as u16
        };
        img[0x18..0x1a].copy_from_slice(&qsize.to_le_bytes());
        img[0x1a..0x1c].copy_from_slice(&0u16.to_le_bytes()); // queue_msix_vector
        img[0x1c..0x1e].copy_from_slice(&(q.ready as u16).to_le_bytes());
        img[0x1e..0x20].copy_from_slice(&(self.queue_select).to_le_bytes()); // queue_notify_off
        img[0x20..0x28].copy_from_slice(&q.desc.to_le_bytes());
        img[0x28..0x30].copy_from_slice(&q.avail.to_le_bytes());
        img[0x30..0x38].copy_from_slice(&q.used.to_le_bytes());
        let o = off as usize;
        for (k, b) in data.iter_mut().enumerate() {
            *b = img.get(o + k).copied().unwrap_or(0);
        }
    }

    fn write_common(&mut self, off: u64, data: &[u8]) {
        let qi = (self.queue_select as usize).min(1);
        let off = off as usize;
        match off {
            0x00 => self.core.device_features_sel = Self::u32_at(data),
            0x08 => self.core.driver_features_sel = Self::u32_at(data),
            0x0c => {
                if self.core.driver_features_sel == 0 {
                    self.core.driver_features =
                        (self.core.driver_features & !0xffff_ffff) | Self::u32_at(data) as u64;
                } else {
                    self.core.driver_features = (self.core.driver_features & 0xffff_ffff)
                        | ((Self::u32_at(data) as u64) << 32);
                }
            }
            0x14 => {
                if !data.is_empty() {
                    self.core.status = data[0] as u32;
                    if self.core.status == 0 {
                        self.core.queues = [Queue::new(), Queue::new()];
                    }
                }
            }
            0x16 => self.queue_select = Self::u16_at(data).min(NUM_QUEUES - 1),
            0x18 => {
                let n = Self::u16_at(data);
                self.core.queues[qi].set_num((n as u32).min(QUEUE_MAX));
            }
            0x1c => {
                let en = Self::u16_at(data) != 0;
                self.core.queues[qi].set_ready(en);
            }
            0x20 => {
                let q = &mut self.core.queues[qi];
                q.desc = (q.desc & !0xFFFFFFFF) | Self::u32_at(data) as u64;
            }
            0x24 => {
                let q = &mut self.core.queues[qi];
                q.desc = (q.desc & 0xFFFFFFFF) | ((Self::u32_at(data) as u64) << 32);
            }
            0x28 => {
                let q = &mut self.core.queues[qi];
                q.avail = (q.avail & !0xFFFFFFFF) | Self::u32_at(data) as u64;
            }
            0x2c => {
                let q = &mut self.core.queues[qi];
                q.avail = (q.avail & 0xFFFFFFFF) | ((Self::u32_at(data) as u64) << 32);
            }
            0x30 => {
                let q = &mut self.core.queues[qi];
                q.used = (q.used & !0xFFFFFFFF) | Self::u32_at(data) as u64;
            }
            0x34 => {
                let q = &mut self.core.queues[qi];
                q.used = (q.used & 0xFFFFFFFF) | ((Self::u32_at(data) as u64) << 32);
            }
            _ => {}
        }
    }
}

impl PciDevice for VirtioPciNet {
    fn vendor_id(&self) -> u16 {
        0x1AF4
    }
    fn device_id(&self) -> u16 {
        0x1041
    } // virtio-net modern (0x1040 + 0x01)
    fn class(&self) -> (u8, u8, u8) {
        (0x02, 0x00, 0x00)
    } // network, ethernet
    fn bars(&self) -> Vec<Bar> {
        vec![Bar::mem(BAR0_SIZE)]
    }

    fn mmio_read(&mut self, _bar: u8, offset: u64, data: &mut [u8]) {
        match offset {
            o if o >= COMMON_OFF && o < COMMON_OFF + 0x100 => {
                self.read_common(o - COMMON_OFF, data);
                return;
            }
            o if o >= NOTIFY_OFF && o < NOTIFY_OFF + 0x100 => {
                for b in data.iter_mut() {
                    *b = 0;
                }
                return;
            }
            o if o >= ISR_OFF && o < ISR_OFF + 0x100 => {
                if !data.is_empty() {
                    // Reading ISR acks and deasserts the level INTx (see virtio_pci_gpu for the storm).
                    let v = self.core.interrupt_status;
                    self.core.interrupt_status = 0;
                    self.core.irq_pending = false;
                    self.core.deassert = true;
                    data[0] = v as u8;
                    for b in data.iter_mut().skip(1) {
                        *b = 0;
                    }
                }
                return;
            }
            o if o >= DEVICE_CFG_OFF && o < DEVICE_CFG_OFF + 0x100 => {
                let cfg = self.core.config_bytes();
                let i = (o - DEVICE_CFG_OFF) as usize;
                for (k, b) in data.iter_mut().enumerate() {
                    *b = cfg.get(i + k).copied().unwrap_or(0);
                }
                return;
            }
            _ => {}
        }
        for b in data.iter_mut() {
            *b = 0;
        }
    }

    fn mmio_write(&mut self, _bar: u8, offset: u64, data: &[u8], mem: &GuestMem) {
        match offset {
            o if o >= COMMON_OFF && o < COMMON_OFF + 0x100 => {
                self.write_common(o - COMMON_OFF, data)
            }
            o if o >= NOTIFY_OFF && o < NOTIFY_OFF + 0x100 => {
                // Queue notify: the written u16 value is the virtqueue index (0=rx, 1=tx).
                let idx = Self::u16_at(data) as u32;
                self.core.queue_sel = idx;
                let _ = self.core.write(0x050, &idx.to_le_bytes(), mem);
            }
            _ => {}
        }
    }

    fn config_caps(&self) -> Option<Vec<u8>> {
        let cap = |cfg_type: u8, off: u32, len: u32, next: u8| {
            let mut c = vec![0u8; 16];
            c[0] = 0x09; // PCI_CAP_ID_VNDR
            c[1] = next;
            c[2] = 16;
            c[3] = cfg_type;
            c[4] = 0; // BAR 0
            c[8..12].copy_from_slice(&off.to_le_bytes());
            c[12..16].copy_from_slice(&len.to_le_bytes());
            c
        };
        let mut caps = Vec::new();
        caps.extend_from_slice(&cap(1, COMMON_OFF as u32, 0x40, 0x50));
        {
            let mut c = cap(2, NOTIFY_OFF as u32, 0x100, 0x60);
            c[2] = 20;
            c.extend_from_slice(&1u32.to_le_bytes()); // notify_off_multiplier
            caps.extend_from_slice(&c);
        }
        let isr_at = 0x50 + 20;
        let dev_at = isr_at + 16;
        let notify_next_pos = 0x50 - 0x40 + 1;
        caps[notify_next_pos] = isr_at as u8;
        caps.extend_from_slice(&cap(3, ISR_OFF as u32, 0x100, dev_at as u8));
        caps.extend_from_slice(&cap(4, DEVICE_CFG_OFF as u32, 0x100, 0x00));
        Some(caps)
    }

    fn gsi(&self) -> Option<u32> {
        Some(self.core.gsi)
    }
    fn interrupt_pin(&self) -> u8 {
        1
    } // INTA
    fn irq_actions(&mut self) -> (bool, bool) {
        let assert = self.core.irq_pending && !self.core.deassert;
        let deassert = std::mem::take(&mut self.core.deassert);
        if deassert {
            self.core.irq_pending = false;
        }
        (assert, deassert)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pci::PciBridge;

    #[test]
    fn ids_and_caps() {
        let mut br = PciBridge::new();
        br.add(0, 5, 0, Box::new(VirtioPciNet::new(18)));
        let id = br.read_config(0, 5, 0, 0x00, 4);
        assert_eq!(id & 0xffff, 0x1AF4);
        assert_eq!((id >> 16) & 0xffff, 0x1041, "virtio-net modern");
        let cls = br.read_config(0, 5, 0, 0x0a, 2);
        assert_eq!(cls & 0xff, 0x00, "subclass ethernet");
        assert_eq!((cls >> 8) & 0xff, 0x02, "class network");
        assert_eq!(br.read_config(0, 5, 0, 0x34, 1) & 0xff, 0x40);
    }
}
