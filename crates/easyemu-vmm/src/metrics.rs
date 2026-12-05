//! Process metrics, in the Firecracker/Cloud-Hypervisor spirit: a handful of lock-free atomics the
//! vCPU-exit path increments, rendered on demand as Prometheus text (`/metrics`) and a compact status
//! (`/status`). No allocation on the hot path — a counter bump is one `fetch_add(Relaxed)`.
//!
//! WHY A GLOBAL (like FC's `METRICS`): the vCPU exit handler deep in `run()` must record with zero
//! plumbing; threading a metrics handle through every match arm would be noise. There is one process
//! per VM in this design, so a process-global is exact, not shared-ambiguous.

use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Default)]
pub struct Metrics {
    pub vcpu_exits: AtomicU64,
    pub exit_io_in: AtomicU64,
    pub exit_io_out: AtomicU64,
    pub exit_mmio_read: AtomicU64,
    pub exit_mmio_write: AtomicU64,
    pub exit_hlt: AtomicU64,
    pub exit_shutdown: AtomicU64,
    pub exit_intr: AtomicU64,
    pub exit_other: AtomicU64,
    pub io_errors: AtomicU64,
    /// Wall-clock ns the BSP spent blocked in KVM_RUN (best-effort: sampled per exit).
    pub vcpu_run_ns: AtomicU64,
    /// Serial bytes the guest wrote.
    pub serial_tx_bytes: AtomicU64,
    /// Frames the tap reader delivered to the guest RX queue.
    pub net_rx_frames: AtomicU64,
    /// Frames the guest transmitted out the tap.
    pub net_tx_frames: AtomicU64,
    /// virtio-blk requests served.
    pub blk_requests: AtomicU64,
}

static METRICS: Metrics = Metrics {
    vcpu_exits: AtomicU64::new(0),
    exit_io_in: AtomicU64::new(0),
    exit_io_out: AtomicU64::new(0),
    exit_mmio_read: AtomicU64::new(0),
    exit_mmio_write: AtomicU64::new(0),
    exit_hlt: AtomicU64::new(0),
    exit_shutdown: AtomicU64::new(0),
    exit_intr: AtomicU64::new(0),
    exit_other: AtomicU64::new(0),
    io_errors: AtomicU64::new(0),
    vcpu_run_ns: AtomicU64::new(0),
    serial_tx_bytes: AtomicU64::new(0),
    net_rx_frames: AtomicU64::new(0),
    net_tx_frames: AtomicU64::new(0),
    blk_requests: AtomicU64::new(0),
};

/// The one process-wide metrics handle.
pub fn global() -> &'static Metrics {
    &METRICS
}

impl Metrics {
    /// Increment the counter for one vCPU exit reason. Called per exit; cheap.
    #[inline]
    pub fn record_exit(&self, kind: ExitKind) {
        self.vcpu_exits.fetch_add(1, Ordering::Relaxed);
        match kind {
            ExitKind::IoIn => self.exit_io_in.fetch_add(1, Ordering::Relaxed),
            ExitKind::IoOut => self.exit_io_out.fetch_add(1, Ordering::Relaxed),
            ExitKind::MmioRead => self.exit_mmio_read.fetch_add(1, Ordering::Relaxed),
            ExitKind::MmioWrite => self.exit_mmio_write.fetch_add(1, Ordering::Relaxed),
            ExitKind::Hlt => self.exit_hlt.fetch_add(1, Ordering::Relaxed),
            ExitKind::Shutdown => self.exit_shutdown.fetch_add(1, Ordering::Relaxed),
            ExitKind::Intr => self.exit_intr.fetch_add(1, Ordering::Relaxed),
            ExitKind::Other => self.exit_other.fetch_add(1, Ordering::Relaxed),
        };
    }

    /// Render Prometheus text exposition format.
    pub fn render_prometheus(&self) -> String {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let mut s = String::with_capacity(1024);
        let mut metric = |name: &str, help: &str, val: u64| {
            s.push_str(&format!(
                "# HELP {name} {help}\n# TYPE {name} counter\n{name} {val}\n"
            ));
        };
        metric(
            "easyemu_vcpu_exits_total",
            "Total vCPU exits (KVM_RUN returns)",
            g(&self.vcpu_exits),
        );
        metric(
            "easyemu_vcpu_exit_io_in_total",
            "vCPU exits: PIO in",
            g(&self.exit_io_in),
        );
        metric(
            "easyemu_vcpu_exit_io_out_total",
            "vCPU exits: PIO out",
            g(&self.exit_io_out),
        );
        metric(
            "easyemu_vcpu_exit_mmio_read_total",
            "vCPU exits: MMIO read",
            g(&self.exit_mmio_read),
        );
        metric(
            "easyemu_vcpu_exit_mmio_write_total",
            "vCPU exits: MMIO write",
            g(&self.exit_mmio_write),
        );
        metric(
            "easyemu_vcpu_exit_hlt_total",
            "vCPU exits: HLT",
            g(&self.exit_hlt),
        );
        metric(
            "easyemu_vcpu_exit_shutdown_total",
            "vCPU exits: shutdown/triple-fault",
            g(&self.exit_shutdown),
        );
        metric(
            "easyemu_io_errors_total",
            "Device IO errors (logged, not fatal)",
            g(&self.io_errors),
        );
        metric(
            "easyemu_serial_tx_bytes_total",
            "Serial bytes written by the guest",
            g(&self.serial_tx_bytes),
        );
        metric(
            "easyemu_net_rx_frames_total",
            "Frames delivered to the guest RX queue",
            g(&self.net_rx_frames),
        );
        metric(
            "easyemu_net_tx_frames_total",
            "Frames the guest transmitted",
            g(&self.net_tx_frames),
        );
        metric(
            "easyemu_blk_requests_total",
            "virtio-blk requests served",
            g(&self.blk_requests),
        );
        // vcpu_run_ns is a gauge-like accumulated duration, not a counter.
        s.push_str(&format!(
            "# HELP easyemu_vcpu_run_nanoseconds Accumulated time vCPUs spent in KVM_RUN\n# TYPE easyemu_vcpu_run_nanoseconds counter\neasyemu_vcpu_run_nanoseconds {}\n",
            g(&self.vcpu_run_ns)
        ));
        s
    }

    /// Compact one-line status for a supervisor / `/status`.
    pub fn render_status(&self) -> String {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        format!(
            "vcpu_exits={} io_in={} io_out={} mmio_r={} mmio_w={} hlt={} shutdown={} io_errors={} net_rx={} net_tx={} blk={}\n",
            g(&self.vcpu_exits), g(&self.exit_io_in), g(&self.exit_io_out),
            g(&self.exit_mmio_read), g(&self.exit_mmio_write), g(&self.exit_hlt),
            g(&self.exit_shutdown), g(&self.io_errors), g(&self.net_rx_frames),
            g(&self.net_tx_frames), g(&self.blk_requests)
        )
    }

    /// Reset all counters (tests).
    #[cfg(test)]
    pub fn reset(&self) {
        for a in [
            &self.vcpu_exits,
            &self.exit_io_in,
            &self.exit_io_out,
            &self.exit_mmio_read,
            &self.exit_mmio_write,
            &self.exit_hlt,
            &self.exit_shutdown,
            &self.exit_intr,
            &self.exit_other,
            &self.io_errors,
            &self.vcpu_run_ns,
            &self.serial_tx_bytes,
            &self.net_rx_frames,
            &self.net_tx_frames,
            &self.blk_requests,
        ] {
            a.store(0, Ordering::Relaxed);
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum ExitKind {
    IoIn,
    IoOut,
    MmioRead,
    MmioWrite,
    Hlt,
    Shutdown,
    Intr,
    Other,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_and_renders() {
        let m = Metrics::default();
        m.record_exit(ExitKind::IoOut);
        m.record_exit(ExitKind::IoOut);
        m.record_exit(ExitKind::MmioRead);
        assert_eq!(m.vcpu_exits.load(Ordering::Relaxed), 3);
        assert_eq!(m.exit_io_out.load(Ordering::Relaxed), 2);
        let p = m.render_prometheus();
        assert!(p.contains("easyemu_vcpu_exits_total 3"));
        assert!(p.contains("easyemu_vcpu_exit_io_out_total 2"));
        let s = m.render_status();
        assert!(s.contains("vcpu_exits=3"));
    }
}
