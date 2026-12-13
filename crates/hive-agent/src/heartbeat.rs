//! Machine metrics for heartbeats (plan §8.4): cheap to collect, ~0.5 KB per beat.

use std::path::{Path, PathBuf};
use std::time::Instant;

use hive_proto::heartbeat::Metrics;
use sysinfo::{Disks, Networks, System};

pub struct Sampler {
    sys: Option<System>,
    nets: Option<Networks>,
    disks: Option<Disks>,
    disk_path: PathBuf,
    last_net: Option<(u64, u64, Instant)>,
}

impl Sampler {
    pub(crate) fn sample_for(&mut self, agent: &crate::agent::Agent) -> Metrics {
        let metrics = self.sample();
        let cpu = self
            .sys
            .as_ref()
            .filter(|s| !s.cpus().is_empty())
            .map(|_| metrics.cpu_pct);
        if let Ok(mut calm) = agent.calm.lock() {
            calm.record(Instant::now(), cpu);
        }
        metrics
    }

    pub fn new(disk_path: &Path) -> Self {
        let mut s = Self {
            sys: System::new().ok(),
            nets: Networks::new_with_refreshed_list().ok(),
            disks: Disks::new_with_refreshed_list().ok(),
            disk_path: disk_path.to_path_buf(),
            last_net: None,
        };
        if let Some(sys) = s.sys.as_mut() {
            sys.refresh_cpu_usage();
        }
        s
    }

    /// Take a sample. Call at most every few seconds (CPU usage is relative to the last call).
    pub fn sample(&mut self) -> Metrics {
        let mut m = Metrics::default();
        if let Some(sys) = self.sys.as_mut() {
            sys.refresh_cpu_usage();
            sys.refresh_memory();
            m.cpu_pct = sys.global_cpu_usage();
            m.mem_used = sys.used_memory();
            m.mem_total = sys.total_memory();
        }
        m.uptime_secs = System::uptime().unwrap_or(0);
        m.load1 = System::load_average()
            .ok()
            .map(|l| l.one as f32)
            .filter(|v| *v > 0.0);
        if let Some(nets) = self.nets.as_mut() {
            nets.refresh(true);
            let (rx, tx) = nets.values().fold((0u64, 0u64), |(r, t), n| {
                (r + n.total_received(), t + n.total_transmitted())
            });
            let now = Instant::now();
            if let Some((prx, ptx, at)) = self.last_net {
                let secs = now.duration_since(at).as_secs_f64().max(0.001);
                m.net_rx_bps = (rx.saturating_sub(prx) as f64 / secs) as u64;
                m.net_tx_bps = (tx.saturating_sub(ptx) as f64 / secs) as u64;
            }
            self.last_net = Some((rx, tx, now));
        }
        if let Some(disks) = self.disks.as_mut() {
            disks.refresh(true);
            // The disk whose mount point is the longest prefix of our Hive folder.
            let target = self
                .disk_path
                .canonicalize()
                .unwrap_or_else(|_| self.disk_path.clone());
            if let Some(d) = disks
                .iter()
                .filter(|d| target.starts_with(d.mount_point()))
                .max_by_key(|d| d.mount_point().as_os_str().len())
                .or_else(|| disks.iter().next())
            {
                m.disk_total = d.total_space();
                m.disk_used = d.total_space().saturating_sub(d.available_space());
            }
        }
        m
    }
}

pub fn hostname() -> String {
    System::host_name().unwrap_or_else(|_| "unknown".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn samples_something() {
        let mut s = Sampler::new(Path::new("."));
        let m = s.sample();
        assert!(m.mem_total > 0);
        let m2 = s.sample();
        assert!(m2.cpu_pct >= 0.0);
    }
}
