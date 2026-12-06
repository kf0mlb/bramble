//! System and interface telemetry (`show system status` and live `monitor system` TUI).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::time::Duration;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpuSample {
    pub total: u64,
    pub idle: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemStats {
    pub total_kb: u64,
    pub available_kb: u64,
}

impl MemStats {
    pub fn used_kb(&self) -> u64 {
        self.total_kb.saturating_sub(self.available_kb)
    }

    pub fn used_pct(&self) -> f64 {
        if self.total_kb == 0 {
            0.0
        } else {
            (self.used_kb() as f64 / self.total_kb as f64) * 100.0
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiskStats {
    pub mount: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
}

impl DiskStats {
    pub fn used_pct(&self) -> f64 {
        if self.total_bytes == 0 {
            0.0
        } else {
            (self.used_bytes as f64 / self.total_bytes as f64) * 100.0
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IfaceStats {
    pub name: String,
    pub operstate: String,
    pub speed_mbps: Option<u32>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
}

#[derive(Debug, Clone, Default)]
pub struct SystemSnapshot {
    pub uptime_secs: u64,
    pub load_avg: (String, String, String),
    pub cpu_total: CpuSample,
    pub cpu_cores: Vec<(String, CpuSample)>,
    pub mem: MemStats,
    pub disks: Vec<DiskStats>,
    pub ifaces: BTreeMap<String, IfaceStats>,
}

pub fn parse_proc_stat(contents: &str) -> (CpuSample, Vec<(String, CpuSample)>) {
    let mut total = CpuSample::default();
    let mut cores = Vec::new();
    for line in contents.lines() {
        let mut parts = line.split_whitespace();
        let Some(label) = parts.next() else {
            continue;
        };
        if !label.starts_with("cpu") {
            continue;
        }
        let nums: Vec<u64> = parts.filter_map(|p| p.parse().ok()).collect();
        if nums.len() < 4 {
            continue;
        }
        let idle = nums[3].saturating_add(nums.get(4).copied().unwrap_or(0));
        let sum: u64 = nums.iter().sum();
        let sample = CpuSample { total: sum, idle };
        if label == "cpu" {
            total = sample;
        } else {
            cores.push((label.to_owned(), sample));
        }
    }
    (total, cores)
}

pub fn cpu_usage_pct(prev: CpuSample, cur: CpuSample) -> f64 {
    let d_total = cur.total.saturating_sub(prev.total);
    let d_idle = cur.idle.saturating_sub(prev.idle);
    if d_total == 0 {
        0.0
    } else {
        ((d_total.saturating_sub(d_idle)) as f64 / d_total as f64) * 100.0
    }
}

pub fn parse_proc_meminfo(contents: &str) -> MemStats {
    let mut total_kb = 0;
    let mut available_kb = 0;
    let mut free_kb = 0;
    for line in contents.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else { continue };
        let Some(val) = parts.next().and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        match key {
            "MemTotal:" => total_kb = val,
            "MemAvailable:" => available_kb = val,
            "MemFree:" => free_kb = val,
            _ => {}
        }
    }
    if available_kb == 0 {
        available_kb = free_kb;
    }
    MemStats {
        total_kb,
        available_kb,
    }
}

pub fn parse_proc_net_dev(contents: &str) -> BTreeMap<String, IfaceStats> {
    let mut map = BTreeMap::new();
    for line in contents.lines().skip(2) {
        let Some((name_raw, rest)) = line.split_once(':') else {
            continue;
        };
        let name = name_raw.trim().to_owned();
        if name == "lo" {
            continue;
        }
        let nums: Vec<u64> = rest.split_whitespace().filter_map(|p| p.parse().ok()).collect();
        if nums.len() < 12 {
            continue;
        }
        map.insert(
            name.clone(),
            IfaceStats {
                name,
                operstate: "unknown".into(),
                speed_mbps: None,
                rx_bytes: nums[0],
                rx_packets: nums[1],
                rx_errors: nums[2],
                tx_bytes: nums[8],
                tx_packets: nums[9],
                tx_errors: nums[10],
            },
        );
    }
    map
}

pub fn collect_snapshot() -> SystemSnapshot {
    let mut snap = SystemSnapshot::default();

    if let Ok(uptime) = fs::read_to_string("/proc/uptime")
        && let Some(secs_str) = uptime.split_whitespace().next()
        && let Ok(secs_f) = secs_str.parse::<f64>()
    {
        snap.uptime_secs = secs_f as u64;
    }

    if let Ok(loadavg) = fs::read_to_string("/proc/loadavg") {
        let mut parts = loadavg.split_whitespace();
        snap.load_avg = (
            parts.next().unwrap_or("0.00").to_owned(),
            parts.next().unwrap_or("0.00").to_owned(),
            parts.next().unwrap_or("0.00").to_owned(),
        );
    }

    if let Ok(stat) = fs::read_to_string("/proc/stat") {
        let (total, cores) = parse_proc_stat(&stat);
        snap.cpu_total = total;
        snap.cpu_cores = cores;
    }

    if let Ok(meminfo) = fs::read_to_string("/proc/meminfo") {
        snap.mem = parse_proc_meminfo(&meminfo);
    }

    #[cfg(target_os = "linux")]
    for mount in ["/config", "/"] {
        if let Some(ds) = stat_disk(mount) {
            snap.disks.push(ds);
        }
    }

    if let Ok(netdev) = fs::read_to_string("/proc/net/dev") {
        snap.ifaces = parse_proc_net_dev(&netdev);
        for (name, iface) in &mut snap.ifaces {
            if let Ok(state) = fs::read_to_string(format!("/sys/class/net/{name}/operstate")) {
                iface.operstate = state.trim().to_owned();
            }
            if let Ok(speed) = fs::read_to_string(format!("/sys/class/net/{name}/speed"))
                && let Ok(mbps) = speed.trim().parse::<i32>()
                && mbps > 0
            {
                iface.speed_mbps = Some(mbps as u32);
            }
        }
    }

    snap
}

#[cfg(target_os = "linux")]
fn stat_disk(mount: &str) -> Option<DiskStats> {
    use std::ffi::CString;
    let c_path = CString::new(mount).ok()?;
    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut vfs) };
    if rc != 0 || vfs.f_blocks == 0 {
        return None;
    }
    let frsize = if vfs.f_frsize > 0 {
        vfs.f_frsize
    } else {
        vfs.f_bsize
    };
    let total = vfs.f_blocks.saturating_mul(frsize);
    let avail = vfs.f_bavail.saturating_mul(frsize);
    let used = total.saturating_sub(avail);
    Some(DiskStats {
        mount: mount.to_owned(),
        total_bytes: total,
        used_bytes: used,
    })
}

pub fn format_uptime(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    let rem = secs % 60;
    if days > 0 {
        format!("{days}d {hours:02}h {mins:02}m {rem:02}s")
    } else {
        format!("{hours:02}h {mins:02}m {rem:02}s")
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_rate_bps(bps: f64) -> String {
    if bps >= 1_000_000_000.0 {
        format!("{:.2} Gbps", bps / 1_000_000_000.0)
    } else if bps >= 1_000_000.0 {
        format!("{:.2} Mbps", bps / 1_000_000.0)
    } else if bps >= 1_000.0 {
        format!("{:.1} Kbps", bps / 1_000.0)
    } else {
        format!("{bps:.0} bps")
    }
}

fn render_bar(pct: f64, width: usize) -> String {
    let clamped = pct.clamp(0.0, 100.0);
    let filled = ((clamped / 100.0) * width as f64).round() as usize;
    let empty = width.saturating_sub(filled);
    format!("[{}{}] {:5.1}%", "|".repeat(filled), " ".repeat(empty), clamped)
}

/// One-shot `show system status` output.
pub fn show_system_status(hostname: &str) -> String {
    let first = collect_snapshot();
    std::thread::sleep(Duration::from_millis(200));
    let second = collect_snapshot();
    render_status_report(hostname, &first, &second, 0.2, false)
}

/// Render either a static report or an `htop`-style live TUI frame.
pub fn render_status_report(
    hostname: &str,
    prev: &SystemSnapshot,
    cur: &SystemSnapshot,
    elapsed_secs: f64,
    tui_mode: bool,
) -> String {
    let mut out = String::new();
    if tui_mode {
        out.push_str("\x1b[H\x1b[2J");
        writeln!(
            out,
            "\x1b[1;36mBramble System Monitor\x1b[0m — host: \x1b[1m{hostname}\x1b[0m   (press `q` or Ctrl-C to exit)"
        )
        .ok();
    } else {
        writeln!(out, "Host:     {hostname}").ok();
    }

    writeln!(
        out,
        "Uptime:   {}   Load average: {} {} {}",
        format_uptime(cur.uptime_secs),
        cur.load_avg.0,
        cur.load_avg.1,
        cur.load_avg.2
    )
    .ok();

    let cpu_pct = cpu_usage_pct(prev.cpu_total, cur.cpu_total);
    writeln!(out, "CPU:      {}", render_bar(cpu_pct, 24)).ok();
    if tui_mode && !cur.cpu_cores.is_empty() {
        for (idx, (name, sample)) in cur.cpu_cores.iter().enumerate() {
            let prev_core = prev
                .cpu_cores
                .get(idx)
                .map(|(_, s)| *s)
                .unwrap_or_default();
            writeln!(
                out,
                "  {:<6}  {}",
                name,
                render_bar(cpu_usage_pct(prev_core, *sample), 20)
            )
            .ok();
        }
    }

    let mem_used_mb = cur.mem.used_kb() as f64 / 1024.0;
    let mem_total_mb = cur.mem.total_kb as f64 / 1024.0;
    writeln!(
        out,
        "Memory:   {}  ({mem_used_mb:.1} / {mem_total_mb:.1} MiB)",
        render_bar(cur.mem.used_pct(), 24)
    )
    .ok();

    for d in &cur.disks {
        writeln!(
            out,
            "Disk {:<4} {}  ({} / {})",
            d.mount,
            render_bar(d.used_pct(), 24),
            format_bytes(d.used_bytes),
            format_bytes(d.total_bytes)
        )
        .ok();
    }

    writeln!(out).ok();
    if tui_mode {
        writeln!(
            out,
            "Interface    State   Speed      RX Rate       TX Rate       RX Total     TX Total     Err"
        )
        .ok();
    } else {
        writeln!(
            out,
            "Interface    State   Speed      RX Total     TX Total     Errors"
        )
        .ok();
    }

    for (name, iface) in &cur.ifaces {
        let speed = iface
            .speed_mbps
            .map(|s| format!("{s}M"))
            .unwrap_or_else(|| "-".into());
        let errs = iface.rx_errors.saturating_add(iface.tx_errors);
        if tui_mode {
            let prev_if = prev.ifaces.get(name);
            let rx_bps = prev_if
                .map(|p| iface.rx_bytes.saturating_sub(p.rx_bytes) as f64 * 8.0 / elapsed_secs.max(0.1))
                .unwrap_or(0.0);
            let tx_bps = prev_if
                .map(|p| iface.tx_bytes.saturating_sub(p.tx_bytes) as f64 * 8.0 / elapsed_secs.max(0.1))
                .unwrap_or(0.0);
            writeln!(
                out,
                "{:<12} {:<7} {:<10} {:<13} {:<13} {:<12} {:<12} {}",
                name,
                iface.operstate,
                speed,
                format_rate_bps(rx_bps),
                format_rate_bps(tx_bps),
                format_bytes(iface.rx_bytes),
                format_bytes(iface.tx_bytes),
                errs
            )
            .ok();
        } else {
            writeln!(
                out,
                "{:<12} {:<7} {:<10} {:<12} {:<12} {}",
                name,
                iface.operstate,
                speed,
                format_bytes(iface.rx_bytes),
                format_bytes(iface.tx_bytes),
                errs
            )
            .ok();
        }
    }

    out
}

/// Run the live TUI on the local console until `q`, `Q`, or `Ctrl+C` is pressed.
pub fn run_console_monitor(hostname: &str) -> Result<(), String> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = hostname;
        return Err("live `monitor system` TUI requires Linux".into());
    }

    #[cfg(target_os = "linux")]
    {
        use std::io::{Read, Write};
        use std::os::unix::io::AsRawFd;

        let stdin_fd = std::io::stdin().as_raw_fd();
        let mut orig_termios: libc::termios = unsafe { std::mem::zeroed() };
        let has_tty = unsafe { libc::tcgetattr(stdin_fd, &mut orig_termios) } == 0;
        if has_tty {
            let mut raw = orig_termios;
            raw.c_lflag &= !(libc::ICANON | libc::ECHO);
            raw.c_cc[libc::VMIN] = 0;
            raw.c_cc[libc::VTIME] = 1; // 100ms non-blocking poll
            unsafe { libc::tcsetattr(stdin_fd, libc::TCSANOW, &raw) };
        }

        print!("\x1b[?25l");
        let _ = std::io::stdout().flush();

        let mut prev = collect_snapshot();
        let mut last_tick = std::time::Instant::now();
        let mut stdin = std::io::stdin();
        let mut key_buf = [0u8; 8];

        // Render initial frame immediately
        let initial_frame = render_status_report(hostname, &prev, &prev, 1.0, true);
        print!("{initial_frame}");
        let _ = std::io::stdout().flush();

        loop {
            if let Ok(n) = stdin.read(&mut key_buf)
                && n > 0
                && key_buf[..n]
                    .iter()
                    .any(|&b| b == b'q' || b == b'Q' || b == 0x03)
            {
                break;
            }
            if last_tick.elapsed() >= Duration::from_secs(1) {
                let elapsed = last_tick.elapsed().as_secs_f64();
                let cur = collect_snapshot();
                let frame = render_status_report(hostname, &prev, &cur, elapsed, true);
                print!("{frame}");
                let _ = std::io::stdout().flush();
                prev = cur;
                last_tick = std::time::Instant::now();
            }
        }

        print!("\x1b[?25h\n");
        let _ = std::io::stdout().flush();
        if has_tty {
            unsafe { libc::tcsetattr(stdin_fd, libc::TCSANOW, &orig_termios) };
        }
        Ok(())
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct TrafficSample {
    pub ts: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
}

#[derive(Default)]
struct TrafficHistoryInner {
    prev: BTreeMap<String, (u64, u64, u64)>, // (ts, rx_bytes, tx_bytes)
    series: BTreeMap<String, std::collections::VecDeque<TrafficSample>>,
}

/// Ring-buffered per-interface RX/TX bits-per-second time-series history (last 180 samples).
#[derive(Clone, Default)]
pub struct TrafficHistory {
    inner: std::sync::Arc<std::sync::Mutex<TrafficHistoryInner>>,
}

impl TrafficHistory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_net_dev(&self, net_dev_contents: &str, now_secs: u64) {
        let parsed = parse_proc_net_dev(net_dev_contents);
        let mut g = self.inner.lock().expect("traffic history lock");
        for (ifname, st) in parsed {
            if ifname.starts_with("ifb") {
                continue;
            }
            if let Some(&(prev_ts, prev_rx, prev_tx)) = g.prev.get(&ifname)
                && now_secs > prev_ts
            {
                let dt = now_secs - prev_ts;
                let rx_bps = st.rx_bytes.saturating_sub(prev_rx).saturating_mul(8) / dt;
                let tx_bps = st.tx_bytes.saturating_sub(prev_tx).saturating_mul(8) / dt;
                let q = g.series.entry(ifname.clone()).or_default();
                q.push_back(TrafficSample {
                    ts: now_secs,
                    rx_bps,
                    tx_bps,
                });
                while q.len() > 180 {
                    q.pop_front();
                }
            }
            g.prev.insert(ifname, (now_secs, st.rx_bytes, st.tx_bytes));
        }
    }

    pub fn sample_proc_net_dev(&self) {
        if let Ok(contents) = std::fs::read_to_string("/proc/net/dev") {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            self.record_net_dev(&contents, now);
        }
    }

    pub fn latest(&self) -> BTreeMap<String, TrafficSample> {
        let g = self.inner.lock().expect("traffic history lock");
        g.series
            .iter()
            .filter_map(|(k, q)| q.back().map(|s| (k.clone(), s.clone())))
            .collect()
    }

    pub fn snapshot(&self, iface: Option<&str>) -> serde_json::Value {
        let g = self.inner.lock().expect("traffic history lock");
        let interfaces: Vec<String> = g.prev.keys().cloned().collect();
        let series: BTreeMap<String, Vec<TrafficSample>> = match iface {
            Some(name) if !name.is_empty() => g
                .series
                .get(name)
                .map(|q| {
                    let mut m = BTreeMap::new();
                    m.insert(name.to_owned(), q.iter().cloned().collect());
                    m
                })
                .unwrap_or_default(),
            _ => g
                .series
                .iter()
                .map(|(k, q)| (k.clone(), q.iter().cloned().collect()))
                .collect(),
        };
        serde_json::json!({
            "interfaces": interfaces,
            "series": series,
        })
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct SystemMetricsSample {
    pub ts: u64,
    pub cpu_pct: f64,
    pub mem_used_pct: f64,
    pub mem_used_kb: u64,
    pub mem_total_kb: u64,
}

#[derive(Default)]
struct SystemMetricsHistoryInner {
    prev_cpu: Option<CpuSample>,
    samples: std::collections::VecDeque<SystemMetricsSample>,
}

/// Ring-buffered CPU and memory utilization history (last 120 samples).
#[derive(Clone, Default)]
pub struct SystemMetricsHistory {
    inner: std::sync::Arc<std::sync::Mutex<SystemMetricsHistoryInner>>,
}

impl SystemMetricsHistory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_proc(&self, stat_contents: &str, meminfo_contents: &str, now_secs: u64) {
        let (cur_cpu, _) = parse_proc_stat(stat_contents);
        let mem = parse_proc_meminfo(meminfo_contents);
        let mut g = self.inner.lock().expect("system metrics history lock");
        if let Some(prev_cpu) = g.prev_cpu {
            let cpu_pct = (cpu_usage_pct(prev_cpu, cur_cpu) * 10.0).round() / 10.0;
            let mem_used_pct = (mem.used_pct() * 10.0).round() / 10.0;
            g.samples.push_back(SystemMetricsSample {
                ts: now_secs,
                cpu_pct,
                mem_used_pct,
                mem_used_kb: mem.used_kb(),
                mem_total_kb: mem.total_kb,
            });
            while g.samples.len() > 120 {
                g.samples.pop_front();
            }
        }
        g.prev_cpu = Some(cur_cpu);
    }

    pub fn sample_proc(&self) {
        if let (Ok(stat), Ok(meminfo)) = (
            std::fs::read_to_string("/proc/stat"),
            std::fs::read_to_string("/proc/meminfo"),
        ) {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            self.record_proc(&stat, &meminfo, now);
        }
    }

    pub fn latest(&self) -> Option<SystemMetricsSample> {
        let g = self.inner.lock().expect("system metrics history lock");
        g.samples.back().cloned()
    }

    pub fn snapshot(&self) -> serde_json::Value {
        let g = self.inner.lock().expect("system metrics history lock");
        let samples: Vec<SystemMetricsSample> = g.samples.iter().cloned().collect();
        serde_json::json!({ "samples": samples })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_stat_meminfo_and_net_dev() {
        let stat1 = "cpu  100 0 50 850 0 0 0 0 0 0\ncpu0 50 0 25 425 0 0 0 0 0 0\n";
        let stat2 = "cpu  150 0 100 900 0 0 0 0 0 0\ncpu0 75 0 50 450 0 0 0 0 0 0\n";
        let (t1, c1) = parse_proc_stat(stat1);
        let (t2, c2) = parse_proc_stat(stat2);
        // delta total = 150, delta idle = 50 -> 66.7%
        let pct = cpu_usage_pct(t1, t2);
        assert!((pct - 66.666).abs() < 0.2);
        assert_eq!(c1.len(), 1);
        assert!((cpu_usage_pct(c1[0].1, c2[0].1) - 66.666).abs() < 0.2);

        let mem = parse_proc_meminfo("MemTotal:        4000000 kB\nMemAvailable:    1000000 kB\n");
        assert_eq!(mem.used_kb(), 3_000_000);
        assert!((mem.used_pct() - 75.0).abs() < 0.01);

        let net = parse_proc_net_dev(
            "Inter-|   Receive                                                |  Transmit\n \
             face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n \
             lo: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\n \
             eth0: 1000000 1000 2 0 0 0 0 0 2000000 1500 1 0 0 0 0 0\n",
        );
        assert!(!net.contains_key("lo"));
        let eth0 = &net["eth0"];
        assert_eq!(eth0.rx_bytes, 1_000_000);
        assert_eq!(eth0.tx_bytes, 2_000_000);

        let sys_hist = SystemMetricsHistory::new();
        let meminfo = "MemTotal:        4000000 kB\nMemAvailable:    1000000 kB\n";
        sys_hist.record_proc(stat1, meminfo, 1000);
        assert!(sys_hist.latest().is_none());
        sys_hist.record_proc(stat2, meminfo, 1001);
        let latest = sys_hist.latest().expect("second sample records CPU delta");
        assert!((latest.cpu_pct - 66.7).abs() < 0.2);
        assert!((latest.mem_used_pct - 75.0).abs() < 0.1);
        assert_eq!(latest.mem_used_kb, 3_000_000);
        assert_eq!(latest.mem_total_kb, 4_000_000);
        assert_eq!(eth0.rx_errors, 2);
        assert_eq!(eth0.tx_errors, 1);
    }

    #[test]
    fn renders_status_and_tui_rates() {
        let mut prev = SystemSnapshot {
            uptime_secs: 90_061,
            load_avg: ("0.12".into(), "0.08".into(), "0.05".into()),
            cpu_total: CpuSample { total: 1000, idle: 900 },
            mem: MemStats { total_kb: 2_048_000, available_kb: 1_024_000 },
            ..Default::default()
        };
        prev.ifaces.insert(
            "eth0".into(),
            IfaceStats {
                name: "eth0".into(),
                operstate: "up".into(),
                speed_mbps: Some(1000),
                rx_bytes: 0,
                tx_bytes: 0,
                ..Default::default()
            },
        );
        let mut cur = prev.clone();
        cur.cpu_total = CpuSample { total: 1200, idle: 1000 }; // 50%
        cur.ifaces.get_mut("eth0").unwrap().rx_bytes = 12_500_000; // 100 Mbps over 1s

        let tui = render_status_report("zimabramble", &prev, &cur, 1.0, true);
        assert!(tui.contains("zimabramble"));
        assert!(tui.contains("1d 01h 01m 01s"));
        assert!(tui.contains("100.00 Mbps"));
        assert!(tui.contains("eth0"));
    }

    #[test]
    fn traffic_history_computes_rx_tx_bps_and_bounds_samples() {
        let hist = TrafficHistory::new();
        let sample1 = "Inter-|   Receive |  Transmit\n face |bytes packets\n eth0: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\n";
        let sample2 = "Inter-|   Receive |  Transmit\n face |bytes packets\n eth0: 11000 10 0 0 0 0 0 0 7000 5 0 0 0 0 0 0\n";
        hist.record_net_dev(sample1, 100);
        hist.record_net_dev(sample2, 105);

        let snap = hist.snapshot(Some("eth0"));
        let pts = snap["series"]["eth0"].as_array().unwrap();
        assert_eq!(pts.len(), 1);
        assert_eq!(pts[0]["rx_bps"].as_u64(), Some(16_000)); // (10_000 * 8) / 5
        assert_eq!(pts[0]["tx_bps"].as_u64(), Some(8_000)); // (5_000 * 8) / 5
    }
}
