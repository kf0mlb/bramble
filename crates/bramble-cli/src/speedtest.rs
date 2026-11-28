//! Built-in WAN (Cloudflare HTTPS) and LAN/TCP throughput benchmarking (`speedtest`).

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

const DEFAULT_WAN_DOWN_MB: usize = 40;
const DEFAULT_WAN_STREAMS: usize = 4;
const MAX_WAN_PER_STREAM_MB: usize = 95;
const MAX_STREAMS: usize = 16;
const DEFAULT_TCP_PORT: u16 = 5201;
const DEFAULT_TCP_SECS: u64 = 5;

pub fn format_mbps(bytes: u64, elapsed: Duration) -> f64 {
    let secs = elapsed.as_secs_f64();
    if secs <= 0.0 {
        0.0
    } else {
        (bytes as f64 * 8.0) / (secs * 1_000_000.0)
    }
}

pub fn run_speedtest(args: &[String]) -> Result<String, String> {
    run_speedtest_with_progress(args, |line| {
        println!("{line}");
        let _ = std::io::stdout().flush();
    })
}

pub fn run_speedtest_with_progress<F>(args: &[String], mut on_progress: F) -> Result<String, String>
where
    F: FnMut(&str),
{
    match args.first().map(String::as_str) {
        None => run_wan_speedtest_mb(DEFAULT_WAN_DOWN_MB, DEFAULT_WAN_STREAMS, &mut on_progress),
        Some("wan") => {
            let mut down_mb = DEFAULT_WAN_DOWN_MB;
            let mut streams = DEFAULT_WAN_STREAMS;
            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "size" => {
                        let val = args.get(i + 1).ok_or_else(|| {
                            "usage: speedtest wan [size <MB>] [parallel <streams>]".to_owned()
                        })?;
                        down_mb = val
                            .parse::<usize>()
                            .map_err(|_| format!("invalid size `{val}`"))?
                            .max(1);
                        i += 2;
                    }
                    "parallel" | "streams" => {
                        let val = args.get(i + 1).ok_or_else(|| {
                            "usage: speedtest wan [size <MB>] [parallel <streams>]".to_owned()
                        })?;
                        streams = val
                            .parse::<usize>()
                            .map_err(|_| format!("invalid parallel streams `{val}`"))?
                            .clamp(1, MAX_STREAMS);
                        i += 2;
                    }
                    other => {
                        return Err(format!(
                            "unknown speedtest wan option `{other}` (expected `size <MB>` or `parallel <streams>`)"
                        ));
                    }
                }
            }
            run_wan_speedtest_mb(down_mb, streams, &mut on_progress)
        }
        Some("server") => {
            let mut port = DEFAULT_TCP_PORT;
            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "port" => {
                        let val = args.get(i + 1).ok_or_else(|| {
                            "usage: speedtest server [port <port>]".to_owned()
                        })?;
                        port = val
                            .parse::<u16>()
                            .map_err(|_| format!("invalid port `{val}`"))?;
                        i += 2;
                    }
                    other => {
                        return Err(format!(
                            "unknown speedtest server option `{other}` (expected `port <port>`)"
                        ));
                    }
                }
            }
            on_progress(&format!("Listening for TCP speedtest on 0.0.0.0:{port}..."));
            run_tcp_server_once(port)
        }
        Some("client") => {
            let Some(host) = args.get(1) else {
                return Err(
                    "usage: speedtest client <host> [port <port>] [seconds <sec>] [parallel <streams>]"
                        .into(),
                );
            };
            let mut port = DEFAULT_TCP_PORT;
            let mut secs = DEFAULT_TCP_SECS;
            let mut streams = 1usize;
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "port" => {
                        let val = args.get(i + 1).ok_or_else(|| {
                            "usage: speedtest client <host> [port <port>] [seconds <sec>] [parallel <streams>]"
                                .to_owned()
                        })?;
                        port = val
                            .parse::<u16>()
                            .map_err(|_| format!("invalid port `{val}`"))?;
                        i += 2;
                    }
                    "seconds" | "secs" => {
                        let val = args.get(i + 1).ok_or_else(|| {
                            "usage: speedtest client <host> [port <port>] [seconds <sec>] [parallel <streams>]"
                                .to_owned()
                        })?;
                        secs = val
                            .parse::<u64>()
                            .map_err(|_| format!("invalid seconds `{val}`"))?
                            .clamp(1, 60);
                        i += 2;
                    }
                    "parallel" | "streams" => {
                        let val = args.get(i + 1).ok_or_else(|| {
                            "usage: speedtest client <host> [port <port>] [seconds <sec>] [parallel <streams>]"
                                .to_owned()
                        })?;
                        streams = val
                            .parse::<usize>()
                            .map_err(|_| format!("invalid parallel streams `{val}`"))?
                            .clamp(1, MAX_STREAMS);
                        i += 2;
                    }
                    other => {
                        return Err(format!(
                            "unknown speedtest client option `{other}` (expected `port`, `seconds`, or `parallel`)"
                        ));
                    }
                }
            }
            on_progress(&format!(
                "Running TCP speedtest client to {host}:{port} for {secs}s ({streams} stream(s))..."
            ));
            run_tcp_client(host, port, secs, streams)
        }
        Some(raw_mb) if raw_mb.chars().all(|c| c.is_ascii_digit()) => {
            let down_mb = raw_mb
                .parse::<usize>()
                .map_err(|_| format!("invalid size `{raw_mb}`"))?
                .max(1);
            let streams = args
                .get(1)
                .map(|s| s.parse::<usize>().map_err(|_| format!("invalid streams `{s}`")))
                .transpose()?
                .unwrap_or(DEFAULT_WAN_STREAMS)
                .clamp(1, MAX_STREAMS);
            run_wan_speedtest_mb(down_mb, streams, &mut on_progress)
        }
        Some(_) => Err(
            "usage: speedtest [wan [mb] [streams] | server [port] | client <host> [port] [seconds] [streams]]"
                .into(),
        ),
    }
}

fn run_wan_speedtest_mb<F>(
    total_down_mb: usize,
    streams: usize,
    on_progress: &mut F,
) -> Result<String, String>
where
    F: FnMut(&str),
{
    let per_stream_down_mb = (total_down_mb / streams).clamp(1, MAX_WAN_PER_STREAM_MB);
    let per_stream_up_mb = (per_stream_down_mb / 2).clamp(1, MAX_WAN_PER_STREAM_MB);
    let down_bytes_each = per_stream_down_mb * 1_000_000;
    let up_bytes_each = per_stream_up_mb * 1_000_000;

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(5))
        .timeout_read(Duration::from_secs(30))
        .timeout_write(Duration::from_secs(30))
        .build();

    on_progress(&format!(
        "Running WAN speedtest (Cloudflare, {streams} parallel stream(s))..."
    ));
    on_progress("  Probing latency (5 samples)...");

    // 1. Latency probes
    let mut rtts_ms = Vec::with_capacity(5);
    for _ in 0..5 {
        let t0 = Instant::now();
        let resp = agent
            .get("https://speed.cloudflare.com/__down?bytes=0")
            .call()
            .map_err(|e| format!("WAN speedtest latency probe failed: {e}"))?;
        let mut sink = [0u8; 64];
        let _ = resp.into_reader().read(&mut sink);
        rtts_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    let avg_rtt = rtts_ms.iter().sum::<f64>() / rtts_ms.len() as f64;
    let min_rtt = rtts_ms.iter().copied().fold(f64::INFINITY, f64::min);
    let max_rtt = rtts_ms.iter().copied().fold(0.0_f64, f64::max);
    on_progress(&format!(
        "  Latency:  avg {avg_rtt:.1} ms (min {min_rtt:.1} ms, max {max_rtt:.1} ms)"
    ));

    // 2. Parallel Download test
    let total_down_target_mb = per_stream_down_mb * streams;
    on_progress(&format!(
        "  Testing download ({total_down_target_mb} MB across {streams} stream(s))..."
    ));
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(streams + 1));
    let mut down_handles = Vec::with_capacity(streams);
    let down_url = format!("https://speed.cloudflare.com/__down?bytes={down_bytes_each}");
    for _ in 0..streams {
        let b = std::sync::Arc::clone(&barrier);
        let url = down_url.clone();
        down_handles.push(std::thread::spawn(move || -> Result<u64, String> {
            let local_agent = ureq::AgentBuilder::new()
                .timeout_connect(Duration::from_secs(5))
                .timeout_read(Duration::from_secs(30))
                .build();
            b.wait();
            let resp = local_agent
                .get(&url)
                .call()
                .map_err(|e| format!("WAN speedtest download failed: {e}"))?;
            let mut reader = resp.into_reader();
            let mut buf = [0u8; 64 * 1024];
            let mut total: u64 = 0;
            loop {
                let n = reader
                    .read(&mut buf)
                    .map_err(|e| format!("WAN speedtest download read error: {e}"))?;
                if n == 0 {
                    break;
                }
                total += n as u64;
            }
            Ok(total)
        }));
    }
    barrier.wait();
    let t_down = Instant::now();
    let mut total_down: u64 = 0;
    for h in down_handles {
        total_down += h
            .join()
            .map_err(|_| "download worker panicked".to_owned())??;
    }
    let down_elapsed = t_down.elapsed();
    let down_mbps = format_mbps(total_down, down_elapsed);
    on_progress(&format!(
        "  Download: {down_mbps:.2} Mbps ({:.1} MB in {:.2}s)",
        total_down as f64 / 1_000_000.0,
        down_elapsed.as_secs_f64()
    ));

    // 3. Parallel Upload test
    let total_up_target_mb = per_stream_up_mb * streams;
    on_progress(&format!(
        "  Testing upload ({total_up_target_mb} MB across {streams} stream(s))..."
    ));
    let up_barrier = std::sync::Arc::new(std::sync::Barrier::new(streams + 1));
    let mut up_handles = Vec::with_capacity(streams);
    for _ in 0..streams {
        let b = std::sync::Arc::clone(&up_barrier);
        up_handles.push(std::thread::spawn(move || -> Result<u64, String> {
            let local_agent = ureq::AgentBuilder::new()
                .timeout_connect(Duration::from_secs(5))
                .timeout_write(Duration::from_secs(30))
                .timeout_read(Duration::from_secs(30))
                .build();
            let payload = vec![0x55u8; up_bytes_each];
            b.wait();
            let up_resp = local_agent
                .post("https://speed.cloudflare.com/__up")
                .send_bytes(&payload)
                .map_err(|e| format!("WAN speedtest upload failed: {e}"))?;
            let _ = up_resp.into_string();
            Ok(up_bytes_each as u64)
        }));
    }
    up_barrier.wait();
    let t_up = Instant::now();
    let mut total_up: u64 = 0;
    for h in up_handles {
        total_up += h
            .join()
            .map_err(|_| "upload worker panicked".to_owned())??;
    }
    let up_elapsed = t_up.elapsed();
    let up_mbps = format_mbps(total_up, up_elapsed);

    let mut out = String::new();
    writeln!(
        out,
        "  Upload:   {:.2} Mbps ({:.1} MB in {:.2}s)",
        up_mbps,
        total_up as f64 / 1_000_000.0,
        up_elapsed.as_secs_f64()
    )
    .ok();
    Ok(out)
}

/// Listen for a single TCP throughput test connection on `0.0.0.0:<port>`.
pub fn run_tcp_server_once(port: u16) -> Result<String, String> {
    let listener = TcpListener::bind(("0.0.0.0", port))
        .map_err(|e| format!("failed to bind speedtest server on port {port}: {e}"))?;
    let (mut stream, peer) = listener
        .accept()
        .map_err(|e| format!("speedtest accept failed: {e}"))?;
    let t0 = Instant::now();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = stream
            .read(&mut buf)
            .map_err(|e| format!("speedtest server read error: {e}"))?;
        if n == 0 {
            break;
        }
        total += n as u64;
    }
    let elapsed = t0.elapsed();
    let mbps = format_mbps(total, elapsed);
    Ok(format!(
        "TCP speedtest server (peer {peer}): {:.2} Mbps ({:.1} MiB in {:.2}s)\n",
        mbps,
        total as f64 / (1024.0 * 1024.0),
        elapsed.as_secs_f64()
    ))
}

/// Blast TCP data to `<host>:<port>` across `streams` parallel connections for `secs` seconds.
pub fn run_tcp_client(host: &str, port: u16, secs: u64, streams: usize) -> Result<String, String> {
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve `{host}:{port}`: {e}"))?
        .next()
        .ok_or_else(|| format!("no address resolved for `{host}:{port}`"))?;

    let barrier = std::sync::Arc::new(std::sync::Barrier::new(streams + 1));
    let mut handles = Vec::with_capacity(streams);
    let dur = Duration::from_secs(secs);

    for _ in 0..streams {
        let b = std::sync::Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || -> Result<u64, String> {
            let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
                .map_err(|e| format!("failed to connect to `{addr}`: {e}"))?;
            let _ = stream.set_nodelay(true);
            let payload = [0xAAu8; 64 * 1024];
            b.wait();
            let t0 = Instant::now();
            let mut total: u64 = 0;
            while t0.elapsed() < dur {
                stream
                    .write_all(&payload)
                    .map_err(|e| format!("speedtest write error: {e}"))?;
                total += payload.len() as u64;
            }
            let _ = stream.shutdown(std::net::Shutdown::Both);
            Ok(total)
        }));
    }

    barrier.wait();
    let t0 = Instant::now();
    let mut total: u64 = 0;
    for h in handles {
        total += h
            .join()
            .map_err(|_| "tcp client worker panicked".to_owned())??;
    }
    let elapsed = t0.elapsed();
    let mbps = format_mbps(total, elapsed);
    Ok(format!(
        "TCP speedtest client ({addr}, {streams} stream(s)): {:.2} Mbps ({:.1} MiB in {:.2}s)\n",
        mbps,
        total as f64 / (1024.0 * 1024.0),
        elapsed.as_secs_f64()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_client_and_server_measure_loopback_throughput() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv_handle = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 32 * 1024];
            let mut total = 0u64;
            while let Ok(n) = s.read(&mut buf) {
                if n == 0 {
                    break;
                }
                total += n as u64;
            }
            total
        });

        let out = run_tcp_client("127.0.0.1", port, 1, 1).unwrap();
        let rx_total = srv_handle.join().unwrap();
        assert!(rx_total > 0);
        assert!(out.contains("Mbps"));
    }
}
