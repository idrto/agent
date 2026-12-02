//! ADR-0020 worker-limit validation: real WebRTC (libdatachannel) sessions
//! through the Target's session, mux and connector code, with the Target side
//! on a Tokio runtime of `TARGET_WORKERS` workers.
//!
//! Runtimes stand in for processes: Target (sized), Source (default) and the
//! upstream services (4 workers). Workload, run concurrently for `BENCH_SECS`:
//! - 1 session downloading from `bulk` (an endless byte stream), and
//! - `RR_SESSIONS` sessions x `RR_STREAMS` streams doing 1 KiB request/response on `echo`.
//!
//! Prints one JSON line. Run: `cargo run --release -p idr-target --example worker_bench`.

#[path = "../tests/common/mod.rs"]
#[allow(unused_imports)]
mod common;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use idr_core::{Connector, ConnectorRegistry, NamedService};
use idr_protocol::stream_mux::{StreamKind, StreamOpenMeta};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

fn env_num(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

struct AddrConnector(SocketAddr);

#[async_trait]
impl Connector for AddrConnector {
    fn name(&self) -> &str {
        "bench"
    }
    fn supported_kinds(&self) -> &[StreamKind] {
        &[StreamKind::TcpConnect]
    }
    async fn connect(&self, _: StreamKind, _: &StreamOpenMeta) -> idr_core::Result<TcpStream> {
        TcpStream::connect(self.0).await.map_err(|e| {
            idr_core::IdrError::new(idr_core::IdrErrorKind::ConnectionRefused, e.to_string())
        })
    }
}

/// Writes 64 KiB chunks until the peer goes away.
async fn bulk_server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        let chunk = vec![0x5au8; 64 * 1024];
        while let Ok((mut s, _)) = l.accept().await {
            let chunk = chunk.clone();
            tokio::spawn(async move { while s.write_all(&chunk).await.is_ok() {} });
        }
    });
    addr
}

fn registry(echo: SocketAddr, bulk: SocketAddr) -> Arc<ConnectorRegistry> {
    let mut reg = ConnectorRegistry::new();
    for (name, addr) in [("echo", echo), ("bulk", bulk)] {
        reg.register(
            NamedService::new(
                name,
                StreamKind::TcpConnect,
                StreamOpenMeta {
                    target_fqhn: common::FQHN.into(),
                    host: None,
                    port: None,
                    service_name: Some(name.into()),
                },
            ),
            Arc::new(AddrConnector(addr)),
        );
    }
    Arc::new(reg)
}

#[cfg(windows)]
fn process_cpu_secs() -> f64 {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
    let z = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut c, mut e, mut k, mut u) = (z, z, z, z);
    // SAFETY: pseudo-handle of this process; all out-pointers are valid.
    unsafe { GetProcessTimes(GetCurrentProcess(), &mut c, &mut e, &mut k, &mut u) };
    let t = |f: FILETIME| ((f.dwHighDateTime as u64) << 32 | f.dwLowDateTime as u64) as f64 / 1e7;
    t(k) + t(u)
}

#[cfg(not(windows))]
fn process_cpu_secs() -> f64 {
    0.0
}

/// Thread count and private memory of this process, read the same way as the
/// idle benchmark (Get-Process).
fn threads_and_private_mb() -> (u64, f64) {
    let out = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            &format!(
                "$p = Get-Process -Id {}; '{{0}} {{1}}' -f $p.Threads.Count, $p.PrivateMemorySize64",
                std::process::id()
            ),
        ])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let mut it = out.split_whitespace();
    let threads = it.next().and_then(|v| v.parse().ok()).unwrap_or(0);
    let private = it.next().and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0) / 1048576.0;
    (threads, (private * 10.0).round() / 10.0)
}

fn percentile(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    sorted[((sorted.len() - 1) as f64 * p).round() as usize]
}

fn main() {
    let workers = env_num("TARGET_WORKERS", 2) as usize;
    let secs = env_num("BENCH_SECS", 20);
    let warmup = env_num("BENCH_WARMUP_SECS", 3);
    let rr_sessions = env_num("RR_SESSIONS", 5);
    let rr_streams = env_num("RR_STREAMS", 4);

    let target_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .thread_name("target-worker")
        .enable_all()
        .build()
        .unwrap();
    common::set_target_runtime(target_rt.handle().clone());
    let upstream_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let (echo, bulk) =
        upstream_rt.block_on(async { (common::echo_server().await, bulk_server().await) });
    let services = registry(echo, bulk);

    let source_rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let line = source_rt.block_on(async move {
        let presence = || common::LoopPresence {
            connectors: services.clone(),
            transfers: None,
            attested_ski: None,
            relay: None,
        };
        // Sessions stay alive in `held` for the whole run.
        let mut held = Vec::new();
        let mut bulk_session = common::connect_to(presence()).await;
        let mut bulk_stream = bulk_session.open_named_stream("bulk").await.unwrap();
        held.push(bulk_session);
        let mut rr = Vec::new();
        for _ in 0..rr_sessions {
            let mut s = common::connect_to(presence()).await;
            for _ in 0..rr_streams {
                rr.push(s.open_named_stream("echo").await.unwrap());
            }
            held.push(s);
        }

        let start = Instant::now();
        let measure_from = start + Duration::from_secs(warmup);
        let end = measure_from + Duration::from_secs(secs);
        let bulk_bytes = Arc::new(AtomicU64::new(0));

        let bb = bulk_bytes.clone();
        let bulk_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 64 * 1024];
            while Instant::now() < end {
                match tokio::time::timeout(Duration::from_secs(5), bulk_stream.read(&mut buf)).await {
                    Ok(Ok(n)) if n > 0 => {
                        if Instant::now() >= measure_from {
                            bb.fetch_add(n as u64, Ordering::Relaxed);
                        }
                    }
                    _ => break,
                }
            }
        });

        let mut rr_tasks = Vec::new();
        for mut stream in rr {
            rr_tasks.push(tokio::spawn(async move {
                let req = vec![0xa5u8; 1024];
                let mut buf = vec![0u8; 4096];
                let mut lat = Vec::new();
                let mut errors = 0u64;
                while Instant::now() < end {
                    let t0 = Instant::now();
                    let mut sent = 0;
                    let mut ok = true;
                    while sent < req.len() {
                        match stream.write(&req[sent..]).await {
                            Ok(n) => sent += n,
                            Err(_) => {
                                ok = false;
                                break;
                            }
                        }
                    }
                    let mut got = 0;
                    while ok && got < req.len() {
                        match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await {
                            Ok(Ok(n)) if n > 0 => got += n,
                            _ => ok = false,
                        }
                    }
                    if !ok {
                        errors += 1;
                        break;
                    }
                    if t0 >= measure_from {
                        lat.push(t0.elapsed().as_micros() as u64);
                    }
                }
                (lat, errors)
            }));
        }

        // Sample threads/memory and CPU inside the measured window.
        tokio::time::sleep_until(measure_from.into()).await;
        let cpu0 = process_cpu_secs();
        tokio::time::sleep(Duration::from_secs(secs / 2)).await;
        let (threads, private_mb) = tokio::task::spawn_blocking(threads_and_private_mb).await.unwrap();
        tokio::time::sleep_until(end.into()).await;
        let cpu = process_cpu_secs() - cpu0;

        let mut lat = Vec::new();
        let mut errors = 0;
        for t in rr_tasks {
            let (l, e) = t.await.unwrap();
            lat.extend(l);
            errors += e;
        }
        let _ = bulk_task.await;
        lat.sort_unstable();
        let window = secs as f64;
        let line = serde_json::json!({
            "target_workers": workers,
            "window_s": secs,
            "bulk_mb_per_s": ((bulk_bytes.load(Ordering::Relaxed) as f64 / 1048576.0 / window) * 10.0).round() / 10.0,
            "rr_ops_per_s": (lat.len() as f64 / window).round(),
            "rr_p50_us": percentile(&lat, 0.50),
            "rr_p99_us": percentile(&lat, 0.99),
            "rr_errors": errors,
            "process_cpu_pct_of_one_core": ((cpu / window) * 1000.0).round() / 10.0,
            "process_threads": threads,
            "process_private_mb": private_mb,
        });
        drop(held);
        line
    });
    println!("{line}");
    // Native peers and runtimes are torn down by process exit.
    std::process::exit(0);
}
