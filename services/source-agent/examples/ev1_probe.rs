//! Enterprise V1 live probe (test tooling, not shipped): connect to a Target
//! with a real enrolled identity, open one named service, send bytes, print
//! one JSON line with what happened. With `HOLD_SECS`, keeps the stream open
//! and exchanges a line every 250 ms to time when an access change cuts it.
//!
//! `cargo run -p source-agent --example ev1_probe -- <source.toml> <identity.json> <target> <service> [request] [HOLD_SECS]`
//! Prints no key material.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use idr_core::session::PeerSession;
use idr_dp::{FileSecretStore, SecretStore};
use idr_signaling::{DiscoveryClient, DiscoveryConfig, PepClient, PepClientConfig};
use idr_source::SourceRuntime;
use idr_webrtc::native::NativePeerConfig;
use idr_webrtc::NativePeer;
use serde_json::json;
use source_agent::config::SourceConfig;
use tokio::time::timeout;

#[tokio::main]
async fn main() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let a: Vec<String> = std::env::args().collect();
    let out = run(&a)
        .await
        .unwrap_or_else(|e| json!({"stage": "setup", "error": format!("{e:#}")}));
    println!("{out}");
}

fn err(stage: &str, ms: u128, e: impl std::fmt::Display) -> serde_json::Value {
    json!({"stage": stage, "ok": false, "ms": ms, "error": e.to_string()})
}

async fn run(a: &[String]) -> Result<serde_json::Value> {
    let (cfg, id, target, service) = (&a[1], &a[2], &a[3], &a[4]);
    let request = a.get(5).cloned().unwrap_or_else(|| "PING\n".into());
    let hold: u64 = a.get(6).and_then(|s| s.parse().ok()).unwrap_or(0);
    let cfg = SourceConfig::load(&PathBuf::from(cfg)).context("config")?;
    // "-": an unenrolled Source (no identity, no source_proof).
    let identity = if id == "-" {
        None
    } else {
        Some(
            FileSecretStore::new(PathBuf::from(id))
                .load_identity()?
                .context("identity missing")?,
        )
    };
    let mut discovery = DiscoveryClient::new(DiscoveryConfig {
        discovery_url: cfg.presence.discovery_url.clone(),
        discovery_key_b64: cfg.presence.discovery_key.clone(),
        timeout: Duration::from_secs(cfg.presence.connect_timeout_seconds),
        cache_path: None,
    })?;
    let servers = discovery.fetch().await?.presence_servers;
    let pep = PepClient::new(
        servers,
        PepClientConfig {
            prefer_quic: cfg.presence.prefer_quic,
            connect_timeout: Duration::from_secs(cfg.presence.connect_timeout_seconds),
            insecure_dev: cfg.presence.discovery_key.is_empty(),
            ..PepClientConfig::default()
        },
    );
    let mut runtime = SourceRuntime::new(
        Box::new(pep),
        || Box::new(NativePeer::new(NativePeerConfig::default()).expect("native peer")),
        cfg.source.source_id.clone(),
        cfg.source.source_region.clone(),
    );
    if let Some(identity) = identity {
        runtime = runtime.with_identity(identity);
    }

    let t0 = Instant::now();
    let mut session = match timeout(Duration::from_secs(30), runtime.connect(target)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Ok(err("connect", t0.elapsed().as_millis(), format!("{e:#}"))),
        Err(_) => return Ok(err("connect", t0.elapsed().as_millis(), "timeout")),
    };
    let connect_ms = t0.elapsed().as_millis();
    let t1 = Instant::now();
    let mut stream = match timeout(Duration::from_secs(15), session.open_named_stream(service))
        .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            let v = err("open", t1.elapsed().as_millis(), format!("{e:#}"));
            let _ = session.close().await;
            return Ok(json!({"connect_ms": connect_ms, "result": v}));
        }
        Err(_) => {
            return Ok(json!({"connect_ms": connect_ms, "result": err("open", 15000, "timeout")}))
        }
    };
    let mut buf = vec![0u8; 8192];
    let first = match exchange(&mut *stream, request.clone().into_bytes(), &mut buf).await {
        Ok(Ok(n)) if n > 0 => String::from_utf8_lossy(&buf[..n])
            .chars()
            .take(120)
            .collect::<String>(),
        Ok(Ok(_)) => return Ok(json!({"connect_ms": connect_ms, "result": err("data", 0, "eof")})),
        Ok(Err(e)) => {
            return Ok(
                json!({"connect_ms": connect_ms, "result": err("data", 0, format!("{e:#}"))}),
            )
        }
        Err(_) => {
            return Ok(json!({"connect_ms": connect_ms, "result": err("data", 5000, "timeout")}))
        }
    };
    let mut held = serde_json::Value::Null;
    if hold > 0 {
        let h0 = Instant::now();
        let mut i = 0u64;
        held = json!({"held_ms": hold * 1000, "cut": false});
        while h0.elapsed() < Duration::from_secs(hold) {
            i += 1;
            match exchange(&mut *stream, format!("tick {i}\n").into_bytes(), &mut buf).await {
                Ok(Ok(n)) if n > 0 => {}
                other => {
                    let why = match other {
                        Ok(Ok(_)) => "eof".to_string(),
                        Ok(Err(e)) => format!("{e:#}"),
                        Err(_) => "timeout".into(),
                    };
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_millis())
                        .unwrap_or(0);
                    held = json!({"cut": true, "cut_at_ms": h0.elapsed().as_millis(), "cut_unix_ms": now, "ticks_ok": i - 1, "why": why});
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
    let _ = session.close().await;
    Ok(json!({
        "connect_ms": connect_ms,
        "result": {"stage": "data", "ok": true, "open_ms": t1.elapsed().as_millis(), "reply": first},
        "hold": held,
    }))
}

async fn exchange(
    s: &mut dyn idr_core::stream::LogicalStream,
    msg: Vec<u8>,
    buf: &mut [u8],
) -> std::result::Result<Result<usize>, tokio::time::error::Elapsed> {
    timeout(Duration::from_secs(5), async {
        s.write(&msg).await?;
        anyhow::Ok(s.read(buf).await?)
    })
    .await
}
