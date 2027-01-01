use std::io;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, info};

use slipstream_core::config::DesyncStrategy;
use slipstream_core::domain::DomainDecision;
use slipstream_core::packet::http::is_dpi_http_block_response;
use slipstream_core::packet::tls::{
    split_tls_client_hello_into_three_records, split_tls_client_hello_into_two_records,
};

use crate::state::{AndroidSharedState, SocketProtectFn};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
const HANDSHAKE_FIRST_BYTE_TIMEOUT: Duration = Duration::from_millis(1600);
const MAX_TRANSPARENT_RETRIES: usize = 4;

/// Connect a non-blocking TCP stream protected via `VpnService.protect(fd)` so it bypasses the TUN.
pub async fn connect_protected_tcp(
    remote: SocketAddr,
    protector: Option<&SocketProtectFn>,
) -> io::Result<TcpStream> {
    let domain = match remote {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };

    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    sock.set_nodelay(true)?;

    #[cfg(unix)]
    if let Some(protect) = protector {
        use std::os::unix::io::AsRawFd;
        let fd = sock.as_raw_fd();
        if !protect(fd) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "VpnService.protect(tcp_fd) returned false",
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = protector;

    let _ = sock.connect(&remote.into());
    let std_stream: std::net::TcpStream = sock.into();
    let stream = TcpStream::from_std(std_stream)?;

    tokio::time::timeout(CONNECT_TIMEOUT, stream.writable())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP connect timeout"))??;

    if let Some(err) = stream.take_error()? {
        return Err(err);
    }

    Ok(stream)
}

/// Apply a rootless Android socket-level desync strategy to the initial payload (`ClientHello` or HTTP).
pub async fn send_desynced_payload(
    stream: &mut TcpStream,
    payload: &[u8],
    split_offset: usize,
    is_tls: bool,
    strategy: DesyncStrategy,
    fake_ttl: u8,
) -> io::Result<()> {
    let _ = stream.set_nodelay(true);

    if payload.len() < 4 {
        stream.write_all(payload).await?;
        return Ok(());
    }

    let split_pos = split_offset.clamp(1, payload.len() - 1);

    match strategy {
        DesyncStrategy::SniSplit => {
            stream.write_all(&payload[..split_pos]).await?;
            stream.flush().await?;
            tokio::time::sleep(Duration::from_millis(2)).await;
            stream.write_all(&payload[split_pos..]).await?;
            Ok(())
        }
        DesyncStrategy::TlsRecordSplit => {
            if is_tls {
                if let Some(records) = split_tls_client_hello_into_three_records(payload, split_pos)
                {
                    for (idx, rec) in records.iter().enumerate() {
                        stream.write_all(rec).await?;
                        stream.flush().await?;
                        if idx + 1 < records.len() {
                            tokio::time::sleep(Duration::from_millis(2)).await;
                        }
                    }
                    return Ok(());
                }
                if let Some((rec1, rec2)) =
                    split_tls_client_hello_into_two_records(payload, split_pos)
                {
                    stream.write_all(&rec1).await?;
                    stream.flush().await?;
                    tokio::time::sleep(Duration::from_millis(2)).await;
                    stream.write_all(&rec2).await?;
                    return Ok(());
                }
            }
            stream.write_all(&payload[..split_pos]).await?;
            stream.flush().await?;
            tokio::time::sleep(Duration::from_millis(2)).await;
            stream.write_all(&payload[split_pos..]).await?;
            Ok(())
        }
        DesyncStrategy::MultiSplit => {
            if split_pos <= 2 || payload.len() < 6 {
                stream.write_all(&payload[..split_pos]).await?;
                tokio::time::sleep(Duration::from_millis(2)).await;
                stream.write_all(&payload[split_pos..]).await?;
                return Ok(());
            }
            stream.write_all(&payload[..2]).await?;
            stream.flush().await?;
            tokio::time::sleep(Duration::from_millis(1)).await;
            stream.write_all(&payload[2..split_pos]).await?;
            stream.flush().await?;
            tokio::time::sleep(Duration::from_millis(1)).await;
            stream.write_all(&payload[split_pos..]).await?;
            Ok(())
        }
        DesyncStrategy::OobSplit => {
            stream.write_all(&payload[..split_pos]).await?;
            stream.flush().await?;
            send_oob_byte(stream, b'a')?;
            tokio::time::sleep(Duration::from_millis(2)).await;
            stream.write_all(&payload[split_pos..]).await?;
            Ok(())
        }
        DesyncStrategy::DisorderTtl
        | DesyncStrategy::SniDisorder
        | DesyncStrategy::FakeTtlDisorder
        | DesyncStrategy::FakeTtlSplit
        | DesyncStrategy::FakeBadSeqSplit
        | DesyncStrategy::FakeBadSumSplit => {
            // Keep low-TTL Segment 1 small (<= 300 bytes, or byte 2 for large PQ ClientHellos)
            // so it always fits in a single packet, drops reliably at ISP hop, and lets Segment 2
            // arrive first before kernel TCP retransmits Segment 1 out-of-order.
            let disorder_cut = if split_pos > 300 { 2 } else { split_pos };
            let low_ttl = fake_ttl.clamp(2, 10) as u32;
            let orig_ttl = get_socket_ttl(stream).unwrap_or(64);
            let _ = set_socket_ttl(stream, low_ttl);
            stream.write_all(&payload[..disorder_cut]).await?;
            stream.flush().await?;
            tokio::time::sleep(Duration::from_millis(3)).await;
            let _ = set_socket_ttl(stream, orig_ttl);
            stream.write_all(&payload[disorder_cut..]).await?;
            Ok(())
        }
    }
}

#[cfg(unix)]
fn send_oob_byte(stream: &TcpStream, byte: u8) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    let buf = [byte];
    let rc = unsafe {
        libc::send(
            fd,
            buf.as_ptr() as *const libc::c_void,
            1,
            libc::MSG_OOB | libc::MSG_NOSIGNAL,
        )
    };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::WouldBlock {
            return Err(err);
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn send_oob_byte(_stream: &TcpStream, _byte: u8) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn get_socket_ttl(stream: &TcpStream) -> io::Result<u32> {
    use std::os::unix::io::AsRawFd;
    let is_v6 = stream.peer_addr().map(|a| a.is_ipv6()).unwrap_or(false);
    let fd = stream.as_raw_fd();
    let mut val: libc::c_int = 64;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let (level, opt) = if is_v6 {
        (libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS)
    } else {
        (libc::IPPROTO_IP, libc::IP_TTL)
    };
    let rc = unsafe {
        libc::getsockopt(
            fd,
            level,
            opt,
            &mut val as *mut libc::c_int as *mut libc::c_void,
            &mut len,
        )
    };
    if rc == 0 && val > 0 {
        Ok(val as u32)
    } else {
        Ok(64)
    }
}

#[cfg(not(unix))]
fn get_socket_ttl(_stream: &TcpStream) -> io::Result<u32> {
    Ok(64)
}

#[cfg(unix)]
fn set_socket_ttl(stream: &TcpStream, ttl: u32) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let is_v6 = stream.peer_addr().map(|a| a.is_ipv6()).unwrap_or(false);
    let fd = stream.as_raw_fd();
    let val: libc::c_int = ttl as libc::c_int;
    let (level, opt) = if is_v6 {
        (libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS)
    } else {
        (libc::IPPROTO_IP, libc::IP_TTL)
    };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            &val as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(unix))]
fn set_socket_ttl(_stream: &TcpStream, _ttl: u32) -> io::Result<()> {
    Ok(())
}

/// Outcome of sending the initial web payload over an upstream TCP stream.
/// For `Whitelist` / `Passthrough`, returns IMMEDIATELY with 0 ms extra wait.
/// For `Bypass` + `auto_hostlist`, checks first server bytes and transparently retries on DPI block.
pub struct HandshakeResult {
    pub stream: TcpStream,
    pub first_response: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
pub async fn send_initial_with_optional_retry(
    state: &Arc<AndroidSharedState>,
    protector: Option<&SocketProtectFn>,
    remote: SocketAddr,
    initial_stream: TcpStream,
    domain: Option<&str>,
    initial_payload: &[u8],
    split_offset: Option<usize>,
    is_tls: bool,
) -> io::Result<HandshakeResult> {
    let enabled = state.enabled.load(Ordering::Relaxed);
    let (auto_hostlist, fake_ttl) = {
        let cfg = state.config.read();
        (cfg.auto_hostlist, cfg.fake_ttl)
    };

    let mut decision = match (enabled, domain) {
        (true, Some(d)) => state.domains.decide(d),
        _ => DomainDecision::Passthrough,
    };

    // Fast path: Whitelist, disabled, or non-bypassed Passthrough without auto_hostlist -> 0ms overhead!
    if matches!(decision, DomainDecision::Whitelist) || !enabled {
        let mut stream = initial_stream;
        state
            .metrics
            .passthrough_count
            .fetch_add(1, Ordering::Relaxed);
        if let Some(d) = domain {
            state.push_event("whitelist", d, "Direct untouched passthrough");
        }
        stream.write_all(initial_payload).await?;
        return Ok(HandshakeResult {
            stream,
            first_response: Vec::new(),
        });
    }

    if matches!(decision, DomainDecision::Passthrough) && (!auto_hostlist || domain.is_none()) {
        let mut stream = initial_stream;
        state
            .metrics
            .passthrough_count
            .fetch_add(1, Ordering::Relaxed);
        stream.write_all(initial_payload).await?;
        return Ok(HandshakeResult {
            stream,
            first_response: Vec::new(),
        });
    }

    let mut maybe_stream = Some(initial_stream);
    let mut attempt = 0usize;
    let mut last_err: Option<io::Error> = None;

    loop {
        let mut stream = match maybe_stream.take() {
            Some(s) => s,
            None => connect_protected_tcp(remote, protector).await?,
        };

        match decision {
            DomainDecision::Bypass(strategy) => {
                if attempt == 0 {
                    if let Some(d) = domain {
                        state.domains.record_hit(d);
                        state.push_event("bypass", d, strategy.label());
                    }
                    state.metrics.bypassed_count.fetch_add(1, Ordering::Relaxed);
                }
                let split_pos = split_offset.unwrap_or_else(|| (initial_payload.len() / 2).max(2));
                send_desynced_payload(
                    &mut stream,
                    initial_payload,
                    split_pos,
                    is_tls,
                    strategy,
                    fake_ttl,
                )
                .await?;
            }
            DomainDecision::Whitelist | DomainDecision::Passthrough => {
                if attempt == 0 {
                    state
                        .metrics
                        .passthrough_count
                        .fetch_add(1, Ordering::Relaxed);
                }
                stream.write_all(initial_payload).await?;
            }
        }

        let Some(dom) = domain else {
            return Ok(HandshakeResult {
                stream,
                first_response: Vec::new(),
            });
        };
        if !auto_hostlist {
            return Ok(HandshakeResult {
                stream,
                first_response: Vec::new(),
            });
        }

        // Only wait for first response when the initial payload is actually a TLS ClientHello
        // or HTTP request (never hold up arbitrary binary/idle sockets!).
        if !is_tls && split_offset.is_none() {
            return Ok(HandshakeResult {
                stream,
                first_response: Vec::new(),
            });
        }

        let t0 = Instant::now();
        let mut first_buf = vec![0u8; 4096];
        let dpi_reason: Option<&'static str> =
            match tokio::time::timeout(HANDSHAKE_FIRST_BYTE_TIMEOUT, stream.read(&mut first_buf))
                .await
            {
                Ok(Ok(0)) => Some("fast_eof_after_hello"),
                Ok(Ok(n)) => {
                    first_buf.truncate(n);
                    if !is_tls && is_dpi_http_block_response(&first_buf) {
                        Some("http_dpi_redirect")
                    } else {
                        return Ok(HandshakeResult {
                            stream,
                            first_response: first_buf,
                        });
                    }
                }
                Ok(Err(e)) => {
                    let is_reset = matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::BrokenPipe
                    );
                    last_err = Some(e);
                    if is_reset && t0.elapsed() < Duration::from_millis(1200) {
                        Some("fast_rst_after_hello")
                    } else {
                        None
                    }
                }
                Err(_) => {
                    last_err = Some(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "DPI handshake blackhole timeout",
                    ));
                    Some("silent_blackhole_timeout")
                }
            };

        if let Some(reason) = dpi_reason {
            if let Some((key, new_strat, was_new)) = state.domains.learn_or_escalate(dom, reason) {
                if was_new {
                    state
                        .metrics
                        .auto_learned_count
                        .fetch_add(1, Ordering::Relaxed);
                }
                info!(
                    "Android Auto-Hostlist {}: {} -> {:?} ({})",
                    if was_new { "learned" } else { "escalated" },
                    key,
                    new_strat,
                    reason
                );
                state.push_event(
                    if was_new { "auto_learn" } else { "escalate" },
                    &key,
                    format!("{} -> {}", reason, new_strat.label()),
                );

                if attempt < MAX_TRANSPARENT_RETRIES {
                    attempt += 1;
                    decision = DomainDecision::Bypass(new_strat);
                    state
                        .metrics
                        .transparent_retries
                        .fetch_add(1, Ordering::Relaxed);
                    debug!(
                        "Transparently retrying {} with {} (attempt {})",
                        dom,
                        new_strat.label(),
                        attempt
                    );
                    continue;
                }
            }
        }

        return Err(last_err.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::ConnectionReset, "DPI blocked handshake")
        }));
    }
}
