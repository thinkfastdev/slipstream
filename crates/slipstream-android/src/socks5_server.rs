use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use parking_lot::RwLock;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Notify;
use tracing::{debug, info, warn};

use slipstream_core::config::BypassMode;
use slipstream_core::domain::DomainDecision;
use slipstream_core::packet::http::parse_http_host;
use slipstream_core::packet::tls::{
    find_sni_in_continuation, inspect_tls_client_hello, is_quic_initial, TlsClientHelloParse,
};

use crate::socket_desync::{connect_protected_tcp, send_initial_with_optional_retry};
use crate::state::{AndroidSharedState, SocketProtectFn};

const WEB_INSPECT_PORTS: &[u16] = &[80, 443, 8443, 2053, 2083, 2087, 2096];
const PQ_COALESCE_TIMEOUT: Duration = Duration::from_millis(80);
const MAX_INITIAL_PEEK_BYTES: usize = 4096;
const UDP_ASSOC_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

pub struct RunningSocks5Proxy {
    port: u16,
    stop_flag: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
    state: Arc<AndroidSharedState>,
}

impl RunningSocks5Proxy {
    pub async fn start(
        requested_port: u16,
        state: Arc<AndroidSharedState>,
        protector: Option<SocketProtectFn>,
    ) -> Result<Self> {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), requested_port);
        let listener = match TcpListener::bind(bind_addr).await {
            Ok(l) => l,
            Err(_) => {
                // Fallback to ephemeral loopback port if requested port is busy.
                TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?
            }
        };
        let actual_port = listener.local_addr()?.port();

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_notify = Arc::new(Notify::new());

        state.shutdown.store(false, Ordering::SeqCst);
        state.running.store(true, Ordering::SeqCst);
        state.socks_port.store(actual_port, Ordering::SeqCst);

        // Background fast DoH race so we immediately stick to the fastest working provider on this ISP.
        {
            let st = state.clone();
            tokio::spawn(async move {
                if let Some((winner, ms)) = st.dns.select_fastest_working().await {
                    info!("Sticky Fast-DoH locked onto {} ({} ms)", winner.label, ms);
                    st.push_event(
                        "dns",
                        &winner.name,
                        format!("Fastest DoH locked: {} ({} ms)", winner.label, ms),
                    );
                }
            });
        }

        {
            let stop = stop_flag.clone();
            let notify = stop_notify.clone();
            let st = state.clone();
            let prot = protector;
            tokio::spawn(async move {
                accept_loop(listener, stop, notify, st, prot).await;
            });
        }

        state.push_event(
            "system",
            "Slipstream",
            format!(
                "Local SOCKS5 DPI engine listening on 127.0.0.1:{}",
                actual_port
            ),
        );
        info!(
            "Slipstream Android SOCKS5 proxy listening on 127.0.0.1:{}",
            actual_port
        );

        Ok(Self {
            port: actual_port,
            stop_flag,
            stop_notify,
            state,
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        self.state.shutdown.store(true, Ordering::SeqCst);
        self.state.running.store(false, Ordering::SeqCst);
        self.state.socks_port.store(0, Ordering::SeqCst);
        self.stop_notify.notify_waiters();
        self.state
            .push_event("system", "Slipstream", "SOCKS5 DPI engine stopped");
        info!("Slipstream Android SOCKS5 proxy stopped");
    }
}

async fn accept_loop(
    listener: TcpListener,
    stop_flag: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
    state: Arc<AndroidSharedState>,
    protector: Option<SocketProtectFn>,
) {
    loop {
        if stop_flag.load(Ordering::Relaxed) || state.shutdown.load(Ordering::Relaxed) {
            break;
        }
        tokio::select! {
            res = listener.accept() => {
                match res {
                    Ok((stream, _peer)) => {
                        let _ = stream.set_nodelay(true);
                        let st = state.clone();
                        let prot = protector.clone();
                        let stop = stop_flag.clone();
                        tokio::spawn(async move {
                            st.active_tcp_flows.fetch_add(1, Ordering::Relaxed);
                            if let Err(e) = handle_socks5_client(stream, st.clone(), prot, stop).await {
                                debug!("SOCKS5 session ended: {}", e);
                            }
                            st.active_tcp_flows.fetch_sub(1, Ordering::Relaxed);
                        });
                    }
                    Err(e) => {
                        warn!("SOCKS5 accept error: {}", e);
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            }
            _ = stop_notify.notified() => break,
        }
    }
    state.running.store(false, Ordering::SeqCst);
    state.active_tcp_flows.store(0, Ordering::Relaxed);
}

#[derive(Debug, Clone)]
enum TargetAddr {
    Socket(SocketAddr),
    Domain(String, u16),
}

async fn handle_socks5_client(
    mut client: TcpStream,
    state: Arc<AndroidSharedState>,
    protector: Option<SocketProtectFn>,
    stop_flag: Arc<AtomicBool>,
) -> io::Result<()> {
    // 1. SOCKS5 Greeting: [VER=5, NMETHODS, METHODS...]
    let mut head = [0u8; 2];
    client.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Unsupported SOCKS version",
        ));
    }
    let nmethods = head[1] as usize;
    let mut methods = vec![0u8; nmethods];
    client.read_exact(&mut methods).await?;
    // Reply: NO AUTHENTICATION REQUIRED (0x00)
    client.write_all(&[0x05, 0x00]).await?;

    // 2. SOCKS5 Request: [VER=5, CMD, RSV=0, ATYP, DST.ADDR, DST.PORT]
    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid SOCKS5 request header",
        ));
    }
    let cmd = req[1];
    let atyp = req[3];

    let target = read_socks5_addr(&mut client, atyp).await?;

    match cmd {
        0x01 => handle_tcp_connect(client, target, state, protector).await,
        0x03 => handle_udp_associate(client, state, protector, stop_flag).await,
        _ => {
            send_socks5_reply(&mut client, 0x07, SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)).await?;
            Ok(())
        }
    }
}

async fn read_socks5_addr(stream: &mut TcpStream, atyp: u8) -> io::Result<TargetAddr> {
    match atyp {
        0x01 => {
            let mut b = [0u8; 6];
            stream.read_exact(&mut b).await?;
            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            let port = u16::from_be_bytes([b[4], b[5]]);
            Ok(TargetAddr::Socket(SocketAddr::new(IpAddr::V4(ip), port)))
        }
        0x04 => {
            let mut b = [0u8; 18];
            stream.read_exact(&mut b).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&b[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([b[16], b[17]]);
            Ok(TargetAddr::Socket(SocketAddr::new(IpAddr::V6(ip), port)))
        }
        0x03 => {
            let mut len_b = [0u8; 1];
            stream.read_exact(&mut len_b).await?;
            let len = len_b[0] as usize;
            let mut buf = vec![0u8; len + 2];
            stream.read_exact(&mut buf).await?;
            let host = String::from_utf8_lossy(&buf[..len]).to_string();
            let port = u16::from_be_bytes([buf[len], buf[len + 1]]);
            Ok(TargetAddr::Domain(host, port))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Unsupported SOCKS5 ATYP",
        )),
    }
}

async fn send_socks5_reply(stream: &mut TcpStream, rep: u8, bind: SocketAddr) -> io::Result<()> {
    match bind {
        SocketAddr::V4(v4) => {
            let mut out = [0u8; 10];
            out[0] = 0x05;
            out[1] = rep;
            out[2] = 0x00;
            out[3] = 0x01;
            out[4..8].copy_from_slice(&v4.ip().octets());
            out[8..10].copy_from_slice(&v4.port().to_be_bytes());
            stream.write_all(&out).await
        }
        SocketAddr::V6(v6) => {
            let mut out = [0u8; 22];
            out[0] = 0x05;
            out[1] = rep;
            out[2] = 0x00;
            out[3] = 0x04;
            out[4..20].copy_from_slice(&v6.ip().octets());
            out[20..22].copy_from_slice(&v6.port().to_be_bytes());
            stream.write_all(&out).await
        }
    }
}

async fn resolve_target(
    target: TargetAddr,
    state: &Arc<AndroidSharedState>,
) -> io::Result<(SocketAddr, Option<String>)> {
    match target {
        TargetAddr::Socket(addr) => Ok((addr, None)),
        TargetAddr::Domain(host, port) => {
            let ips = state.dns.resolve_host_ips(&host).await;
            if let Some(&ip) = ips.first() {
                state.record_ip_domain(ip, host.clone());
                return Ok((SocketAddr::new(ip, port), Some(host)));
            }
            let resolved = tokio::net::lookup_host((host.as_str(), port))
                .await?
                .next()
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::AddrNotAvailable, "DNS resolution returned no IP")
                })?;
            state.record_ip_domain(resolved.ip(), host.clone());
            Ok((resolved, Some(host)))
        }
    }
}

async fn handle_tcp_connect(
    mut client: TcpStream,
    target: TargetAddr,
    state: Arc<AndroidSharedState>,
    protector: Option<SocketProtectFn>,
) -> io::Result<()> {
    let (remote, target_domain) = match resolve_target(target, &state).await {
        Ok(v) => v,
        Err(e) => {
            let _ = send_socks5_reply(
                &mut client,
                0x04,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            )
            .await;
            return Err(e);
        }
    };

    let enabled = state.enabled.load(Ordering::Relaxed);
    let (doh_enabled, block_dot) = {
        let cfg = state.config.read();
        (cfg.doh_enabled, cfg.block_dot_port_853)
    };

    // Optional: block TCP/853 DoT so Android Private DNS falls back to Slipstream DoH.
    if enabled && remote.port() == 853 && block_dot {
        send_socks5_reply(
            &mut client,
            0x02,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        )
        .await?;
        return Ok(());
    }

    // Handle TCP/53 DNS via Sticky Fast-DoH (with transparent TCP fallback if DoH fails!).
    if enabled && remote.port() == 53 && doh_enabled {
        return handle_tcp_dns(client, remote, state, protector).await;
    }

    // Connect upstream BEFORE sending SOCKS5 success reply so Happy Eyeballs works natively!
    let mut upstream = match connect_protected_tcp(remote, protector.as_ref()).await {
        Ok(s) => s,
        Err(e) => {
            let rep = match e.kind() {
                io::ErrorKind::ConnectionRefused => 0x05,
                io::ErrorKind::NetworkUnreachable => 0x03,
                io::ErrorKind::HostUnreachable => 0x04,
                _ => 0x01,
            };
            let _ = send_socks5_reply(
                &mut client,
                rep,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            )
            .await;
            return Err(e);
        }
    };

    send_socks5_reply(
        &mut client,
        0x00,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
    )
    .await?;

    // Non-web ports or engine paused -> pure zero-overhead bidirectional copy!
    if !enabled || !WEB_INSPECT_PORTS.contains(&remote.port()) {
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        return Ok(());
    }

    // Read initial payload from client (wait up to 15s for idle/preconnect sockets).
    let mut first_buf = vec![0u8; MAX_INITIAL_PEEK_BYTES];
    let n = match tokio::time::timeout(Duration::from_secs(15), client.read(&mut first_buf)).await {
        Ok(Ok(0)) => return Ok(()),
        Ok(Ok(n)) => n,
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            // Idle preconnect socket that hasn't spoken yet -> just hand off to bidirectional relay.
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            return Ok(());
        }
    };
    first_buf.truncate(n);

    let mut domain = target_domain;
    let mut split_offset: Option<usize> = None;
    let mut is_tls = false;

    if remote.port() == 80 {
        if let Some(info) = parse_http_host(&first_buf) {
            split_offset = Some(info.host_offset + (info.host_len / 2).max(1));
            domain = Some(info.host);
        }
    } else if let Some(tls_res) = inspect_tls_client_hello(&first_buf) {
        is_tls = true;
        match tls_res {
            TlsClientHelloParse::Complete(info) => {
                split_offset = Some(info.sni_offset + (info.sni_len / 2).max(1));
                domain = Some(info.sni);
            }
            TlsClientHelloParse::Truncated { record_len } => {
                // Coalesce remaining bytes of Chrome Post-Quantum X25519MLKEM768 ClientHello.
                let target_len = record_len.min(MAX_INITIAL_PEEK_BYTES);
                let deadline = Instant::now() + PQ_COALESCE_TIMEOUT;
                let mut tmp = vec![0u8; 2048];
                while first_buf.len() < target_len {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    match tokio::time::timeout(rem, client.read(&mut tmp)).await {
                        Ok(Ok(0)) | Err(_) => break,
                        Ok(Ok(m)) => first_buf.extend_from_slice(&tmp[..m]),
                        Ok(Err(_)) => break,
                    }
                }
                if let Some(TlsClientHelloParse::Complete(info)) =
                    inspect_tls_client_hello(&first_buf)
                {
                    split_offset = Some(info.sni_offset + (info.sni_len / 2).max(1));
                    domain = Some(info.sni);
                } else if let Some(info) = find_sni_in_continuation(&first_buf) {
                    split_offset = Some(info.sni_offset + (info.sni_len / 2).max(1));
                    domain = Some(info.sni);
                }
            }
        }
    }

    if domain.is_none() {
        domain = state.lookup_ip_domain(remote.ip());
    } else if let Some(ref d) = domain {
        state.record_ip_domain(remote.ip(), d.clone());
    }

    let handshake = send_initial_with_optional_retry(
        &state,
        protector.as_ref(),
        remote,
        upstream,
        domain.as_deref(),
        &first_buf,
        split_offset,
        is_tls,
    )
    .await?;

    let mut upstream = handshake.stream;
    if !handshake.first_response.is_empty() {
        client.write_all(&handshake.first_response).await?;
    }

    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

/// Handle RFC 1035 TCP/53 DNS queries via Sticky Fast-DoH, with transparent fallback to real TCP/53.
async fn handle_tcp_dns(
    mut client: TcpStream,
    remote: SocketAddr,
    state: Arc<AndroidSharedState>,
    protector: Option<SocketProtectFn>,
) -> io::Result<()> {
    send_socks5_reply(
        &mut client,
        0x00,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
    )
    .await?;

    let mut len_buf = [0u8; 2];
    if tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut len_buf))
        .await
        .ok()
        .and_then(|r| r.ok())
        .is_none()
    {
        return Ok(());
    }
    let msg_len = u16::from_be_bytes(len_buf) as usize;
    if msg_len < 12 || msg_len > 4096 {
        return Ok(());
    }
    let mut query = vec![0u8; msg_len];
    client.read_exact(&mut query).await?;

    if state.dns.should_intercept(&query) {
        if let Some((reply, dom, ips, from_cache)) = state.dns.resolve_wire(&query).await {
            if from_cache {
                state.metrics.dns_cache_hits.fetch_add(1, Ordering::Relaxed);
            } else {
                state.metrics.dns_doh_count.fetch_add(1, Ordering::Relaxed);
            }
            if let Some(d) = dom {
                for ip in ips {
                    state.record_ip_domain(ip, d.clone());
                }
            }
            let rlen = (reply.len() as u16).to_be_bytes();
            client.write_all(&rlen).await?;
            client.write_all(&reply).await?;
            return Ok(());
        }
    }

    // Direct TCP/53 fallback so DNS never blackholes even if DoH fails.
    let mut upstream = connect_protected_tcp(remote, protector.as_ref()).await?;
    upstream.write_all(&len_buf).await?;
    upstream.write_all(&query).await?;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

/// RFC 1928 SOCKS5 `UDP ASSOCIATE` handler paired with `hev-socks5-tunnel` (`udp: 'udp'`).
/// - Intercepts UDP/53 DNS via Sticky Fast-DoH (with direct protected UDP/53 fallback!).
/// - Selectively drops UDP/443 QUIC Initial for bypassed domains (never drops whitelisted Google/YouTube!).
/// - Full-cone protected UDP relay for all other UDP (games, WhatsApp/Discord voice, WebRTC).
async fn handle_udp_associate(
    mut ctrl_tcp: TcpStream,
    state: Arc<AndroidSharedState>,
    protector: Option<SocketProtectFn>,
    stop_flag: Arc<AtomicBool>,
) -> io::Result<()> {
    let client_udp = Arc::new(
        UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?,
    );
    let local_bind = client_udp.local_addr()?;
    send_socks5_reply(&mut ctrl_tcp, 0x00, local_bind).await?;

    let client_peer: Arc<RwLock<Option<SocketAddr>>> = Arc::new(RwLock::new(None));
    let out_v4: Arc<RwLock<Option<Arc<UdpSocket>>>> = Arc::new(RwLock::new(None));
    let out_v6: Arc<RwLock<Option<Arc<UdpSocket>>>> = Arc::new(RwLock::new(None));
    let assoc_closed = Arc::new(AtomicBool::new(false));
    let assoc_notify = Arc::new(Notify::new());

    let mut udp_buf = vec![0u8; 65535];
    let mut ctrl_buf = [0u8; 16];

    loop {
        if stop_flag.load(Ordering::Relaxed) || state.shutdown.load(Ordering::Relaxed) {
            break;
        }

        tokio::select! {
            // Per RFC 1928, UDP association ends as soon as the controlling TCP socket closes.
            ctrl_res = ctrl_tcp.read(&mut ctrl_buf) => {
                match ctrl_res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            recv_res = client_udp.recv_from(&mut udp_buf) => {
                let (n, src_addr) = match recv_res {
                    Ok(v) => v,
                    Err(_) => break,
                };
                *client_peer.write() = Some(src_addr);

                let Some((dst_target, payload_offset)) = parse_socks5_udp_header(&udp_buf[..n]) else {
                    continue;
                };
                let payload = udp_buf[payload_offset..n].to_vec();

                let dst_addr = match resolve_target(dst_target, &state).await {
                    Ok((addr, _)) => addr,
                    Err(_) => continue,
                };

                let enabled = state.enabled.load(Ordering::Relaxed);

                // 1. Plaintext UDP/53 DNS -> Sticky Fast-DoH with automatic protected UDP/53 fallback!
                if dst_addr.port() == 53 && enabled {
                    let doh_on = state.config.read().doh_enabled;
                    if doh_on && state.dns.should_intercept(&payload) {
                        let st = state.clone();
                        let c_udp = client_udp.clone();
                        let c_peer = src_addr;
                        let out_v4_c = out_v4.clone();
                        let out_v6_c = out_v6.clone();
                        let peer_lock = client_peer.clone();
                        let prot = protector.clone();
                        let closed = assoc_closed.clone();
                        let notify = assoc_notify.clone();
                        tokio::spawn(async move {
                            if let Some((reply_dns, dom, ips, from_cache)) =
                                st.dns.resolve_wire(&payload).await
                            {
                                if from_cache {
                                    st.metrics.dns_cache_hits.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    st.metrics.dns_doh_count.fetch_add(1, Ordering::Relaxed);
                                }
                                if let Some(d) = dom {
                                    for ip in ips {
                                        st.record_ip_domain(ip, d.clone());
                                    }
                                }
                                let pkt = encode_socks5_udp_packet(dst_addr, &reply_dns);
                                let _ = c_udp.send_to(&pkt, c_peer).await;
                            } else {
                                // Fallback: forward directly to real upstream DNS (never blackhole!).
                                if let Some(sock) = ensure_outbound_udp(
                                    dst_addr.is_ipv6(),
                                    &out_v4_c,
                                    &out_v6_c,
                                    &c_udp,
                                    &peer_lock,
                                    prot.as_ref(),
                                    &closed,
                                    &notify,
                                ) {
                                    let _ = sock.send_to(&payload, dst_addr).await;
                                }
                            }
                        });
                        continue;
                    }
                }

                // 2. Selective QUIC Initial Drop (UDP/443): never drops whitelisted sites like Google/YouTube!
                if dst_addr.port() == 443 && enabled {
                    let (quic_drop, mode) = {
                        let cfg = state.config.read();
                        (cfg.selective_quic_drop, cfg.bypass_mode)
                    };
                    if quic_drop && is_quic_initial(&payload) {
                        let known_domain = state.lookup_ip_domain(dst_addr.ip());
                        let should_drop = match (mode, known_domain.as_deref()) {
                            (_, Some(d)) => matches!(state.domains.decide(d), DomainDecision::Bypass(_)),
                            (BypassMode::Universal, None) => true,
                            (BypassMode::Selective, None) => false,
                        };
                        if should_drop {
                            state.metrics.quic_dropped_count.fetch_add(1, Ordering::Relaxed);
                            debug!("Dropped QUIC Initial for {} ({:?})", dst_addr, known_domain);
                            continue;
                        }
                    }
                }

                // 3. All other UDP -> full-cone protected outbound UDP relay.
                if let Some(sock) = ensure_outbound_udp(
                    dst_addr.is_ipv6(),
                    &out_v4,
                    &out_v6,
                    &client_udp,
                    &client_peer,
                    protector.as_ref(),
                    &assoc_closed,
                    &assoc_notify,
                ) {
                    let _ = sock.send_to(&payload, dst_addr).await;
                }
            }
            _ = tokio::time::sleep(UDP_ASSOC_IDLE_TIMEOUT) => {
                break;
            }
        }
    }

    assoc_closed.store(true, Ordering::SeqCst);
    assoc_notify.notify_waiters();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn ensure_outbound_udp(
    is_v6: bool,
    out_v4: &Arc<RwLock<Option<Arc<UdpSocket>>>>,
    out_v6: &Arc<RwLock<Option<Arc<UdpSocket>>>>,
    client_udp: &Arc<UdpSocket>,
    client_peer: &Arc<RwLock<Option<SocketAddr>>>,
    protector: Option<&SocketProtectFn>,
    assoc_closed: &Arc<AtomicBool>,
    assoc_notify: &Arc<Notify>,
) -> Option<Arc<UdpSocket>> {
    let slot = if is_v6 { out_v6 } else { out_v4 };
    if let Some(existing) = slot.read().as_ref() {
        return Some(existing.clone());
    }
    let sock = match create_protected_udp_socket(is_v6, protector) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            debug!("Failed to create protected UDP socket (v6={}): {}", is_v6, e);
            return None;
        }
    };
    *slot.write() = Some(sock.clone());

    let rx_sock = sock.clone();
    let c_udp = client_udp.clone();
    let c_peer = client_peer.clone();
    let closed = assoc_closed.clone();
    let notify = assoc_notify.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            if closed.load(Ordering::Relaxed) {
                break;
            }
            tokio::select! {
                res = rx_sock.recv_from(&mut buf) => {
                    match res {
                        Ok((n, peer)) => {
                            let dest_opt = *c_peer.read();
                            if let Some(dest) = dest_opt {
                                let pkt = encode_socks5_udp_packet(peer, &buf[..n]);
                                let _ = c_udp.send_to(&pkt, dest).await;
                            }
                        }
                        Err(_) => break,
                    }
                }
                _ = notify.notified() => break,
            }
        }
    });

    Some(sock)
}

fn create_protected_udp_socket(
    is_v6: bool,
    protector: Option<&SocketProtectFn>,
) -> io::Result<UdpSocket> {
    let (domain, bind_addr) = if is_v6 {
        (
            Domain::IPV6,
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        )
    } else {
        (
            Domain::IPV4,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        )
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;

    #[cfg(unix)]
    if let Some(protect) = protector {
        use std::os::unix::io::AsRawFd;
        if !protect(sock.as_raw_fd()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "VpnService.protect(udp_fd) returned false",
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = protector;

    sock.bind(&bind_addr.into())?;
    let std_udp: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_udp)
}

fn parse_socks5_udp_header(pkt: &[u8]) -> Option<(TargetAddr, usize)> {
    if pkt.len() < 4 || pkt[2] != 0x00 {
        return None;
    }
    match pkt[3] {
        0x01 => {
            if pkt.len() < 10 {
                return None;
            }
            let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
            let port = u16::from_be_bytes([pkt[8], pkt[9]]);
            Some((TargetAddr::Socket(SocketAddr::new(IpAddr::V4(ip), port)), 10))
        }
        0x04 => {
            if pkt.len() < 22 {
                return None;
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&pkt[4..20]);
            let ip = Ipv6Addr::from(b);
            let port = u16::from_be_bytes([pkt[20], pkt[21]]);
            Some((TargetAddr::Socket(SocketAddr::new(IpAddr::V6(ip), port)), 22))
        }
        0x03 => {
            if pkt.len() < 5 {
                return None;
            }
            let dlen = pkt[4] as usize;
            if pkt.len() < 5 + dlen + 2 {
                return None;
            }
            let host = String::from_utf8_lossy(&pkt[5..5 + dlen]).to_string();
            let port = u16::from_be_bytes([pkt[5 + dlen], pkt[6 + dlen]]);
            Some((TargetAddr::Domain(host, port), 7 + dlen))
        }
        _ => None,
    }
}

fn encode_socks5_udp_packet(peer: SocketAddr, payload: &[u8]) -> Vec<u8> {
    match peer {
        SocketAddr::V4(v4) => {
            let mut out = Vec::with_capacity(10 + payload.len());
            out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
            out.extend_from_slice(payload);
            out
        }
        SocketAddr::V6(v6) => {
            let mut out = Vec::with_capacity(22 + payload.len());
            out.extend_from_slice(&[0x00, 0x00, 0x00, 0x04]);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
            out.extend_from_slice(payload);
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socks5_udp_header_roundtrip_v4_and_v6() {
        let addr4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(94, 140, 14, 14)), 53);
        let enc4 = encode_socks5_udp_packet(addr4, b"hello-dns");
        let (target4, off4) = parse_socks5_udp_header(&enc4).expect("parse v4");
        assert_eq!(&enc4[off4..], b"hello-dns");
        match target4 {
            TargetAddr::Socket(s) => assert_eq!(s, addr4),
            _ => panic!("expected socket addr"),
        }

        let addr6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443);
        let enc6 = encode_socks5_udp_packet(addr6, b"quic");
        let (target6, off6) = parse_socks5_udp_header(&enc6).expect("parse v6");
        assert_eq!(&enc6[off6..], b"quic");
        match target6 {
            TargetAddr::Socket(s) => assert_eq!(s, addr6),
            _ => panic!("expected v6 socket addr"),
        }
    }

    #[tokio::test]
    async fn socks5_tcp_connect_and_udp_associate_end_to_end() {
        let dir = std::env::temp_dir().join("slipstream_socks5_e2e_test");
        let _ = std::fs::remove_dir_all(&dir);
        let state = AndroidSharedState::new(dir.clone()).expect("state");

        // 1. Start a local TCP echo server simulating an upstream website.
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = echo_listener.accept().await {
                let mut buf = [0u8; 256];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });

        // 2. Start Slipstream SOCKS5 proxy on ephemeral port.
        let proxy = RunningSocks5Proxy::start(0, state.clone(), None)
            .await
            .expect("start proxy");
        let proxy_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), proxy.port());

        // 3. Connect as a SOCKS5 client and tunnel through to echo_addr!
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut greeting_rep = [0u8; 2];
        client.read_exact(&mut greeting_rep).await.unwrap();
        assert_eq!(greeting_rep, [0x05, 0x00]);

        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        match echo_addr.ip() {
            IpAddr::V4(v4) => req.extend_from_slice(&v4.octets()),
            _ => unreachable!(),
        }
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        client.write_all(&req).await.unwrap();

        let mut rep = [0u8; 10];
        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);

        client.write_all(b"ping-slipstream").await.unwrap();
        let mut echoed = [0u8; 15];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"ping-slipstream");

        // 4. Test UDP ASSOCIATE end-to-end with a local UDP echo peer!
        let udp_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_peer_addr = udp_peer.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = [0u8; 128];
            if let Ok((n, from)) = udp_peer.recv_from(&mut b).await {
                let _ = udp_peer.send_to(&b[..n], from).await;
            }
        });

        let mut ctrl = TcpStream::connect(proxy_addr).await.unwrap();
        ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut g = [0u8; 2];
        ctrl.read_exact(&mut g).await.unwrap();
        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut urep = [0u8; 10];
        ctrl.read_exact(&mut urep).await.unwrap();
        assert_eq!(urep[1], 0x00);
        let relay_port = u16::from_be_bytes([urep[8], urep[9]]);
        let relay_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), relay_port);

        let local_u = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pkt = encode_socks5_udp_packet(udp_peer_addr, b"udp-ok");
        local_u.send_to(&pkt, relay_addr).await.unwrap();
        let mut rbuf = [0u8; 128];
        let (rn, _) = tokio::time::timeout(Duration::from_secs(2), local_u.recv_from(&mut rbuf))
            .await
            .expect("udp reply timeout")
            .unwrap();
        let (_, roff) = parse_socks5_udp_header(&rbuf[..rn]).unwrap();
        assert_eq!(&rbuf[roff..rn], b"udp-ok");

        proxy.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
