use crate::config::DesyncStrategy;
use crate::packet::tls::build_fake_client_hello;
use crate::packet::{finalize_packet, IpVersion, ParsedPacket, TCP_PSH};

/// A single transformed packet ready to inject via WinDivert.
#[derive(Debug, Clone)]
pub struct OutgoingPacket {
    pub data: Vec<u8>,
    #[allow(dead_code)]
    pub preserve_tcp_checksum: bool,
}

/// Compute a safe fake-packet TTL from observed server hop distance.
/// Returns `None` if the server is too close (<= 4 hops, e.g. local CDN/bank) so a fake packet
/// is never allowed to reach the real destination server and break the TLS handshake.
pub fn compute_safe_fake_ttl(
    observed_hops: Option<u8>,
    fallback_ttl: u8,
    auto_ttl_enabled: bool,
) -> Option<u8> {
    if !auto_ttl_enabled {
        return Some(fallback_ttl.clamp(2, 16));
    }
    match observed_hops {
        Some(hops) if hops <= 4 => None, // Too close! Fall back to pure split/disorder with zero risk.
        Some(hops) => Some(hops.saturating_sub(3).clamp(3, 7)),
        None => Some(fallback_ttl.clamp(2, 16)),
    }
}

/// Estimate hop count to the remote server from an inbound IP packet's TTL/HopLimit.
pub fn estimate_hops_from_inbound_ttl(ttl: u8) -> u8 {
    let initial: u8 = if ttl <= 64 {
        64
    } else if ttl <= 128 {
        128
    } else {
        255
    };
    initial.saturating_sub(ttl)
}

/// Apply the requested desync strategy to an outbound TCP packet carrying a TLS ClientHello
/// (including continuation segments of Post-Quantum ClientHellos) or HTTP request.
///
/// INVARIANT: Total real TCP stream payload length across the real segments ALWAYS equals
/// `parsed.payload_len` so OS TCP sequence/ACK tracking is never desynchronized.
pub fn apply_desync(
    raw: &[u8],
    parsed: &ParsedPacket,
    split_offset: usize,
    strategy: DesyncStrategy,
    fake_ttl: u8,
    observed_hops: Option<u8>,
    auto_ttl_enabled: bool,
) -> Vec<OutgoingPacket> {
    let payload = parsed.payload(raw);
    if payload.len() < 4 {
        return vec![OutgoingPacket {
            data: raw.to_vec(),
            preserve_tcp_checksum: false,
        }];
    }

    let split_pos = split_offset.clamp(1, payload.len() - 1);

    match strategy {
        DesyncStrategy::SniSplit => {
            let (p1, p2) = build_two_segments(raw, parsed, split_pos);
            vec![
                OutgoingPacket {
                    data: p1,
                    preserve_tcp_checksum: false,
                },
                OutgoingPacket {
                    data: p2,
                    preserve_tcp_checksum: false,
                },
            ]
        }
        DesyncStrategy::SniDisorder => {
            let (p1, p2) = build_two_segments(raw, parsed, split_pos);
            vec![
                OutgoingPacket {
                    data: p2,
                    preserve_tcp_checksum: false,
                },
                OutgoingPacket {
                    data: p1,
                    preserve_tcp_checksum: false,
                },
            ]
        }
        DesyncStrategy::MultiSplit => {
            if split_pos <= 2 || payload.len() < 6 {
                let (p1, p2) = build_two_segments(raw, parsed, split_pos);
                return vec![
                    OutgoingPacket {
                        data: p1,
                        preserve_tcp_checksum: false,
                    },
                    OutgoingPacket {
                        data: p2,
                        preserve_tcp_checksum: false,
                    },
                ];
            }
            let s1 = build_segment(raw, parsed, &payload[..2], 0, 0, false, None, false);
            let s2 = build_segment(raw, parsed, &payload[2..split_pos], 2, 1, false, None, false);
            let s3 = build_segment(
                raw,
                parsed,
                &payload[split_pos..],
                split_pos as u32,
                2,
                true,
                None,
                false,
            );
            vec![
                OutgoingPacket {
                    data: s1,
                    preserve_tcp_checksum: false,
                },
                OutgoingPacket {
                    data: s2,
                    preserve_tcp_checksum: false,
                },
                OutgoingPacket {
                    data: s3,
                    preserve_tcp_checksum: false,
                },
            ]
        }
        DesyncStrategy::FakeTtlDisorder => {
            // Safe Auto-TTL fake packet + out-of-order split real ClientHello.
            // If server is nearby (<= 4 hops), omits fake packet automatically so it can never break local servers.
            let (p1, p2) = build_two_segments_with_id_offset(raw, parsed, split_pos, 1);
            if let Some(ttl) = compute_safe_fake_ttl(observed_hops, fake_ttl, auto_ttl_enabled) {
                let fake_payload = build_fake_client_hello("www.google.com");
                let fake = build_segment(raw, parsed, &fake_payload, 0, 0, true, Some(ttl), false);
                vec![
                    OutgoingPacket {
                        data: fake,
                        preserve_tcp_checksum: false,
                    },
                    OutgoingPacket {
                        data: p2,
                        preserve_tcp_checksum: false,
                    },
                    OutgoingPacket {
                        data: p1,
                        preserve_tcp_checksum: false,
                    },
                ]
            } else {
                vec![
                    OutgoingPacket {
                        data: p2,
                        preserve_tcp_checksum: false,
                    },
                    OutgoingPacket {
                        data: p1,
                        preserve_tcp_checksum: false,
                    },
                ]
            }
        }
        DesyncStrategy::FakeBadSeqSplit => {
            let fake_payload = build_fake_client_hello("www.google.com");
            let fake = build_segment(
                raw,
                parsed,
                &fake_payload,
                0u32.wrapping_sub(65536),
                0,
                true,
                None,
                false,
            );
            let (p1, p2) = build_two_segments_with_id_offset(raw, parsed, split_pos, 1);
            vec![
                OutgoingPacket {
                    data: fake,
                    preserve_tcp_checksum: false,
                },
                OutgoingPacket {
                    data: p1,
                    preserve_tcp_checksum: false,
                },
                OutgoingPacket {
                    data: p2,
                    preserve_tcp_checksum: false,
                },
            ]
        }
        DesyncStrategy::FakeBadSumSplit => {
            let fake_payload = build_fake_client_hello("www.google.com");
            let fake = build_segment(raw, parsed, &fake_payload, 0, 0, true, None, true);
            let (p1, p2) = build_two_segments_with_id_offset(raw, parsed, split_pos, 1);
            vec![
                OutgoingPacket {
                    data: fake,
                    preserve_tcp_checksum: true,
                },
                OutgoingPacket {
                    data: p1,
                    preserve_tcp_checksum: false,
                },
                OutgoingPacket {
                    data: p2,
                    preserve_tcp_checksum: false,
                },
            ]
        }
        DesyncStrategy::FakeTtlSplit => {
            let (p1, p2) = build_two_segments_with_id_offset(raw, parsed, split_pos, 1);
            if let Some(ttl) = compute_safe_fake_ttl(observed_hops, fake_ttl, auto_ttl_enabled) {
                let fake_payload = build_fake_client_hello("www.google.com");
                let fake = build_segment(raw, parsed, &fake_payload, 0, 0, true, Some(ttl), false);
                vec![
                    OutgoingPacket {
                        data: fake,
                        preserve_tcp_checksum: false,
                    },
                    OutgoingPacket {
                        data: p1,
                        preserve_tcp_checksum: false,
                    },
                    OutgoingPacket {
                        data: p2,
                        preserve_tcp_checksum: false,
                    },
                ]
            } else {
                vec![
                    OutgoingPacket {
                        data: p1,
                        preserve_tcp_checksum: false,
                    },
                    OutgoingPacket {
                        data: p2,
                        preserve_tcp_checksum: false,
                    },
                ]
            }
        }
    }
}

fn build_two_segments(raw: &[u8], parsed: &ParsedPacket, split_pos: usize) -> (Vec<u8>, Vec<u8>) {
    build_two_segments_with_id_offset(raw, parsed, split_pos, 0)
}

fn build_two_segments_with_id_offset(
    raw: &[u8],
    parsed: &ParsedPacket,
    split_pos: usize,
    id_base: u16,
) -> (Vec<u8>, Vec<u8>) {
    let payload = parsed.payload(raw);
    let p1 = build_segment(
        raw,
        parsed,
        &payload[..split_pos],
        0,
        id_base,
        false,
        None,
        false,
    );
    let p2 = build_segment(
        raw,
        parsed,
        &payload[split_pos..],
        split_pos as u32,
        id_base.wrapping_add(1),
        true,
        None,
        false,
    );
    (p1, p2)
}

#[allow(clippy::too_many_arguments)]
fn build_segment(
    raw: &[u8],
    parsed: &ParsedPacket,
    seg_payload: &[u8],
    seq_delta: u32,
    ip_id_delta: u16,
    keep_psh: bool,
    ttl_override: Option<u8>,
    corrupt_tcp_checksum: bool,
) -> Vec<u8> {
    let hdr_len = parsed.payload_offset;
    let mut pkt = Vec::with_capacity(hdr_len + seg_payload.len());
    pkt.extend_from_slice(&raw[..hdr_len]);
    pkt.extend_from_slice(seg_payload);

    match parsed.ip_version {
        IpVersion::V4 => {
            let orig_id = u16::from_be_bytes([pkt[4], pkt[5]]);
            pkt[4..6].copy_from_slice(&orig_id.wrapping_add(ip_id_delta).to_be_bytes());
            if let Some(ttl) = ttl_override {
                pkt[8] = ttl;
            }
        }
        IpVersion::V6 => {
            if let Some(ttl) = ttl_override {
                pkt[7] = ttl;
            }
        }
    }

    let tcp_off = parsed.transport_offset;
    let new_seq = parsed.tcp_seq.wrapping_add(seq_delta);
    pkt[tcp_off + 4..tcp_off + 8].copy_from_slice(&new_seq.to_be_bytes());
    if !keep_psh {
        pkt[tcp_off + 13] &= !TCP_PSH;
    }

    finalize_packet(&mut pkt, corrupt_tcp_checksum);
    pkt
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::tls::{build_fake_client_hello, parse_tls_client_hello};
    use crate::packet::{IPPROTO_TCP, TCP_ACK, TCP_PSH};

    fn make_tls_tcp_packet(sni: &str) -> Vec<u8> {
        let ch = build_fake_client_hello(sni);
        let total = 40 + ch.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[4..6].copy_from_slice(&100u16.to_be_bytes());
        p[8] = 128;
        p[9] = IPPROTO_TCP;
        p[12..16].copy_from_slice(&[192, 168, 1, 5]);
        p[16..20].copy_from_slice(&[162, 159, 135, 232]);
        p[20..22].copy_from_slice(&50000u16.to_be_bytes());
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        p[24..28].copy_from_slice(&100_000u32.to_be_bytes());
        p[28..32].copy_from_slice(&20_000u32.to_be_bytes());
        p[32] = 0x50;
        p[33] = TCP_ACK | TCP_PSH;
        p[34..36].copy_from_slice(&64240u16.to_be_bytes());
        p[40..].copy_from_slice(&ch);
        finalize_packet(&mut p, false);
        p
    }

    #[test]
    fn auto_ttl_protects_nearby_servers_and_calibrates_distant_ones() {
        assert_eq!(estimate_hops_from_inbound_ttl(60), 4);
        assert_eq!(estimate_hops_from_inbound_ttl(53), 11);
        assert_eq!(estimate_hops_from_inbound_ttl(118), 10);

        // Nearby server (4 hops) -> omits fake packet so it never reaches real server!
        assert_eq!(compute_safe_fake_ttl(Some(4), 5, true), None);
        // Distant server (11 hops) -> safe TTL = 7 (dies well before server)
        assert_eq!(compute_safe_fake_ttl(Some(11), 5, true), Some(7));
        // Medium server (7 hops) -> safe TTL = 4
        assert_eq!(compute_safe_fake_ttl(Some(7), 5, true), Some(4));
    }

    #[test]
    fn sni_split_preserves_exact_tcp_stream_and_splits_sni() {
        let raw = make_tls_tcp_packet("discord.com");
        let parsed = ParsedPacket::parse(&raw).unwrap();
        let tls = parse_tls_client_hello(parsed.payload(&raw)).unwrap();
        let split_pos = tls.sni_offset + tls.sni_len / 2;

        let out = apply_desync(&raw, &parsed, split_pos, DesyncStrategy::SniSplit, 5, None, true);
        assert_eq!(out.len(), 2);

        let p1 = ParsedPacket::parse(&out[0].data).unwrap();
        let p2 = ParsedPacket::parse(&out[1].data).unwrap();

        assert_eq!(p1.tcp_seq, 100_000);
        assert_eq!(p2.tcp_seq, 100_000 + p1.payload_len as u32);
        assert_eq!(p1.payload_len + p2.payload_len, parsed.payload_len);

        assert!(!p1.payload(&out[0].data).windows(11).any(|w| w == b"discord.com"));
        assert!(!p2.payload(&out[1].data).windows(11).any(|w| w == b"discord.com"));

        let mut reassembled = Vec::new();
        reassembled.extend_from_slice(p1.payload(&out[0].data));
        reassembled.extend_from_slice(p2.payload(&out[1].data));
        assert_eq!(reassembled.as_slice(), parsed.payload(&raw));
    }

    #[test]
    fn disorder_sends_second_segment_first() {
        let raw = make_tls_tcp_packet("discord.com");
        let parsed = ParsedPacket::parse(&raw).unwrap();
        let tls = parse_tls_client_hello(parsed.payload(&raw)).unwrap();
        let split_pos = tls.sni_offset + tls.sni_len / 2;

        let out = apply_desync(&raw, &parsed, split_pos, DesyncStrategy::SniDisorder, 5, None, true);
        assert_eq!(out.len(), 2);
        let first_sent = ParsedPacket::parse(&out[0].data).unwrap();
        let second_sent = ParsedPacket::parse(&out[1].data).unwrap();
        assert_eq!(first_sent.tcp_seq, 100_000 + split_pos as u32);
        assert_eq!(second_sent.tcp_seq, 100_000);
    }

    #[test]
    fn fake_ttl_disorder_omits_fake_on_nearby_server() {
        let raw = make_tls_tcp_packet("discord.com");
        let parsed = ParsedPacket::parse(&raw).unwrap();
        let tls = parse_tls_client_hello(parsed.payload(&raw)).unwrap();
        let split_pos = tls.sni_offset + tls.sni_len / 2;

        // 3 hops away -> only 2 disorder segments, no fake packet!
        let near = apply_desync(
            &raw,
            &parsed,
            split_pos,
            DesyncStrategy::FakeTtlDisorder,
            5,
            Some(3),
            true,
        );
        assert_eq!(near.len(), 2);

        // 10 hops away -> fake packet (TTL=7) + 2 disorder segments!
        let far = apply_desync(
            &raw,
            &parsed,
            split_pos,
            DesyncStrategy::FakeTtlDisorder,
            5,
            Some(10),
            true,
        );
        assert_eq!(far.len(), 3);
        assert_eq!(far[0].data[8], 7);
    }

    #[test]
    fn multi_split_reassembles_identically() {
        let raw = make_tls_tcp_packet("gateway.discord.gg");
        let parsed = ParsedPacket::parse(&raw).unwrap();
        let tls = parse_tls_client_hello(parsed.payload(&raw)).unwrap();
        let split_pos = tls.sni_offset + tls.sni_len / 2;

        let out = apply_desync(&raw, &parsed, split_pos, DesyncStrategy::MultiSplit, 5, None, true);
        assert_eq!(out.len(), 3);
        let mut reassembled = Vec::new();
        for seg in &out {
            let p = ParsedPacket::parse(&seg.data).unwrap();
            reassembled.extend_from_slice(p.payload(&seg.data));
        }
        assert_eq!(reassembled.as_slice(), parsed.payload(&raw));
    }

    #[test]
    fn fake_bad_seq_shifts_fake_packet_out_of_window() {
        let raw = make_tls_tcp_packet("discord.com");
        let parsed = ParsedPacket::parse(&raw).unwrap();
        let tls = parse_tls_client_hello(parsed.payload(&raw)).unwrap();
        let split_pos = tls.sni_offset + tls.sni_len / 2;

        let out = apply_desync(
            &raw,
            &parsed,
            split_pos,
            DesyncStrategy::FakeBadSeqSplit,
            5,
            None,
            true,
        );
        assert_eq!(out.len(), 3);
        let fake = ParsedPacket::parse(&out[0].data).unwrap();
        let real1 = ParsedPacket::parse(&out[1].data).unwrap();
        assert_eq!(fake.tcp_seq, 100_000u32.wrapping_sub(65536));
        assert_eq!(real1.tcp_seq, 100_000);
    }

    #[test]
    fn fake_badsum_marks_preserve_tcp_checksum() {
        let raw = make_tls_tcp_packet("discord.com");
        let parsed = ParsedPacket::parse(&raw).unwrap();
        let tls = parse_tls_client_hello(parsed.payload(&raw)).unwrap();
        let split_pos = tls.sni_offset + tls.sni_len / 2;

        let out = apply_desync(
            &raw,
            &parsed,
            split_pos,
            DesyncStrategy::FakeBadSumSplit,
            5,
            None,
            true,
        );
        assert_eq!(out.len(), 3);
        assert!(out[0].preserve_tcp_checksum);
        assert!(!out[1].preserve_tcp_checksum);
        assert!(!out[2].preserve_tcp_checksum);
    }
}
