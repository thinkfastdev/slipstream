/// Extracted TLS ClientHello SNI metadata with exact byte offsets inside the TCP payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsClientHelloInfo {
    pub sni: String,
    /// Byte offset where the SNI hostname ASCII bytes begin inside the TCP payload.
    pub sni_offset: usize,
    /// Byte length of the SNI hostname.
    pub sni_len: usize,
    /// Total length of the first TLS record (`5 + record_body_len`).
    pub record_len: usize,
}

/// Result of inspecting the start of a TLS record on TCP port 443/8443.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsClientHelloParse {
    /// Complete ClientHello (or at least the SNI extension) fits inside this TCP segment.
    Complete(TlsClientHelloInfo),
    /// Valid ClientHello header detected, but SNI was pushed into a subsequent TCP segment
    /// (common in Chrome/Edge/Electron with Post-Quantum X25519MLKEM768 key shares > 1460 bytes).
    Truncated { record_len: usize },
}

/// Inspect a TCP payload for a TLS 1.0–1.3 ClientHello, handling both single-segment and
/// multi-segment (Post-Quantum KeyShare) ClientHello packets.
pub fn inspect_tls_client_hello(payload: &[u8]) -> Option<TlsClientHelloParse> {
    if payload.len() < 43 {
        return None;
    }
    if payload[0] != 0x16 || payload[1] != 0x03 || payload[2] > 0x04 {
        return None;
    }
    let rec_body_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    let record_len = 5 + rec_body_len;

    // Handshake type 0x01 = ClientHello
    if payload[5] != 0x01 {
        return None;
    }
    let hs_len =
        ((payload[6] as usize) << 16) | ((payload[7] as usize) << 8) | (payload[8] as usize);
    let end = (9 + hs_len).min(payload.len());

    let mut pos = 9 + 2 + 32;
    if pos >= end {
        return (record_len > payload.len()).then_some(TlsClientHelloParse::Truncated { record_len });
    }

    let session_id_len = payload[pos] as usize;
    pos += 1 + session_id_len;
    if pos + 2 > end {
        return (record_len > payload.len()).then_some(TlsClientHelloParse::Truncated { record_len });
    }

    let cipher_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2 + cipher_len;
    if pos + 1 > end {
        return (record_len > payload.len()).then_some(TlsClientHelloParse::Truncated { record_len });
    }

    let comp_len = payload[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > end {
        return (record_len > payload.len()).then_some(TlsClientHelloParse::Truncated { record_len });
    }

    let ext_total_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total_len).min(end);

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let ext_len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            // Extension overflows into next TCP segment (e.g. PQ KeyShare).
            return Some(TlsClientHelloParse::Truncated { record_len });
        }
        if ext_type == 0x0000 {
            if let Some((sni, sni_offset, sni_len)) = parse_sni_extension_body(payload, pos, ext_len)
            {
                return Some(TlsClientHelloParse::Complete(TlsClientHelloInfo {
                    sni,
                    sni_offset,
                    sni_len,
                    record_len,
                }));
            }
        }
        pos += ext_len;
    }

    if record_len > payload.len() || (9 + hs_len) > payload.len() {
        Some(TlsClientHelloParse::Truncated { record_len })
    } else {
        None
    }
}

/// Convenience wrapper for complete single-segment ClientHello SNI extraction.
#[allow(dead_code)]
pub fn parse_tls_client_hello(payload: &[u8]) -> Option<TlsClientHelloInfo> {
    match inspect_tls_client_hello(payload) {
        Some(TlsClientHelloParse::Complete(info)) => Some(info),
        _ => None,
    }
}

/// Scan a continuation TCP segment (Packet 2 of a Post-Quantum ClientHello) for an embedded
/// TLS SNI extension (`00 00 <ext_len> <list_len> 00 <name_len> <valid_hostname>`).
/// Strictly validates length invariants and DNS hostname characters to prevent false positives.
pub fn find_sni_in_continuation(payload: &[u8]) -> Option<TlsClientHelloInfo> {
    if payload.len() < 12 {
        return None;
    }
    for i in 0..=payload.len() - 12 {
        if payload[i] != 0x00 || payload[i + 1] != 0x00 {
            continue;
        }
        let ext_len = u16::from_be_bytes([payload[i + 2], payload[i + 3]]) as usize;
        if ext_len < 7 || ext_len > 260 || i + 4 + ext_len > payload.len() {
            continue;
        }
        let list_len = u16::from_be_bytes([payload[i + 4], payload[i + 5]]) as usize;
        if list_len + 2 != ext_len {
            continue;
        }
        let name_type = payload[i + 6];
        let name_len = u16::from_be_bytes([payload[i + 7], payload[i + 8]]) as usize;
        if name_type != 0x00 || name_len < 3 || name_len + 3 != list_len {
            continue;
        }
        let sni_start = i + 9;
        let sni_bytes = &payload[sni_start..sni_start + name_len];
        if is_valid_hostname_bytes(sni_bytes) {
            if let Ok(s) = std::str::from_utf8(sni_bytes) {
                return Some(TlsClientHelloInfo {
                    sni: s.to_ascii_lowercase(),
                    sni_offset: sni_start,
                    sni_len: name_len,
                    record_len: payload.len(),
                });
            }
        }
    }
    None
}

fn parse_sni_extension_body(
    payload: &[u8],
    pos: usize,
    ext_len: usize,
) -> Option<(String, usize, usize)> {
    if ext_len < 5 {
        return None;
    }
    let list_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    let mut spos = pos + 2;
    let send = (spos + list_len).min(pos + ext_len);
    while spos + 3 <= send {
        let name_type = payload[spos];
        let name_len = u16::from_be_bytes([payload[spos + 1], payload[spos + 2]]) as usize;
        spos += 3;
        if spos + name_len > send {
            break;
        }
        if name_type == 0x00 && name_len > 0 && name_len <= 253 {
            let sni_bytes = &payload[spos..spos + name_len];
            if let Ok(sni_str) = std::str::from_utf8(sni_bytes) {
                return Some((sni_str.to_ascii_lowercase(), spos, name_len));
            }
        }
        spos += name_len;
    }
    None
}

fn is_valid_hostname_bytes(bytes: &[u8]) -> bool {
    let mut has_dot = false;
    let mut prev_dot = true;
    for &b in bytes {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' => {
                prev_dot = false;
            }
            b'.' => {
                if prev_dot {
                    return false;
                }
                has_dot = true;
                prev_dot = true;
            }
            _ => return false,
        }
    }
    has_dot && !prev_dot
}

/// Fast check for whether a UDP/443 payload looks like a QUIC v1/v2 Initial packet.
pub fn is_quic_initial(payload: &[u8]) -> bool {
    if payload.len() < 64 {
        return false;
    }
    let first = payload[0];
    if (first & 0xC0) != 0xC0 {
        return false;
    }
    let version = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
    match version {
        0x0000_0001 => (first & 0x30) == 0x00,
        0x6b33_43cf => (first & 0x30) == 0x10,
        _ => false,
    }
}

/// Build a realistic benign fake TLS ClientHello (SNI = `www.google.com`) used by
/// fallback strategies (`fake_ttl_disorder`, `fake_bad_seq_split`, `fake_bad_sum_split`).
pub fn build_fake_client_hello(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let sni_entry_len = 1 + 2 + sni_bytes.len();
    let sni_ext_body_len = 2 + sni_entry_len;
    let exts_len = 4 + sni_ext_body_len;

    let mut hs = Vec::with_capacity(128 + sni_bytes.len());
    hs.extend_from_slice(&[0x03, 0x03]);
    hs.extend_from_slice(&[0x42u8; 32]);
    hs.push(0x00);
    hs.extend_from_slice(&[0x00, 0x04, 0x13, 0x01, 0x13, 0x02]);
    hs.extend_from_slice(&[0x01, 0x00]);
    hs.extend_from_slice(&(exts_len as u16).to_be_bytes());
    hs.extend_from_slice(&[0x00, 0x00]);
    hs.extend_from_slice(&(sni_ext_body_len as u16).to_be_bytes());
    hs.extend_from_slice(&(sni_entry_len as u16).to_be_bytes());
    hs.push(0x00);
    hs.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    hs.extend_from_slice(sni_bytes);

    let hs_len = hs.len();
    let rec_len = 4 + hs_len;

    let mut out = Vec::with_capacity(5 + rec_len);
    out.extend_from_slice(&[0x16, 0x03, 0x01]);
    out.extend_from_slice(&(rec_len as u16).to_be_bytes());
    out.push(0x01);
    out.push(((hs_len >> 16) & 0xFF) as u8);
    out.push(((hs_len >> 8) & 0xFF) as u8);
    out.push((hs_len & 0xFF) as u8);
    out.extend_from_slice(&hs);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sni_and_offsets_from_client_hello() {
        let ch = build_fake_client_hello("Gateway.Discord.GG");
        let info = parse_tls_client_hello(&ch).expect("must parse ClientHello");
        assert_eq!(info.sni, "gateway.discord.gg");
        assert_eq!(info.sni_len, "gateway.discord.gg".len());
        assert_eq!(
            &ch[info.sni_offset..info.sni_offset + info.sni_len],
            b"Gateway.Discord.GG"
        );
        assert_eq!(info.record_len, ch.len());
    }

    #[test]
    fn handles_post_quantum_two_segment_client_hello() {
        // Construct a large ClientHello with a 1216-byte dummy KeyShare BEFORE the SNI extension,
        // simulating Chrome/Electron X25519MLKEM768 split across TCP MSS (1460 bytes).
        let sni = b"boards.4chan.org";
        let sni_entry_len = 3 + sni.len();
        let sni_ext_body_len = 2 + sni_entry_len;

        let mut exts = Vec::new();
        // Large KeyShare extension (type 0x0033, 1450 bytes) placed FIRST
        exts.extend_from_slice(&[0x00, 0x33]);
        exts.extend_from_slice(&1450u16.to_be_bytes());
        exts.extend_from_slice(&vec![0xAAu8; 1450]);
        // SNI extension placed AFTER KeyShare (lands in TCP Packet 2)
        exts.extend_from_slice(&[0x00, 0x00]);
        exts.extend_from_slice(&(sni_ext_body_len as u16).to_be_bytes());
        exts.extend_from_slice(&(sni_entry_len as u16).to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        exts.extend_from_slice(sni);

        let mut hs = Vec::new();
        hs.extend_from_slice(&[0x03, 0x03]);
        hs.extend_from_slice(&[0x11u8; 32]);
        hs.push(0x00);
        hs.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        hs.extend_from_slice(&[0x01, 0x00]);
        hs.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        hs.extend_from_slice(&exts);

        let hs_len = hs.len();
        let rec_len = 4 + hs_len;
        let mut full = Vec::new();
        full.extend_from_slice(&[0x16, 0x03, 0x01]);
        full.extend_from_slice(&(rec_len as u16).to_be_bytes());
        full.push(0x01);
        full.push(((hs_len >> 16) & 0xFF) as u8);
        full.push(((hs_len >> 8) & 0xFF) as u8);
        full.push((hs_len & 0xFF) as u8);
        full.extend_from_slice(&hs);

        let seg1 = &full[..1460];
        let seg2 = &full[1460..];

        // Segment 1 must be recognized as Truncated ClientHello!
        assert!(matches!(
            inspect_tls_client_hello(seg1),
            Some(TlsClientHelloParse::Truncated { .. })
        ));

        // Segment 2 must yield the exact SNI and byte offset!
        let info = find_sni_in_continuation(seg2).expect("must find SNI in PQ packet 2");
        assert_eq!(info.sni, "boards.4chan.org");
        assert_eq!(
            &seg2[info.sni_offset..info.sni_offset + info.sni_len],
            b"boards.4chan.org"
        );
    }

    #[test]
    fn detects_quic_v1_initial() {
        let mut quic = vec![0u8; 1200];
        quic[0] = 0xC0;
        quic[1..5].copy_from_slice(&0x0000_0001u32.to_be_bytes());
        assert!(is_quic_initial(&quic));

        quic[0] = 0xE0;
        assert!(!is_quic_initial(&quic));
    }
}
