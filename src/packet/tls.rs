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

/// Zero-copy parser for TLS 1.0 - 1.3 ClientHello packets.
/// Returns the lowercase SNI hostname and exact offsets inside `payload`.
pub fn parse_tls_client_hello(payload: &[u8]) -> Option<TlsClientHelloInfo> {
    // TLS record header: [0]=0x16 (Handshake), [1]=0x03, [2]=0x00..=0x04, [3..5]=record_len
    if payload.len() < 43 {
        return None;
    }
    if payload[0] != 0x16 || payload[1] != 0x03 || payload[2] > 0x04 {
        return None;
    }
    let rec_body_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    let record_len = 5 + rec_body_len;

    // Handshake header: [5]=0x01 (ClientHello), [6..9]=3-byte length
    if payload[5] != 0x01 {
        return None;
    }
    let hs_len = ((payload[6] as usize) << 16) | ((payload[7] as usize) << 8) | (payload[8] as usize);
    let end = (9 + hs_len).min(payload.len());

    // ClientHello: 2 bytes version + 32 bytes random
    let mut pos = 9 + 2 + 32;
    if pos >= end {
        return None;
    }

    // Session ID
    let session_id_len = payload[pos] as usize;
    pos += 1 + session_id_len;
    if pos + 2 > end {
        return None;
    }

    // Cipher Suites
    let cipher_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2 + cipher_len;
    if pos + 1 > end {
        return None;
    }

    // Compression Methods
    let comp_len = payload[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > end {
        return None;
    }

    // Extensions total length
    let ext_total_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total_len).min(end);

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let ext_len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 {
            // Server Name Indication extension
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
                        return Some(TlsClientHelloInfo {
                            sni: sni_str.to_ascii_lowercase(),
                            sni_offset: spos,
                            sni_len: name_len,
                            record_len,
                        });
                    }
                }
                spos += name_len;
            }
        }
        pos += ext_len;
    }
    None
}

/// Fast check for whether a UDP/443 payload looks like a QUIC v1/v2 Initial packet
/// (Long Header bit = 1, Fixed bit = 1, Long Packet Type = Initial).
pub fn is_quic_initial(payload: &[u8]) -> bool {
    if payload.len() < 1200 {
        // RFC 9000 requires QUIC Initial packets to be padded to at least 1200 bytes.
        // Still allow >= 64 bytes in case of small probes, but check header bits strictly.
        if payload.len() < 64 {
            return false;
        }
    }
    let first = payload[0];
    // Long header (0x80) + fixed bit (0x40)
    if (first & 0xC0) != 0xC0 {
        return false;
    }
    let version = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
    match version {
        // QUIC v1 (0x00000001): Initial packet type bits (0x30) == 0x00
        0x0000_0001 => (first & 0x30) == 0x00,
        // QUIC v2 (0x6b3343cf): Initial packet type bits (0x30) == 0x10
        0x6b33_43cf => (first & 0x30) == 0x10,
        _ => false,
    }
}

/// Build a realistic benign fake TLS ClientHello (SNI = `www.google.com`) used only
/// by fallback strategies (`fake_ttl_split`, `fake_badsum_split`).
pub fn build_fake_client_hello(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let sni_entry_len = 1 + 2 + sni_bytes.len();
    let sni_ext_body_len = 2 + sni_entry_len;
    let exts_len = 4 + sni_ext_body_len;

    let mut hs = Vec::with_capacity(128 + sni_bytes.len());
    // Client version TLS 1.2
    hs.extend_from_slice(&[0x03, 0x03]);
    // 32-byte deterministic pseudo-random
    hs.extend_from_slice(&[0x42u8; 32]);
    // Session ID len = 0
    hs.push(0x00);
    // Cipher suites (2 standard suites = 4 bytes)
    hs.extend_from_slice(&[0x00, 0x04, 0x13, 0x01, 0x13, 0x02]);
    // Compression methods (null)
    hs.extend_from_slice(&[0x01, 0x00]);
    // Extensions length
    hs.extend_from_slice(&(exts_len as u16).to_be_bytes());
    // SNI Extension (type 0x0000)
    hs.extend_from_slice(&[0x00, 0x00]);
    hs.extend_from_slice(&(sni_ext_body_len as u16).to_be_bytes());
    hs.extend_from_slice(&(sni_entry_len as u16).to_be_bytes());
    hs.push(0x00); // host_name
    hs.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    hs.extend_from_slice(sni_bytes);

    let hs_len = hs.len();
    let rec_len = 4 + hs_len;

    let mut out = Vec::with_capacity(5 + rec_len);
    out.extend_from_slice(&[0x16, 0x03, 0x01]);
    out.extend_from_slice(&(rec_len as u16).to_be_bytes());
    out.push(0x01); // ClientHello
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
    fn detects_quic_v1_initial() {
        let mut quic = vec![0u8; 1200];
        quic[0] = 0xC0; // Long header + fixed + Initial
        quic[1..5].copy_from_slice(&0x0000_0001u32.to_be_bytes());
        assert!(is_quic_initial(&quic));

        quic[0] = 0xE0; // Handshake, not Initial
        assert!(!is_quic_initial(&quic));
    }
}
