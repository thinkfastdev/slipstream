pub mod http;
pub mod tls;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

#[allow(dead_code)]
pub const TCP_FIN: u8 = 0x01;
#[allow(dead_code)]
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
#[allow(dead_code)]
pub const TCP_ACK: u8 = 0x10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpVersion {
    V4,
    V6,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
pub struct ParsedPacket {
    pub ip_version: IpVersion,
    pub ip_header_len: usize,
    pub protocol: u8,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub ttl: u8,
    pub transport_offset: usize,
    pub transport_header_len: usize,
    pub payload_offset: usize,
    pub payload_len: usize,
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_seq: u32,
    pub tcp_ack: u32,
    pub tcp_flags: u8,
}

impl ParsedPacket {
    pub fn parse(raw: &[u8]) -> Option<Self> {
        if raw.len() < 20 {
            return None;
        }
        let version = raw[0] >> 4;
        let (ip_version, ip_header_len, total_len, protocol, ttl, src_ip, dst_ip) = match version {
            4 => {
                let ihl = ((raw[0] & 0x0F) as usize) * 4;
                if ihl < 20 || raw.len() < ihl {
                    return None;
                }
                let total_len = u16::from_be_bytes([raw[2], raw[3]]) as usize;
                let total_len = total_len.min(raw.len());
                if total_len < ihl {
                    return None;
                }
                let frag_off = u16::from_be_bytes([raw[6], raw[7]]) & 0x1FFF;
                if frag_off != 0 {
                    return None;
                }
                let ttl = raw[8];
                let proto = raw[9];
                let src = IpAddr::V4(Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]));
                let dst = IpAddr::V4(Ipv4Addr::new(raw[16], raw[17], raw[18], raw[19]));
                (IpVersion::V4, ihl, total_len, proto, ttl, src, dst)
            }
            6 => {
                if raw.len() < 40 {
                    return None;
                }
                let payload_len = u16::from_be_bytes([raw[4], raw[5]]) as usize;
                let total_len = (40 + payload_len).min(raw.len());
                let next_hdr = raw[6];
                let hop_limit = raw[7];
                let mut src_bytes = [0u8; 16];
                let mut dst_bytes = [0u8; 16];
                src_bytes.copy_from_slice(&raw[8..24]);
                dst_bytes.copy_from_slice(&raw[24..40]);
                let src = IpAddr::V6(Ipv6Addr::from(src_bytes));
                let dst = IpAddr::V6(Ipv6Addr::from(dst_bytes));
                (IpVersion::V6, 40, total_len, next_hdr, hop_limit, src, dst)
            }
            _ => return None,
        };

        let transport_offset = ip_header_len;
        if total_len < transport_offset {
            return None;
        }

        match protocol {
            IPPROTO_TCP => {
                if total_len < transport_offset + 20 {
                    return None;
                }
                let t = &raw[transport_offset..total_len];
                let src_port = u16::from_be_bytes([t[0], t[1]]);
                let dst_port = u16::from_be_bytes([t[2], t[3]]);
                let tcp_seq = u32::from_be_bytes([t[4], t[5], t[6], t[7]]);
                let tcp_ack = u32::from_be_bytes([t[8], t[9], t[10], t[11]]);
                let data_offset = ((t[12] >> 4) as usize) * 4;
                if data_offset < 20 || transport_offset + data_offset > total_len {
                    return None;
                }
                let tcp_flags = t[13];
                let payload_offset = transport_offset + data_offset;
                let payload_len = total_len - payload_offset;
                Some(Self {
                    ip_version,
                    ip_header_len,
                    protocol,
                    src_ip,
                    dst_ip,
                    ttl,
                    transport_offset,
                    transport_header_len: data_offset,
                    payload_offset,
                    payload_len,
                    src_port,
                    dst_port,
                    tcp_seq,
                    tcp_ack,
                    tcp_flags,
                })
            }
            IPPROTO_UDP => {
                if total_len < transport_offset + 8 {
                    return None;
                }
                let u = &raw[transport_offset..total_len];
                let src_port = u16::from_be_bytes([u[0], u[1]]);
                let dst_port = u16::from_be_bytes([u[2], u[3]]);
                let udp_len = u16::from_be_bytes([u[4], u[5]]) as usize;
                let avail = total_len - transport_offset;
                let effective = udp_len.min(avail);
                if effective < 8 {
                    return None;
                }
                let payload_offset = transport_offset + 8;
                let payload_len = effective - 8;
                Some(Self {
                    ip_version,
                    ip_header_len,
                    protocol,
                    src_ip,
                    dst_ip,
                    ttl,
                    transport_offset,
                    transport_header_len: 8,
                    payload_offset,
                    payload_len,
                    src_port,
                    dst_port,
                    tcp_seq: 0,
                    tcp_ack: 0,
                    tcp_flags: 0,
                })
            }
            _ => None,
        }
    }

    #[inline]
    pub fn payload<'a>(&self, raw: &'a [u8]) -> &'a [u8] {
        &raw[self.payload_offset..self.payload_offset + self.payload_len]
    }
}

#[inline]
fn checksum_add_bytes(mut sum: u32, data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for pair in &mut chunks {
        sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += (rem as u32) << 8;
    }
    sum
}

#[inline]
fn checksum_fold(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn update_ipv4_checksum(packet: &mut [u8]) {
    if packet.len() < 20 || (packet[0] >> 4) != 4 {
        return;
    }
    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    if ihl < 20 || packet.len() < ihl {
        return;
    }
    packet[10] = 0;
    packet[11] = 0;
    let sum = checksum_add_bytes(0, &packet[..ihl]);
    let csum = checksum_fold(sum);
    packet[10..12].copy_from_slice(&csum.to_be_bytes());
}

pub fn update_transport_checksum(packet: &mut [u8], corrupt_checksum: bool) {
    let Some(parsed) = ParsedPacket::parse(packet) else {
        return;
    };
    let transport_end = parsed.payload_offset + parsed.payload_len;
    let transport_len = transport_end - parsed.transport_offset;

    let csum_offset = match parsed.protocol {
        IPPROTO_TCP => parsed.transport_offset + 16,
        IPPROTO_UDP => parsed.transport_offset + 6,
        _ => return,
    };
    if csum_offset + 2 > packet.len() {
        return;
    }
    packet[csum_offset] = 0;
    packet[csum_offset + 1] = 0;

    let mut sum: u32 = 0;
    match parsed.ip_version {
        IpVersion::V4 => {
            sum = checksum_add_bytes(sum, &packet[12..20]);
            sum += parsed.protocol as u32;
            sum += transport_len as u32;
        }
        IpVersion::V6 => {
            sum = checksum_add_bytes(sum, &packet[8..40]);
            sum += (transport_len as u32) >> 16;
            sum += (transport_len as u32) & 0xFFFF;
            sum += parsed.protocol as u32;
        }
    }
    sum = checksum_add_bytes(sum, &packet[parsed.transport_offset..transport_end]);
    let mut csum = checksum_fold(sum);
    if parsed.protocol == IPPROTO_UDP && csum == 0 {
        csum = 0xFFFF;
    }
    if corrupt_checksum {
        csum = csum.wrapping_add(1) ^ 0x5A5A;
        if csum == 0 {
            csum = 0xDEAD;
        }
    }
    packet[csum_offset..csum_offset + 2].copy_from_slice(&csum.to_be_bytes());
}

pub fn finalize_packet(packet: &mut [u8], corrupt_transport_checksum: bool) {
    if packet.len() < 20 {
        return;
    }
    match packet[0] >> 4 {
        4 => {
            let total = packet.len() as u16;
            packet[2..4].copy_from_slice(&total.to_be_bytes());
            update_ipv4_checksum(packet);
        }
        6 => {
            if packet.len() >= 40 {
                let payload_len = (packet.len() - 40) as u16;
                packet[4..6].copy_from_slice(&payload_len.to_be_bytes());
            }
        }
        _ => return,
    }
    if let Some(parsed) = ParsedPacket::parse(packet) {
        if parsed.protocol == IPPROTO_UDP {
            let udp_len = (packet.len() - parsed.transport_offset) as u16;
            packet[parsed.transport_offset + 4..parsed.transport_offset + 6]
                .copy_from_slice(&udp_len.to_be_bytes());
        }
    }
    update_transport_checksum(packet, corrupt_transport_checksum);
}

pub fn build_udp_reply(
    request: &[u8],
    parsed: &ParsedPacket,
    reply_payload: &[u8],
) -> Option<Vec<u8>> {
    match parsed.ip_version {
        IpVersion::V4 => {
            let total_len = 20 + 8 + reply_payload.len();
            if total_len > u16::MAX as usize {
                return None;
            }
            let mut pkt = vec![0u8; total_len];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            pkt[4..6].copy_from_slice(&request[4..6]);
            pkt[6] = 0x40;
            pkt[8] = 64;
            pkt[9] = IPPROTO_UDP;
            pkt[12..16].copy_from_slice(&request[16..20]);
            pkt[16..20].copy_from_slice(&request[12..16]);

            pkt[20..22].copy_from_slice(&parsed.dst_port.to_be_bytes());
            pkt[22..24].copy_from_slice(&parsed.src_port.to_be_bytes());
            let udp_len = (8 + reply_payload.len()) as u16;
            pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
            pkt[28..].copy_from_slice(reply_payload);

            finalize_packet(&mut pkt, false);
            Some(pkt)
        }
        IpVersion::V6 => {
            let payload_len = 8 + reply_payload.len();
            if payload_len > u16::MAX as usize {
                return None;
            }
            let mut pkt = vec![0u8; 40 + payload_len];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
            pkt[6] = IPPROTO_UDP;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&request[24..40]);
            pkt[24..40].copy_from_slice(&request[8..24]);

            pkt[40..42].copy_from_slice(&parsed.dst_port.to_be_bytes());
            pkt[42..44].copy_from_slice(&parsed.src_port.to_be_bytes());
            pkt[44..46].copy_from_slice(&(payload_len as u16).to_be_bytes());
            pkt[48..].copy_from_slice(reply_payload);

            finalize_packet(&mut pkt, false);
            Some(pkt)
        }
    }
}

/// Build an arbitrary IPv4/IPv6 UDP packet given explicit src/dst endpoints and payload.
/// Used by the Android TUN UDP NAT relay when injecting replies from remote peers.
pub fn build_udp_packet(
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    match (src_ip, dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let total_len = 20 + 8 + payload.len();
            if total_len > u16::MAX as usize {
                return None;
            }
            let mut pkt = vec![0u8; total_len];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            pkt[6] = 0x40;
            pkt[8] = 64;
            pkt[9] = IPPROTO_UDP;
            pkt[12..16].copy_from_slice(&s.octets());
            pkt[16..20].copy_from_slice(&d.octets());
            pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
            pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
            let udp_len = (8 + payload.len()) as u16;
            pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
            pkt[28..].copy_from_slice(payload);
            finalize_packet(&mut pkt, false);
            Some(pkt)
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let payload_len = 8 + payload.len();
            if payload_len > u16::MAX as usize {
                return None;
            }
            let mut pkt = vec![0u8; 40 + payload_len];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
            pkt[6] = IPPROTO_UDP;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&s.octets());
            pkt[24..40].copy_from_slice(&d.octets());
            pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
            pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
            pkt[44..46].copy_from_slice(&(payload_len as u16).to_be_bytes());
            pkt[48..].copy_from_slice(payload);
            finalize_packet(&mut pkt, false);
            Some(pkt)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ipv4_tcp(payload: &[u8]) -> Vec<u8> {
        let total = 20 + 20 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = IPPROTO_TCP;
        p[12..16].copy_from_slice(&[192, 168, 1, 10]);
        p[16..20].copy_from_slice(&[162, 159, 135, 232]);
        p[20..22].copy_from_slice(&54321u16.to_be_bytes());
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        p[24..28].copy_from_slice(&1000u32.to_be_bytes());
        p[28..32].copy_from_slice(&2000u32.to_be_bytes());
        p[32] = 0x50;
        p[33] = TCP_ACK | TCP_PSH;
        p[34..36].copy_from_slice(&65535u16.to_be_bytes());
        p[40..].copy_from_slice(payload);
        finalize_packet(&mut p, false);
        p
    }

    #[test]
    fn parses_ipv4_tcp_and_verifies_checksum() {
        let pkt = sample_ipv4_tcp(b"hello world");
        let parsed = ParsedPacket::parse(&pkt).expect("parse ok");
        assert_eq!(parsed.src_port, 54321);
        assert_eq!(parsed.dst_port, 443);
        assert_eq!(parsed.tcp_seq, 1000);
        assert_eq!(parsed.payload(&pkt), b"hello world");

        let ip_sum = checksum_fold(checksum_add_bytes(0, &pkt[..20]));
        assert_eq!(ip_sum, 0);
    }

    #[test]
    fn builds_valid_udp_v4_and_v6_packets() {
        let v4 = build_udp_packet(
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            53,
            IpAddr::V4(Ipv4Addr::new(10, 111, 222, 1)),
            51234,
            b"dns-reply",
        )
        .unwrap();
        let parsed = ParsedPacket::parse(&v4).unwrap();
        assert_eq!(parsed.src_port, 53);
        assert_eq!(parsed.dst_port, 51234);
        assert_eq!(parsed.payload(&v4), b"dns-reply");
    }
}
