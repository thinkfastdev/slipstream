/// Extracted HTTP/1.x Host header metadata with byte offsets inside the TCP payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpHostInfo {
    pub host: String,
    pub host_offset: usize,
    pub host_len: usize,
}

const HTTP_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
];

/// Extract the lowercase hostname (without port) and byte offset from an HTTP/1.x request.
pub fn parse_http_host(payload: &[u8]) -> Option<HttpHostInfo> {
    if payload.len() < 16 {
        return None;
    }
    if !HTTP_METHODS.iter().any(|m| payload.starts_with(m)) {
        return None;
    }

    let mut pos = 0;
    while pos < payload.len() {
        let line_end = match payload[pos..].windows(2).position(|w| w == b"\r\n") {
            Some(rel) => pos + rel,
            None => payload.len(),
        };
        let line = &payload[pos..line_end];
        if line.is_empty() {
            break; // End of headers
        }
        if line.len() > 5 && line[..5].eq_ignore_ascii_case(b"host:") {
            let mut val_start = pos + 5;
            while val_start < line_end && (payload[val_start] == b' ' || payload[val_start] == b'\t')
            {
                val_start += 1;
            }
            let mut val_end = line_end;
            while val_end > val_start && (payload[val_end - 1] == b' ' || payload[val_end - 1] == b'\t')
            {
                val_end -= 1;
            }
            let raw_host = std::str::from_utf8(&payload[val_start..val_end]).ok()?;
            // Strip optional `:port` (handle IPv6 brackets safely)
            let host_only = if raw_host.starts_with('[') {
                raw_host
            } else {
                raw_host.split(':').next().unwrap_or(raw_host)
            };
            if host_only.is_empty() {
                return None;
            }
            return Some(HttpHostInfo {
                host: host_only.to_ascii_lowercase(),
                host_offset: val_start,
                host_len: host_only.len(),
            });
        }
        pos = line_end + 2;
    }
    None
}

/// Detect whether an inbound HTTP response looks like a Turkish ISP DPI block/redirect page
/// (e.g., HTTP 302 redirect to a Telekom/BTK warning URL or HTTP 403 block page).
pub fn is_dpi_http_block_response(payload: &[u8]) -> bool {
    if !payload.starts_with(b"HTTP/1.") {
        return false;
    }
    let header_end = payload
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(payload.len().min(512));
    let Ok(headers) = std::str::from_utf8(&payload[..header_end]) else {
        return false;
    };
    let lower = headers.to_ascii_lowercase();
    if lower.starts_with("http/1.1 302") || lower.starts_with("http/1.0 302") {
        // Common TT/ISP block redirection markers
        return lower.contains("195.175.")
            || lower.contains("telekom")
            || lower.contains("btk.gov.tr")
            || lower.contains("engelliweb")
            || lower.contains("blocked")
            || lower.contains("warning");
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http_host_header() {
        let req = b"GET / HTTP/1.1\r\nHost: Example.COM:80\r\nUser-Agent: test\r\n\r\n";
        let info = parse_http_host(req).expect("host found");
        assert_eq!(info.host, "example.com");
        assert_eq!(&req[info.host_offset..info.host_offset + info.host_len], b"Example.COM");
    }

    #[test]
    fn detects_tt_redirect_block() {
        let resp = b"HTTP/1.1 302 Found\r\nLocation: http://195.175.39.40/block\r\n\r\n";
        assert!(is_dpi_http_block_response(resp));
        let ok_resp = b"HTTP/1.1 302 Found\r\nLocation: https://www.google.com/\r\n\r\n";
        assert!(!is_dpi_http_block_response(ok_resp));
    }
}
