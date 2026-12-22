const HTTP_METHODS: [&[u8]; 9] = [
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
];

pub fn sniff_http_host(buf: &[u8]) -> Option<&str> {
    if !HTTP_METHODS.iter().any(|m| buf.starts_with(m)) {
        return None;
    }

    let header_end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let text = std::str::from_utf8(&buf[..header_end]).ok()?;
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("host")
        {
            let host_val = val.trim();

            let clean = if let Some(rest) = host_val.strip_prefix('[') {
                rest.split(']').next().unwrap_or(host_val)
            } else {
                host_val.split(':').next().unwrap_or(host_val)
            };
            if !clean.is_empty() {
                return Some(clean);
            }
        }
    }
    None
}

pub fn is_bittorrent(buf: &[u8]) -> bool {
    buf.len() >= 20 && buf[0] == 19 && &buf[1..20] == b"BitTorrent protocol"
}

pub fn is_dns_udp_query(buf: &[u8]) -> bool {
    if buf.len() < 17 {
        return false;
    }
    let flags_hi = buf[2];
    let qr = (flags_hi & 0x80) != 0;
    let opcode = (flags_hi >> 3) & 0x0F;
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    let ancount = u16::from_be_bytes([buf[6], buf[7]]);
    !qr && opcode == 0 && (1..=4).contains(&qdcount) && ancount == 0
}

pub fn is_dns_tcp_query(buf: &[u8]) -> bool {
    if buf.len() < 19 {
        return false;
    }
    let declared = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
    (17..=4096).contains(&declared) && is_dns_udp_query(&buf[2..])
}
