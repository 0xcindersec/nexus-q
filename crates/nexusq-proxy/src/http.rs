//! Bounded HTTP/1.1 message handling.
//!
//! Deliberately small and strict instead of a general HTTP stack: one
//! request per connection, buffered bodies, hard size limits, no
//! chunked *requests* (clients use `Content-Length`; chunked responses
//! from the upstream are decoded), no upgrades/WebSockets in v1.
//! Anything ambiguous (duplicate `Content-Length`, both
//! `Content-Length` and `Transfer-Encoding`, obs-fold, control bytes)
//! is rejected: request-smuggling shapes must not reach the upstream.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::config::Limits;

/// One parsed HTTP message (request or response).
#[derive(Debug)]
pub struct Message {
    /// Request line (`GET /path HTTP/1.1`) or status line.
    pub start_line: String,
    /// Headers in received order, names as received.
    pub headers: Vec<(String, String)>,
    /// Decoded body (chunked responses are de-chunked).
    pub body: Vec<u8>,
}

impl Message {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    #[error("connection closed before a complete message")]
    Incomplete,
    #[error("header block too large")]
    HeadersTooLarge,
    #[error("too many headers")]
    TooManyHeaders,
    #[error("body too large")]
    BodyTooLarge,
    #[error("malformed message: {0}")]
    Malformed(&'static str),
    #[error("unsupported: {0}")]
    Unsupported(&'static str),
    #[error("expectation failed")]
    ExpectationFailed,
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl HttpError {
    /// HTTP status to report to the client for this failure. Messages
    /// are generic; internal detail is never leaked.
    pub fn status(&self) -> u16 {
        match self {
            HttpError::HeadersTooLarge | HttpError::TooManyHeaders => 431,
            HttpError::BodyTooLarge => 413,
            HttpError::Unsupported(_) => 501,
            HttpError::ExpectationFailed => 417,
            _ => 400,
        }
    }
}

/// Hop-by-hop headers (RFC 9110 §7.6.1) plus proxy-specific ones.
/// These describe a single connection and must never be forwarded;
/// headers named by the `Connection` header are hop-by-hop too.
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "proxy-authorization",
    "proxy-authenticate",
];

/// Whether a header must be stripped before forwarding.
pub fn is_hop_by_hop(name: &str, connection_tokens: &[String]) -> bool {
    HOP_BY_HOP.iter().any(|h| h.eq_ignore_ascii_case(name))
        || connection_tokens
            .iter()
            .any(|t| t.eq_ignore_ascii_case(name))
}

/// Tokens listed in the message's `Connection` header.
pub fn connection_tokens(msg: &Message) -> Vec<String> {
    // Every `Connection` header counts: tokens in a second header are
    // just as hop-by-hop as tokens in the first.
    msg.headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("connection"))
        .flat_map(|(_, value)| value.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect()
}

/// Header names that must never be imitated with underscores
/// (`Content_Length`, `Transfer_Encoding`, ...): some downstream
/// stacks normalize `_` to `-`, which is a classic smuggling shape.
/// Exact names are handled normally; lookalikes are rejected.
const SENSITIVE_HEADERS: &[&str] = &[
    "content-length",
    "transfer-encoding",
    "connection",
    "host",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
    "forwarded",
];

fn reject_lookalike_headers(headers: &[(String, String)]) -> Result<(), HttpError> {
    for (name, _) in headers {
        if name.contains('_') {
            let normalized = name.to_ascii_lowercase().replace('_', "-");
            if SENSITIVE_HEADERS.contains(&normalized.as_str())
                || HOP_BY_HOP.contains(&normalized.as_str())
            {
                return Err(HttpError::Malformed("underscore lookalike header"));
            }
        }
    }
    Ok(())
}

fn valid_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Read until `\r\n\r\n`, bounded. Returns header block + any body bytes
/// already read past it.
async fn read_header_block<R: AsyncRead + Unpin>(
    reader: &mut R,
    limits: &Limits,
) -> Result<(Vec<u8>, Vec<u8>), HttpError> {
    read_header_block_from(reader, Vec::with_capacity(4096), limits).await
}

async fn read_header_block_from<R: AsyncRead + Unpin>(
    reader: &mut R,
    mut buf: Vec<u8>,
    limits: &Limits,
) -> Result<(Vec<u8>, Vec<u8>), HttpError> {
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(pos) = find(&buf, b"\r\n\r\n") {
            if pos > limits.max_header_bytes {
                return Err(HttpError::HeadersTooLarge);
            }
            let rest = buf.split_off(pos + 4);
            buf.truncate(pos);
            return Ok((buf, rest));
        }
        if buf.len() > limits.max_header_bytes {
            return Err(HttpError::HeadersTooLarge);
        }
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            return Err(HttpError::Incomplete);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn parse_head(block: &[u8], limits: &Limits) -> Result<(String, Vec<(String, String)>), HttpError> {
    let text = std::str::from_utf8(block).map_err(|_| HttpError::Malformed("non-utf8 head"))?;
    let mut lines = text.split("\r\n");
    let start_line = lines.next().unwrap_or_default().to_string();
    if start_line.is_empty() || start_line.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(HttpError::Malformed("bad start line"));
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(HttpError::Malformed("obs-fold not accepted"));
        }
        let (name, value) = line
            .split_once(':')
            .ok_or(HttpError::Malformed("header without colon"))?;
        if !valid_token(name) {
            return Err(HttpError::Malformed("bad header name"));
        }
        let value = value.trim();
        if value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err(HttpError::Malformed("control byte in header value"));
        }
        headers.push((name.to_string(), value.to_string()));
        if headers.len() > limits.max_headers {
            return Err(HttpError::TooManyHeaders);
        }
    }
    Ok((start_line, headers))
}

/// Body framing decided from headers. `is_request` selects the strict
/// request rules; `no_body` covers HEAD responses and 1xx/204/304.
enum Framing {
    Empty,
    Length(usize),
    Chunked,
    UntilClose,
}

fn framing(
    msg_headers: &[(String, String)],
    is_request: bool,
    no_body: bool,
) -> Result<Framing, HttpError> {
    let get_all = |name: &str| -> Vec<&str> {
        msg_headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    };
    let lengths = get_all("content-length");
    let encodings = get_all("transfer-encoding");
    if no_body {
        // Body is empty by definition, but ambiguous framing headers
        // are still rejected rather than silently ignored.
        if !lengths.is_empty() && !encodings.is_empty() {
            return Err(HttpError::Malformed(
                "both content-length and transfer-encoding",
            ));
        }
        if lengths.len() > 1 {
            return Err(HttpError::Malformed("duplicate content-length"));
        }
        return Ok(Framing::Empty);
    }
    if !lengths.is_empty() && !encodings.is_empty() {
        return Err(HttpError::Malformed(
            "both content-length and transfer-encoding",
        ));
    }
    if lengths.len() > 1 {
        return Err(HttpError::Malformed("duplicate content-length"));
    }
    if let Some(value) = lengths.first() {
        // Digits only: no sign, no inner whitespace, no list form.
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(HttpError::Malformed("bad content-length"));
        }
        let len: usize = value
            .parse()
            .map_err(|_| HttpError::Malformed("bad content-length"))?;
        return Ok(Framing::Length(len));
    }
    if !encodings.is_empty() {
        let joined = encodings.join(",");
        if joined.trim().eq_ignore_ascii_case("chunked") {
            if is_request {
                return Err(HttpError::Unsupported(
                    "chunked request bodies; send content-length",
                ));
            }
            return Ok(Framing::Chunked);
        }
        return Err(HttpError::Unsupported("transfer-encoding"));
    }
    if is_request {
        Ok(Framing::Empty)
    } else {
        Ok(Framing::UntilClose)
    }
}

async fn read_exact_bounded<R: AsyncRead + Unpin>(
    reader: &mut R,
    mut buf: Vec<u8>,
    len: usize,
    limits: &Limits,
) -> Result<Vec<u8>, HttpError> {
    if len > limits.max_body_bytes {
        return Err(HttpError::BodyTooLarge);
    }
    buf.truncate(len);
    let mut chunk = [0u8; 8192];
    while buf.len() < len {
        let want = (len - buf.len()).min(chunk.len());
        let n = reader.read(&mut chunk[..want]).await?;
        if n == 0 {
            return Err(HttpError::Incomplete);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(buf)
}

async fn read_chunked<R: AsyncRead + Unpin>(
    reader: &mut R,
    mut buf: Vec<u8>,
    limits: &Limits,
) -> Result<Vec<u8>, HttpError> {
    let mut body = Vec::new();
    let mut chunk = [0u8; 8192];
    // Fill `buf` until it holds at least `need` bytes or EOF.
    macro_rules! fill {
        ($need:expr) => {
            while buf.len() < $need {
                let n = reader.read(&mut chunk).await?;
                if n == 0 {
                    return Err(HttpError::Incomplete);
                }
                buf.extend_from_slice(&chunk[..n]);
            }
        };
    }
    loop {
        let line_end = loop {
            if let Some(pos) = find(&buf, b"\r\n") {
                break pos;
            }
            if buf.len() > 8192 {
                return Err(HttpError::Malformed("chunk size line too long"));
            }
            fill!(buf.len() + 1);
        };
        let line = std::str::from_utf8(&buf[..line_end])
            .map_err(|_| HttpError::Malformed("bad chunk size"))?
            .to_string();
        let size_str = line.split(';').next().unwrap_or_default().trim();
        if size_str.is_empty() || !size_str.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(HttpError::Malformed("bad chunk size"));
        }
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| HttpError::Malformed("bad chunk size"))?;
        buf.drain(..line_end + 2);
        if size == 0 {
            // Consume trailers up to the terminating empty line.
            // Size accounting: the total bytes consumed by the
            // trailer section, terminator included, must fit in
            // max_header_bytes. That is 2 bytes (`\r\n`) for empty
            // trailers, and `pos + 4` for non-empty trailers, where
            // `pos` is where the final `\r\n\r\n` starts (last trailer
            // line's CRLF plus the empty line's CRLF). Exactly at the
            // limit is accepted; one byte over is rejected. The check
            // applies whether or not the terminator is already
            // buffered.
            loop {
                if buf.starts_with(b"\r\n") {
                    if 2 > limits.max_header_bytes {
                        return Err(HttpError::HeadersTooLarge);
                    }
                    return Ok(body);
                }
                if let Some(pos) = find(&buf, b"\r\n\r\n") {
                    if pos + 4 > limits.max_header_bytes {
                        return Err(HttpError::HeadersTooLarge);
                    }
                    return Ok(body);
                }
                if buf.len() > limits.max_header_bytes {
                    return Err(HttpError::HeadersTooLarge);
                }
                fill!(buf.len() + 1);
            }
        }
        if body
            .len()
            .checked_add(size)
            .is_none_or(|total| total > limits.max_body_bytes)
        {
            return Err(HttpError::BodyTooLarge);
        }
        fill!(size + 2);
        if &buf[size..size + 2] != b"\r\n" {
            return Err(HttpError::Malformed("chunk not CRLF terminated"));
        }
        body.extend_from_slice(&buf[..size]);
        buf.drain(..size + 2);
    }
}

async fn read_until_close<R: AsyncRead + Unpin>(
    reader: &mut R,
    mut buf: Vec<u8>,
    limits: &Limits,
) -> Result<Vec<u8>, HttpError> {
    let mut chunk = [0u8; 8192];
    loop {
        if buf.len() > limits.max_body_bytes {
            return Err(HttpError::BodyTooLarge);
        }
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            return Ok(buf);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Strict `Host` authority validation: hostname, IPv4 or bracketed
/// IPv6, each with an optional `:port` (1..=65535). Underscores,
/// userinfo, whitespace, empty labels, leading/trailing hyphens,
/// numeric-TLD lookalikes (`999.1.1.1`), unbracketed IPv6 and broken
/// brackets are rejected. An invalid Host is a 400 — it is never
/// silently replaced.
pub fn valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 255 {
        return false;
    }
    let valid_port = |port: &str| -> bool {
        !port.is_empty()
            && port.len() <= 5
            && port.bytes().all(|b| b.is_ascii_digit())
            && port.parse::<u32>().is_ok_and(|n| (1..=65535).contains(&n))
    };
    if let Some(rest) = host.strip_prefix('[') {
        // Bracketed IPv6, optionally followed by :port.
        let Some((addr, after)) = rest.split_once(']') else {
            return false;
        };
        if addr.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        return after.is_empty() || after.strip_prefix(':').is_some_and(valid_port);
    }
    if host.contains(['[', ']']) {
        return false;
    }
    let name = match host.rsplit_once(':') {
        Some((name, port)) => {
            if name.contains(':') || !valid_port(port) {
                return false;
            }
            name
        }
        None => host,
    };
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    // IPv4 literal (also rejects overflow forms like 999.1.1.1 via
    // the numeric-TLD check below when parsing fails).
    if name.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() {
        return false;
    }
    let labels: Vec<&str> = name.split('.').collect();
    // All-numeric final label: an IPv4 lookalike, not a hostname.
    if labels
        .last()
        .is_some_and(|tld| !tld.is_empty() && tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Validate `Expect` headers. Only a single `100-continue`
/// expectation is supported (answered by the proxy itself). Unknown
/// values, multiple `Expect` headers and expectation lists are
/// rejected with 417 rather than silently dropped: a client that
/// asked for a precondition must learn it was not honoured.
/// Returns whether the client expects `100 Continue`.
fn check_expect(headers: &[(String, String)]) -> Result<bool, HttpError> {
    let values: Vec<&str> = headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("expect"))
        .map(|(_, v)| v.trim())
        .collect();
    match values.as_slice() {
        [] => Ok(false),
        [only] if only.eq_ignore_ascii_case("100-continue") => Ok(true),
        _ => Err(HttpError::ExpectationFailed),
    }
}

/// Read one complete request. Only origin-form targets are accepted:
/// absolute-form (proxy-style) and authority-form (CONNECT) targets are
/// refused, so the proxy can never be used as a forward proxy.
pub async fn read_request<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: Option<&mut W>,
    limits: &Limits,
) -> Result<Message, HttpError> {
    let (block, rest) = read_header_block(reader, limits).await?;
    let (start_line, headers) = parse_head(&block, limits)?;
    let mut parts = start_line.split(' ');
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or_default();
    if parts.next().is_some() || !valid_token(method) {
        return Err(HttpError::Malformed("bad request line"));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(HttpError::Unsupported("HTTP version; use HTTP/1.1"));
    }
    if !target.starts_with('/') {
        return Err(HttpError::Malformed(
            "only origin-form request targets are accepted",
        ));
    }
    if headers
        .iter()
        .any(|(n, _)| n.eq_ignore_ascii_case("upgrade"))
    {
        return Err(HttpError::Unsupported("upgrades/WebSockets in v1"));
    }
    reject_lookalike_headers(&headers)?;
    let hosts: Vec<&str> = headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str())
        .collect();
    if hosts.len() > 1 || (version == "HTTP/1.1" && hosts.is_empty()) {
        return Err(HttpError::Malformed("missing or duplicate host"));
    }
    // An invalid Host is rejected (400, connection closed by the
    // caller), never replaced with a default.
    if let Some(host) = hosts.first()
        && !valid_host(host)
    {
        return Err(HttpError::Malformed("invalid host"));
    }
    let expect_continue = check_expect(&headers)?;
    // Decide framing before answering 100-continue, so a request we
    // are going to reject does not first invite the body.
    let framing = framing(&headers, true, false)?;
    // Answer `Expect: 100-continue` ourselves: the body is read in
    // full before forwarding, so waiting for the upstream would
    // deadlock clients that withhold the body. The header is stripped
    // before forwarding (see proxy::render_request).
    if expect_continue && let Some(writer) = writer {
        writer.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
        writer.flush().await?;
    }
    let body = match framing {
        Framing::Empty => Vec::new(),
        Framing::Length(len) => read_exact_bounded(reader, rest, len, limits).await?,
        Framing::Chunked | Framing::UntilClose => unreachable!("request framing"),
    };
    Ok(Message {
        start_line,
        headers,
        body,
    })
}

/// Read one complete upstream response. `request_method` decides the
/// no-body cases (HEAD, 204, 304). Interim 1xx responses (100
/// Continue, 103 Early Hints, ...) are consumed and skipped — never
/// relayed as the final response — except 101, which is an upgrade
/// and unsupported in v1. At most 8 interim responses are accepted.
pub async fn read_response<R: AsyncRead + Unpin>(
    reader: &mut R,
    limits: &Limits,
    request_method: &str,
) -> Result<Message, HttpError> {
    let mut carry: Vec<u8> = Vec::new();
    for _ in 0..=8 {
        let (block, rest) = read_header_block_from(reader, carry, limits).await?;
        carry = rest;
        let (start_line, headers) = parse_head(&block, limits)?;
        reject_lookalike_headers(&headers)?;
        let mut parts = start_line.splitn(3, ' ');
        let version = parts.next().unwrap_or_default();
        let status_str = parts.next().unwrap_or_default();
        if (version != "HTTP/1.1" && version != "HTTP/1.0")
            || status_str.len() != 3
            || !status_str.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(HttpError::Malformed("bad status line"));
        }
        let status: u16 = status_str
            .parse()
            .map_err(|_| HttpError::Malformed("bad status line"))?;
        if !(100..=599).contains(&status) {
            return Err(HttpError::Malformed("bad status line"));
        }
        if status == 101 {
            return Err(HttpError::Unsupported("101 Switching Protocols in v1"));
        }
        if (100..200).contains(&status) {
            continue;
        }
        let no_body = request_method.eq_ignore_ascii_case("HEAD") || status == 204 || status == 304;
        let body = match framing(&headers, false, no_body)? {
            Framing::Empty => Vec::new(),
            Framing::Length(len) => read_exact_bounded(reader, carry, len, limits).await?,
            Framing::Chunked => read_chunked(reader, carry, limits).await?,
            Framing::UntilClose => read_until_close(reader, carry, limits).await?,
        };
        return Ok(Message {
            start_line,
            headers,
            body,
        });
    }
    Err(HttpError::Malformed("too many interim responses"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn parses_simple_request() {
        let raw = b"GET /a?b=1 HTTP/1.1\r\nHost: example.test\r\n\r\n".as_slice();
        let mut reader = raw;
        let msg = read_request(
            &mut reader,
            None::<&mut tokio::io::Sink>,
            &Limits::default(),
        )
        .await
        .unwrap();
        assert_eq!(msg.start_line, "GET /a?b=1 HTTP/1.1");
        assert_eq!(msg.header("host"), Some("example.test"));
    }

    #[tokio::test]
    async fn rejects_absolute_form_and_smuggling_shapes() {
        for raw in [
            &b"GET http://evil.test/ HTTP/1.1\r\nHost: x\r\n\r\n"[..],
            b"CONNECT evil.test:443 HTTP/1.1\r\nHost: x\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\na",
            b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\na",
            b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        ] {
            let mut reader = raw;
            assert!(
                read_request(&mut reader, None::<&mut tokio::io::Sink>, &Limits::default()).await.is_err(),
                "{:?}",
                String::from_utf8_lossy(raw)
            );
        }
    }

    #[tokio::test]
    async fn decodes_chunked_response() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
            .as_slice();
        let mut reader = raw;
        let msg = read_response(&mut reader, &Limits::default(), "GET")
            .await
            .unwrap();
        assert_eq!(msg.body, b"hello");
    }

    #[tokio::test]
    async fn rejects_smuggling_variants() {
        for raw in [
            // Signed / list / spaced content-length.
            &b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: +1\r\n\r\na"[..],
            b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1, 1\r\n\r\na",
            b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1 1\r\n\r\na",
            // Transfer-Encoding variants.
            b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: identity\r\n\r\na",
            b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n\r\n0\r\n\r\n",
            // Underscore lookalikes of framing/forwarding headers.
            b"POST / HTTP/1.1\r\nHost: x\r\nContent_Length: 1\r\n\r\na",
            b"GET / HTTP/1.1\r\nHost: x\r\nX_Forwarded_For: 6.6.6.6\r\n\r\n",
            // Header name with whitespace, obs-fold, control in value.
            b"GET / HTTP/1.1\r\nHost : x\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: x\r\n folded\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: x\r\nX-A: a\x01b\r\n\r\n",
            // Missing / duplicate Host on HTTP/1.1.
            b"GET / HTTP/1.1\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
        ] {
            let mut reader = raw;
            assert!(
                read_request(&mut reader, None::<&mut tokio::io::Sink>, &Limits::default())
                    .await
                    .is_err(),
                "must reject: {:?}",
                String::from_utf8_lossy(raw)
            );
        }
    }

    #[tokio::test]
    async fn connection_tokens_collect_all_headers() {
        let raw = b"GET / HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\nConnection: X-Evil\r\nX-Evil: 1\r\n\r\n".as_slice();
        let mut reader = raw;
        let msg = read_request(
            &mut reader,
            None::<&mut tokio::io::Sink>,
            &Limits::default(),
        )
        .await
        .unwrap();
        let tokens = connection_tokens(&msg);
        assert!(is_hop_by_hop("X-Evil", &tokens), "{tokens:?}");
    }

    #[tokio::test]
    async fn header_block_limit_enforced_with_terminator() {
        let limits = Limits {
            max_header_bytes: 32,
            ..Limits::default()
        };
        let raw = b"GET / HTTP/1.1\r\nHost: a-very-long-hostname.example\r\n\r\n".as_slice();
        let mut reader = raw;
        assert!(matches!(
            read_request(&mut reader, None::<&mut tokio::io::Sink>, &limits).await,
            Err(HttpError::HeadersTooLarge)
        ));
    }

    #[tokio::test]
    async fn interim_1xx_responses_are_skipped() {
        let raw = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi".as_slice();
        let mut reader = raw;
        let msg = read_response(&mut reader, &Limits::default(), "GET")
            .await
            .unwrap();
        assert!(msg.start_line.contains("200"), "{}", msg.start_line);
        assert_eq!(msg.body, b"hi");
    }

    #[tokio::test]
    async fn bad_upstream_responses_are_rejected() {
        for raw in [
            &b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"[..],
            b"GARBAGE 200 OK\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 999 Nope\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\na",
            // Chunk size overflow / signed size.
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nfffffffffffffffff\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n",
            // Truncated chunked body.
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel",
        ] {
            let mut reader = raw;
            assert!(
                read_response(&mut reader, &Limits::default(), "GET")
                    .await
                    .is_err(),
                "must reject: {:?}",
                String::from_utf8_lossy(raw)
            );
        }
    }

    #[tokio::test]
    async fn chunked_extensions_and_trailers_are_consumed() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;foo=bar\r\nhello\r\n0\r\nX-Trailer: 1\r\n\r\n".as_slice();
        let mut reader = raw;
        let msg = read_response(&mut reader, &Limits::default(), "GET")
            .await
            .unwrap();
        assert_eq!(msg.body, b"hello");
    }

    #[tokio::test]
    async fn no_body_statuses_ignore_body_but_reject_ambiguity() {
        let raw = b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n".as_slice();
        let mut reader = raw;
        let msg = read_response(&mut reader, &Limits::default(), "GET")
            .await
            .unwrap();
        assert!(msg.body.is_empty());
        let raw =
            b"HTTP/1.1 304 Not Modified\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n"
                .as_slice();
        let mut reader = raw;
        assert!(
            read_response(&mut reader, &Limits::default(), "GET")
                .await
                .is_err()
        );
    }
    #[test]
    fn valid_host_accepts_and_rejects() {
        for ok in [
            "example.test",
            "example.test:8443",
            "localhost",
            "a-b.c-d.example",
            "example.test.",
            "192.168.1.1",
            "192.168.1.1:8080",
            "[::1]",
            "[::1]:8443",
            "[2001:db8::1]:443",
        ] {
            assert!(valid_host(ok), "must accept {ok}");
        }
        for no in [
            "",
            "exa_mple.test",
            "example.test:0",
            "example.test:65536",
            "example.test:abc",
            "example.test:",
            ":8080",
            "999.1.1.1",
            "1.2.3.4.5",
            "-bad.test",
            "bad-.test",
            "bad..test",
            ".example.test",
            "user@example.test",
            "example.test/path",
            "exam ple.test",
            "::1",
            "[::1",
            "::1]",
            "[::1]extra",
            "[::1]:0",
            "[not-an-ip]",
            "[127.0.0.1]",
            "[]",
        ] {
            assert!(!valid_host(no), "must reject {no:?}");
        }
    }

    #[tokio::test]
    async fn invalid_host_is_400_not_substituted() {
        for raw in [
            &b"GET / HTTP/1.1\r\nHost: exa_mple.test\r\n\r\n"[..],
            b"GET / HTTP/1.1\r\nHost: [::1\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a b\r\n\r\n",
        ] {
            let mut reader = raw;
            let err = read_request(
                &mut reader,
                None::<&mut tokio::io::Sink>,
                &Limits::default(),
            )
            .await
            .unwrap_err();
            assert_eq!(err.status(), 400, "{:?}", String::from_utf8_lossy(raw));
        }
        // Valid bracketed IPv6 with port passes through untouched.
        let raw = b"GET / HTTP/1.1\r\nHost: [::1]:8443\r\n\r\n".as_slice();
        let mut reader = raw;
        let msg = read_request(
            &mut reader,
            None::<&mut tokio::io::Sink>,
            &Limits::default(),
        )
        .await
        .unwrap();
        assert_eq!(msg.header("host"), Some("[::1]:8443"));
    }

    #[tokio::test]
    async fn expect_handling() {
        // 100-continue: answered by the proxy, body then read.
        let raw =
            b"POST / HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 1\r\n\r\na"
                .as_slice();
        let mut reader = raw;
        let mut out: Vec<u8> = Vec::new();
        let msg = read_request(&mut reader, Some(&mut out), &Limits::default())
            .await
            .unwrap();
        assert_eq!(msg.body, b"a");
        assert_eq!(out, b"HTTP/1.1 100 Continue\r\n\r\n");
        // Unknown / multiple / list expectations: 417, never dropped.
        for raw in [
            &b"POST / HTTP/1.1\r\nHost: x\r\nExpect: magic\r\nContent-Length: 0\r\n\r\n"[..],
            b"POST / HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nExpect: 100-continue\r\nContent-Length: 0\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: x\r\nExpect: 100-continue, magic\r\nContent-Length: 0\r\n\r\n",
        ] {
            let mut reader = raw;
            let err = read_request(&mut reader, None::<&mut tokio::io::Sink>, &Limits::default())
                .await
                .unwrap_err();
            assert_eq!(err.status(), 417, "{:?}", String::from_utf8_lossy(raw));
        }
    }

    #[tokio::test]
    async fn chunked_trailer_limit_enforced_with_terminator() {
        let limits = Limits {
            max_header_bytes: 64,
            ..Limits::default()
        };
        // Trailer block within the limit: accepted.
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-T: 1\r\n\r\n".as_slice();
        let mut reader = raw;
        let msg = read_response(&mut reader, &limits, "GET").await.unwrap();
        assert_eq!(msg.body, b"hello");
        // Trailer block beyond the limit, terminator already in the
        // same buffer: must still be rejected.
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Trailer: a-very-long-value-that-pushes-the-trailer-block-well-past-the-limit\r\n\r\n".as_slice();
        let mut reader = raw;
        assert!(matches!(
            read_response(&mut reader, &limits, "GET").await,
            Err(HttpError::HeadersTooLarge)
        ));
    }

    #[tokio::test]
    async fn chunked_trailer_limit_boundary_exact() {
        // Size counted = total trailer-section bytes consumed,
        // terminator included. Empty trailers consume 2 (`\r\n`);
        // `X: y` trailers consume 8 (`X: y` + `\r\n\r\n`).
        // Exactly at the limit: accepted. One byte over: rejected.
        for (buf, exact_limit) in [
            (&b"0\r\n\r\n"[..], 2usize),
            (&b"0\r\nX: y\r\n\r\n"[..], 8usize),
        ] {
            let limits = Limits {
                max_header_bytes: exact_limit,
                ..Limits::default()
            };
            let mut reader = b"".as_slice();
            assert_eq!(
                read_chunked(&mut reader, buf.to_vec(), &limits)
                    .await
                    .unwrap(),
                b""
            );
            let limits = Limits {
                max_header_bytes: exact_limit - 1,
                ..Limits::default()
            };
            let mut reader = b"".as_slice();
            assert!(matches!(
                read_chunked(&mut reader, buf.to_vec(), &limits).await,
                Err(HttpError::HeadersTooLarge)
            ));
        }
    }
}
