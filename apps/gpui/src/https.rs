//! Minimal HTTPS GET client shared by the RDAP lookup and the rule-set
//! catalog.
//!
//! One request per connection (`Connection: close`), HTTPS only, no request
//! body. rustls with the system root store keeps the Settings process small;
//! the daemon already builds the same stack for its metrics exporter. Nothing
//! here talks to the policy path: callers decide what the bytes mean.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

const USER_AGENT: &str = "netkeep/0.1";

/// Bytes allowed on top of `max_bytes` for response headers.
const HEADER_SLACK_BYTES: usize = 64 * 1024;

#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub location: Option<String>,
    pub body: Vec<u8>,
}

/// GET `url` once, without following redirects.
///
/// Fails when the URL is not https, the connection or TLS fails, the response
/// is malformed, or the body is larger than `max_bytes`.
pub fn get(
    url: &str,
    accept: &str,
    timeout: Duration,
    max_bytes: usize,
) -> Result<HttpResponse, String> {
    let target = Url::parse(url)?;
    let config = tls_config()?;

    let mut last_error = None;
    let mut stream = None;
    for addr in (target.host.as_str(), target.port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {}: {e}", target.host))?
    {
        match connect(addr, timeout) {
            Ok(sock) => {
                stream = Some(sock);
                break;
            }
            Err(e) => last_error = Some(e),
        }
    }
    let stream = stream.ok_or_else(|| {
        format!(
            "connect {}:{}: {}",
            target.host,
            target.port,
            last_error.unwrap_or_else(|| "no address".to_string())
        )
    })?;

    let server_name = rustls::pki_types::ServerName::try_from(target.host.clone())
        .map_err(|e| format!("TLS server name: {e}"))?;
    let connection = rustls::ClientConnection::new(config, server_name)
        .map_err(|e| format!("TLS setup: {e}"))?;
    let mut tls = rustls::StreamOwned::new(connection, stream);

    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: {accept}\r\nUser-Agent: {USER_AGENT}\r\nConnection: close\r\n\r\n",
        target.path,
        target.host_header()
    );
    tls.write_all(request.as_bytes())
        .map_err(|e| format!("send HTTPS request: {e}"))?;
    tls.flush()
        .map_err(|e| format!("flush HTTPS request: {e}"))?;

    // Read in chunks so a lying or absent Content-Length cannot make one
    // response grow without bound in memory.
    let limit = max_bytes.saturating_add(HEADER_SLACK_BYTES);
    let mut raw = Vec::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = tls
            .read(&mut buf)
            .map_err(|e| format!("read HTTPS response: {e}"))?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if raw.len() > limit {
            return Err(format!(
                "response from {url} exceeds the {max_bytes}-byte limit"
            ));
        }
    }
    let response = parse_http_response(&raw)?;
    if response.body.len() > max_bytes {
        return Err(format!(
            "response from {url} is {} bytes, over the {max_bytes}-byte limit",
            response.body.len()
        ));
    }
    Ok(response)
}

/// GET `url`, following up to `max_redirects` 3xx redirects.
///
/// Only https URLs are followed, including after a redirect. Returns the body
/// of the final 2xx response.
pub fn get_following_redirects(
    url: &str,
    accept: &str,
    timeout: Duration,
    max_bytes: usize,
    max_redirects: usize,
) -> Result<Vec<u8>, String> {
    let mut current = url.to_string();
    for _ in 0..=max_redirects {
        let response = get(&current, accept, timeout, max_bytes)?;
        match response.status {
            200..=299 => return Ok(response.body),
            300..=399 => {
                let location = response
                    .location
                    .ok_or_else(|| format!("redirect without Location from {current}"))?;
                current = resolve_location(&current, &location)?;
            }
            status => return Err(format!("HTTP {status} from {current}")),
        }
    }
    Err(format!("too many redirects starting at {url}"))
}

fn connect(addr: SocketAddr, timeout: Duration) -> Result<TcpStream, String> {
    let stream =
        TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("connect {addr}: {e}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| format!("set read timeout: {e}"))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| format!("set write timeout: {e}"))?;
    Ok(stream)
}

fn tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    static CONFIG: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let native = rustls_native_certs::load_native_certs();
            if native.certs.is_empty() {
                return Err("no system root certificates available".to_string());
            }
            let mut roots = rustls::RootCertStore::empty();
            for cert in native.certs {
                let _ = roots.add(cert);
            }
            let config = rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            Ok(Arc::new(config))
        })
        .clone()
}

#[derive(Debug)]
struct Url {
    host: String,
    port: u16,
    path: String,
}

impl Url {
    fn parse(url: &str) -> Result<Self, String> {
        let rest = url
            .strip_prefix("https://")
            .ok_or_else(|| format!("only https URLs are followed: {url}"))?;
        let (authority, path) = match rest.find('/') {
            Some(index) => (&rest[..index], &rest[index..]),
            None => (rest, "/"),
        };
        if authority.is_empty() {
            return Err(format!("URL has no host: {url}"));
        }
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (host, tail) = v6
                .split_once(']')
                .ok_or_else(|| format!("unterminated IPv6 host: {url}"))?;
            let port = tail
                .strip_prefix(':')
                .map(|p| p.parse::<u16>())
                .transpose()
                .map_err(|e| format!("bad port in {url}: {e}"))?
                .unwrap_or(443);
            (host.to_string(), port)
        } else if let Some((host, port)) = authority.rsplit_once(':') {
            if host.contains(':') {
                (authority.to_string(), 443)
            } else {
                (
                    host.to_string(),
                    port.parse::<u16>()
                        .map_err(|e| format!("bad port in {url}: {e}"))?,
                )
            }
        } else {
            (authority.to_string(), 443)
        };
        Ok(Self {
            host,
            port,
            path: path.to_string(),
        })
    }

    fn host_header(&self) -> String {
        if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Resolve a redirect `Location` against the URL that returned it.
///
/// Only absolute https URLs, protocol-relative, root-relative and
/// path-relative locations are accepted; any other scheme is rejected.
pub fn resolve_location(current: &str, location: &str) -> Result<String, String> {
    if location.starts_with("https://") {
        return Ok(location.to_string());
    }
    let current = Url::parse(current)?;
    if location.starts_with("//") {
        return Ok(format!("https:{location}"));
    }
    if location.starts_with('/') {
        return Ok(format!("https://{}{location}", current.host_header()));
    }
    let dir = current
        .path
        .rsplit_once('/')
        .map(|(dir, _)| dir)
        .unwrap_or("");
    Ok(format!(
        "https://{}{}/{location}",
        current.host_header(),
        dir.trim_start_matches('/')
    ))
}

fn parse_http_response(raw: &[u8]) -> Result<HttpResponse, String> {
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response: no header terminator".to_string())?;
    let head = std::str::from_utf8(&raw[..split])
        .map_err(|_| "malformed HTTP response: headers are not UTF-8".to_string())?;
    let body = &raw[split + 4..];

    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "malformed HTTP response: no status line".to_string())?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| "malformed HTTP status line".to_string())?
        .parse::<u16>()
        .map_err(|_| "malformed HTTP status code".to_string())?;

    let mut location = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("location") {
            location = Some(value.to_string());
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
        {
            chunked = true;
        }
    }

    let body = if chunked {
        dechunk(body)?
    } else {
        body.to_vec()
    };
    Ok(HttpResponse {
        status,
        location,
        body,
    })
}

fn dechunk(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(line_end) = data.windows(2).position(|window| window == b"\r\n") else {
            return Err("truncated chunked response".to_string());
        };
        let size_text = std::str::from_utf8(&data[..line_end])
            .map_err(|_| "chunk size is not ASCII".to_string())?;
        let size_text = size_text.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| format!("bad chunk size: {size_text}"))?;
        data = &data[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if data.len() < size {
            return Err("truncated chunk body".to_string());
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_chunked_body() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let response = parse_http_response(raw).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"hello world");
    }

    #[test]
    fn parses_a_binary_body_without_loss() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n\x00\xff\x80\x01";
        let response = parse_http_response(raw).unwrap();
        assert_eq!(response.body, vec![0x00, 0xff, 0x80, 0x01]);
    }

    #[test]
    fn parses_a_redirect_location() {
        let raw = b"HTTP/1.1 302 Found\r\nLocation: https://rdap.arin.net/registry/ip/140.82.121.4\r\nContent-Length: 0\r\n\r\n";
        let response = parse_http_response(raw).unwrap();
        assert_eq!(response.status, 302);
        assert_eq!(
            response.location.as_deref(),
            Some("https://rdap.arin.net/registry/ip/140.82.121.4")
        );
    }

    #[test]
    fn resolves_relative_redirects_against_the_current_host() {
        assert_eq!(
            resolve_location("https://rdap.org/ip/1.2.3.4", "/registry/ip/1.2.3.4").unwrap(),
            "https://rdap.org/registry/ip/1.2.3.4"
        );
        assert_eq!(
            resolve_location("https://rdap.org/ip/1.2.3.4", "https://rdap.arin.net/x").unwrap(),
            "https://rdap.arin.net/x"
        );
        assert_eq!(
            resolve_location(
                "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat",
                "/v2fly/geoip/releases/download/202612300344/geoip.dat"
            )
            .unwrap(),
            "https://github.com/v2fly/geoip/releases/download/202612300344/geoip.dat"
        );
    }

    #[test]
    fn rejects_plain_http_urls() {
        let err = get("http://example.com/", "*/*", Duration::from_secs(1), 1024).unwrap_err();
        assert!(err.contains("only https URLs"), "{err}");
    }
}
