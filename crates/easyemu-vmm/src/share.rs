//! A tiny host-side HTTP file share, modelled on easyvm's `/shared/` (SMB was rejected there for a
//! good reason: FreeBSD's base system cannot mount SMB2/3, and every other guest needs a client
//! package). HTTP is the one transport every guest already has:
//!
//!   linux/bsd   curl -fsS http://<host>:<port>/shared/x -o /tmp/x
//!   macos       the same curl
//!   windows     Invoke-WebRequest http://<host>:<port>/shared/x -OutFile x
//!
//! So the guest pulls a file with what it ships, no mount, no kernel module, no privilege.
//!
//! ENDPOINTS
//!   GET  /shared/<name>        download a file from the share directory
//!   GET  /shared/              directory index (plain text, one name per line)
//!   PUT  /shared/<name>        upload/overwrite a file (raw body) — used to seed scripts
//!   GET  /healthz              liveness
//!
//! SCOPE / SAFETY: paths are confined to the share directory (a `..` or absolute path is rejected, not
//! normalised-and-hoped-for), the listener defaults to the bridge address so only the guest (or this
//! netns) can reach it, and there is no directory listing leak beyond the share dir. This is a
//! deliberately small surface: the goal is "hand the guest a file", not a general web server.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Start the share server on `listen` serving files from `dir`. Returns the bound address once the
/// listener is up (the accept loop runs on a background thread).
pub fn spawn(listen: &str, dir: PathBuf) -> std::io::Result<std::net::SocketAddr> {
    std::fs::create_dir_all(&dir)?;
    let listener = TcpListener::bind(listen)?;
    let addr = listener.local_addr()?;
    let root = Arc::new(std::fs::canonicalize(&dir).unwrap_or(dir));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            match stream {
                Ok(s) => {
                    let root = root.clone();
                    std::thread::spawn(move || {
                        if let Err(e) = serve(s, &root) {
                            tracing::debug!(err = %e, "share connection closed");
                        }
                    });
                }
                Err(e) => tracing::debug!(err = %e, "share accept failed"),
            }
        }
    });
    Ok(addr)
}

fn serve(mut s: TcpStream, root: &Path) -> std::io::Result<()> {
    if let Ok(peer) = s.peer_addr() {
        tracing::info!(%peer, "share: accepted connection");
    }
    // Read the request head (until CRLFCRLF). Small cap so a hostile client cannot grow unbounded.
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let n = s.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        head.extend_from_slice(&buf[..n]);
        if head.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if head.len() > 64 * 1024 {
            return respond(&mut s, 431, "text/plain", b"request head too large");
        }
    }
    let head_str = String::from_utf8_lossy(&head);
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    if method == "GET" && (target == "/healthz" || target == "/healthz/") {
        return respond(&mut s, 200, "text/plain", b"ok\n");
    }
    // Process metrics/status, served on the same listener (a supervisor scrapes /metrics). These come
    // from the lock-free counters the vCPU-exit path bumps; rendering is the only cost.
    if method == "GET" && target == "/metrics" {
        let body = crate::metrics::global().render_prometheus();
        return respond(&mut s, 200, "text/plain; version=0.0.4", body.as_bytes());
    }
    if method == "GET" && target == "/status" {
        let body = crate::metrics::global().render_status();
        return respond(&mut s, 200, "text/plain", body.as_bytes());
    }

    // Everything else lives under /shared/.
    let name = match target.strip_prefix("/shared/") {
        Some(n) => n,
        None if target == "/shared" => "",
        None => {
            return respond(
                &mut s,
                404,
                "text/plain",
                b"not found; try /shared/<file>\n",
            )
        }
    };
    // Strip any query string (clients sometimes append cache-busters).
    let name = name.split('?').next().unwrap_or("");
    let path = match safe_join(root, name) {
        Some(p) => p,
        None => return respond(&mut s, 400, "text/plain", b"invalid path\n"),
    };

    match method {
        "GET" | "HEAD" => {
            if path.is_dir() {
                let mut body = String::new();
                if let Ok(rd) = std::fs::read_dir(&path) {
                    for e in rd.flatten() {
                        body.push_str(&e.file_name().to_string_lossy());
                        body.push('\n');
                    }
                }
                return respond(&mut s, 200, "text/plain; charset=utf-8", body.as_bytes());
            }
            match std::fs::read(&path) {
                Ok(bytes) => respond(&mut s, 200, "application/octet-stream", &bytes),
                Err(_) => respond(&mut s, 404, "text/plain", b"no such file\n"),
            }
        }
        "PUT" | "POST" => {
            // Body length from Content-Length (we do not implement chunked transfer-encoding).
            let clen = parse_content_length(&head_str).unwrap_or(0);
            if clen == 0 {
                return respond(&mut s, 411, "text/plain", b"Content-Length required\n");
            }
            let body_start = head
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map(|p| p + 4)
                .unwrap_or(head.len());
            let mut body = Vec::with_capacity(clen);
            body.extend_from_slice(&head[body_start.min(head.len())..]);
            while body.len() < clen {
                let n = s.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&buf[..n]);
            }
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            match std::fs::write(&path, &body[..body.len().min(clen)]) {
                Ok(()) => respond(&mut s, 201, "text/plain", b"stored\n"),
                Err(e) => respond(
                    &mut s,
                    500,
                    "text/plain",
                    format!("write failed: {e}\n").as_bytes(),
                ),
            }
        }
        _ => respond(&mut s, 405, "text/plain", b"method not allowed\n"),
    }
}

fn parse_content_length(head: &str) -> Option<usize> {
    for line in head.split("\r\n") {
        let lower = line.to_ascii_lowercase();
        if let Some(idx) = lower.find("content-length:") {
            if idx == 0 {
                return line[idx + "content-length:".len()..].trim().parse().ok();
            }
        }
    }
    None
}

/// Resolve `name` under `root`, refusing anything that escapes it. `..`, absolute paths and symlink
/// escapes are rejected by joining then checking the canonical prefix.
fn safe_join(root: &Path, name: &str) -> Option<PathBuf> {
    let rel = name.trim_start_matches('/');
    if rel.is_empty() {
        return Some(root.to_path_buf());
    }
    // Reject any component that is `..` outright (do not rely on canonicalize to catch it, since the
    // target may not exist for a PUT).
    if rel.split('/').any(|c| c == "..") {
        return None;
    }
    let joined = root.join(rel);
    // For existing paths, confirm the canonical form is still under root (catches symlink escapes).
    if joined.exists() {
        if let Ok(canon) = std::fs::canonicalize(&joined) {
            if !canon.starts_with(root) {
                return None;
            }
            return Some(canon);
        }
    }
    Some(joined)
}

fn respond(s: &mut TcpStream, status: u16, ctype: &str, body: &[u8]) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        411 => "Length Required",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        _ => "OK",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes())?;
    s.write_all(body)?;
    s.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_join_confines_to_root() {
        let root = Path::new("/srv/share");
        assert_eq!(
            safe_join(root, "a/b.txt"),
            Some(PathBuf::from("/srv/share/a/b.txt"))
        );
        assert_eq!(safe_join(root, "../etc/passwd"), None);
        assert_eq!(safe_join(root, "a/../../etc/passwd"), None);
        assert!(safe_join(root, "/etc/passwd")
            .map(|p| p.starts_with("/srv/share"))
            .unwrap_or(true));
    }

    #[test]
    fn parses_content_length() {
        let head = "PUT /shared/x HTTP/1.1\r\nHost: h\r\nContent-Length: 42\r\n\r\n";
        assert_eq!(parse_content_length(head), Some(42));
        assert_eq!(parse_content_length("GET / HTTP/1.1\r\n\r\n"), None);
    }
}
