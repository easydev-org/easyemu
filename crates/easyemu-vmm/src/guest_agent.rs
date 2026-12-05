//! Host-side client for the in-guest `easyvm-agent` (github.com/easydev-org/easyvm-agent).
//!
//! WHY A FORWARD HTTP CLIENT: our network model gives the guest a real, reachable IP on the bridge
//! (e.g. 172.30.1.2). With a real TAP the host can dial the guest directly, so the simplest, most
//! portable agent transport is the agent's own HTTP server (`:47590`) — no reverse channel, no
//! per-port DNAT. This is the transport that works whenever the guest is reachable, which is exactly
//! our TAP scenario. (easyvm's daemon uses a reverse channel only because its guests sit behind NAT.)
//!
//! THE API (agent main.go): GET /healthz, POST /exec {argv|sh, timeout} -> {code,stdout,stderr},
//! GET /files?path=, GET/PUT /file?path=, POST /shutdown. An optional `X-Agent-Token` gates all but
//! /healthz. This client wraps the operations a host needs to drive a guest: run a command, read and
//! write a file, list a directory.
//!
//! SCOPE: no async runtime. These calls are one-shot request/response over std TcpStream, with a
//! connect+read timeout so a wedged guest cannot hang the caller forever.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

/// Default agent port (agent `defaultPort = 47590`).
pub const DEFAULT_PORT: u16 = 47590;

#[derive(Debug, Clone)]
pub struct AgentClient {
    addr: SocketAddr,
    token: String,
    timeout: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecResult {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// One directory entry from `GET /files?path=`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    pub name: String,
    pub size: i64,
    pub mode: String,
    pub is_dir: bool,
    pub symlink: bool,
}

/// The health report from `GET /healthz`: `{ok, root, version}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Health {
    pub ok: bool,
    pub root: bool,
    pub version: String,
}

#[derive(Debug)]
pub enum AgentError {
    Io(String),
    Http(u16, String),
    BadResponse(String),
}

impl std::fmt::Display for AgentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AgentError::Io(e) => write!(f, "agent io: {e}"),
            AgentError::Http(code, b) => write!(f, "agent http {code}: {b}"),
            AgentError::BadResponse(e) => write!(f, "agent bad response: {e}"),
        }
    }
}
impl std::error::Error for AgentError {}

impl AgentClient {
    /// `host` is the guest's IP on the bridge (e.g. "172.30.1.2"). `port` 0 => default 47590.
    pub fn new(host: &str, port: u16) -> Result<AgentClient, AgentError> {
        let port = if port == 0 { DEFAULT_PORT } else { port };
        let addr = format!("{host}:{port}")
            .parse::<SocketAddr>()
            .map_err(|e| AgentError::Io(format!("bad agent address {host}:{port}: {e}")))?;
        Ok(AgentClient {
            addr,
            token: String::new(),
            timeout: Duration::from_secs(30),
        })
    }

    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        self.token = token.into();
        return_self(self)
    }
    pub fn with_timeout(mut self, d: Duration) -> Self {
        self.timeout = d;
        self
    }

    /// Poll /healthz until the agent answers or `deadline` elapses. Returns Ok once reachable.
    pub fn wait_ready(&self, deadline: Duration) -> Result<(), AgentError> {
        let start = std::time::Instant::now();
        let mut last = String::new();
        while start.elapsed() < deadline {
            match self.get_healthz() {
                Ok(()) => return Ok(()),
                Err(e) => {
                    last = e.to_string();
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
        }
        Err(AgentError::Io(format!(
            "agent not ready after {deadline:?}: {last}"
        )))
    }

    fn get_healthz(&self) -> Result<(), AgentError> {
        match self.request("GET", "/healthz", &[], None) {
            Ok((200, _)) => Ok(()),
            Ok((c, b)) => Err(AgentError::Http(
                c,
                String::from_utf8_lossy(&b).into_owned(),
            )),
            Err(e) => Err(e),
        }
    }

    /// `GET /healthz` parsed into `{ok, root, version}`.
    pub fn health(&self) -> Result<Health, AgentError> {
        let (status, body) = self.request("GET", "/healthz", &[], None)?;
        if status != 200 {
            return Err(AgentError::Http(
                status,
                String::from_utf8_lossy(&body).into_owned(),
            ));
        }
        let text = String::from_utf8_lossy(&body);
        Ok(Health {
            ok: json_find_bool(&text, "\"ok\"").unwrap_or(false),
            root: json_find_bool(&text, "\"root\"").unwrap_or(false),
            version: json_find_string(&text, "\"version\"")
                .map(|s| json_unescape(&s))
                .unwrap_or_default(),
        })
    }

    /// Run a shell line inside the guest (`/bin/sh -c`) and return its exit code + captured output.
    pub fn exec_sh(&self, sh: &str, timeout_secs: u32) -> Result<ExecResult, AgentError> {
        let body = format!(
            "{{\"sh\":{},\"timeout\":{}}}",
            json_escape(sh),
            timeout_secs
        );
        self.exec_body(&body)
    }

    /// Run an argv inside the guest.
    pub fn exec_argv(&self, argv: &[&str], timeout_secs: u32) -> Result<ExecResult, AgentError> {
        let arr: Vec<String> = argv.iter().map(|a| json_escape(a)).collect();
        let body = format!(
            "{{\"argv\":[{}],\"timeout\":{}}}",
            arr.join(","),
            timeout_secs
        );
        self.exec_body(&body)
    }

    fn exec_body(&self, body: &str) -> Result<ExecResult, AgentError> {
        let (status, resp) = self.request(
            "POST",
            "/exec",
            &[("Content-Type", "application/json")],
            Some(body.as_bytes()),
        )?;
        if status != 200 {
            return Err(AgentError::Http(
                status,
                String::from_utf8_lossy(&resp).into_owned(),
            ));
        }
        let text = String::from_utf8_lossy(&resp);
        // Parse {code, stdout, stderr}. The agent escapes strings as JSON, so decode `\/`, `\"`, etc.
        let code = json_find_i64(&text, "\"code\"").unwrap_or(-1) as i32;
        let stdout = json_find_string(&text, "\"stdout\"")
            .map(|s| json_unescape(&s))
            .unwrap_or_default();
        let stderr = json_find_string(&text, "\"stderr\"")
            .map(|s| json_unescape(&s))
            .unwrap_or_default();
        Ok(ExecResult {
            code,
            stdout,
            stderr,
        })
    }

    /// Read a file from the guest (`GET /file?path=`). Returns RAW bytes (binary-safe).
    pub fn read_file(&self, path: &str) -> Result<Vec<u8>, AgentError> {
        let (status, body) = self.request(
            "GET",
            &format!("/file?path={}", url_encode(path)),
            &[],
            None,
        )?;
        if status != 200 {
            return Err(AgentError::Http(
                status,
                String::from_utf8_lossy(&body).into_owned(),
            ));
        }
        Ok(body)
    }

    /// Write a file into the guest (`PUT /file?path=`). The agent creates parent dirs (mode 0755) and
    /// writes 0644.
    pub fn write_file(&self, path: &str, data: &[u8]) -> Result<(), AgentError> {
        let (status, body) = self.request(
            "PUT",
            &format!("/file?path={}", url_encode(path)),
            &[],
            Some(data),
        )?;
        if status != 200 && status != 201 {
            return Err(AgentError::Http(
                status,
                String::from_utf8_lossy(&body).into_owned(),
            ));
        }
        Ok(())
    }

    /// Delete a file in the guest (`DELETE /file?path=`). Missing file is not an error (the agent
    /// returns 200 with `{removed: ...}` even if it did not exist).
    pub fn delete_file(&self, path: &str) -> Result<(), AgentError> {
        let (status, body) = self.request(
            "DELETE",
            &format!("/file?path={}", url_encode(path)),
            &[],
            None,
        )?;
        if status != 200 {
            return Err(AgentError::Http(
                status,
                String::from_utf8_lossy(&body).into_owned(),
            ));
        }
        Ok(())
    }

    /// List a directory in the guest (`GET /files?path=`). Returns `{path, entries:[...]}`.
    pub fn list_dir(&self, path: &str) -> Result<Vec<FileEntry>, AgentError> {
        let (status, body) = self.request(
            "GET",
            &format!("/files?path={}", url_encode(path)),
            &[],
            None,
        )?;
        if status != 200 {
            return Err(AgentError::Http(
                status,
                String::from_utf8_lossy(&body).into_owned(),
            ));
        }
        Ok(parse_entries(&String::from_utf8_lossy(&body)))
    }

    /// Ask the guest to power off (`POST /shutdown`). The agent replies immediately and runs the
    /// platform's shutdown/poweroff a moment later; this returns after the reply, not after poweroff.
    pub fn shutdown(&self) -> Result<(), AgentError> {
        let (status, body) = self.request("POST", "/shutdown", &[], None)?;
        if status != 200 {
            return Err(AgentError::Http(
                status,
                String::from_utf8_lossy(&body).into_owned(),
            ));
        }
        Ok(())
    }

    /// Low-level one-shot HTTP/1.1 request. Returns `(status, raw-body-bytes)` — raw so file bodies
    /// (which may be binary) survive. We send `Connection: close` and read to EOF, so a response
    /// without a chunked body still terminates.
    fn request(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), AgentError> {
        let mut s = TcpStream::connect_timeout(&self.addr, self.timeout)
            .map_err(|e| AgentError::Io(format!("connect {}: {e}", self.addr)))?;
        s.set_read_timeout(Some(self.timeout)).ok();
        s.set_write_timeout(Some(self.timeout)).ok();
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            self.addr
        );
        if !self.token.is_empty() {
            head.push_str(&format!("X-Agent-Token: {}\r\n", self.token));
        }
        for (k, v) in headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        if let Some(b) = body {
            head.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        head.push_str("\r\n");
        s.write_all(head.as_bytes())
            .map_err(|e| AgentError::Io(e.to_string()))?;
        if let Some(b) = body {
            s.write_all(b).map_err(|e| AgentError::Io(e.to_string()))?;
        }
        s.flush().ok();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw)
            .map_err(|e| AgentError::Io(e.to_string()))?;
        parse_http_response(&raw)
    }
}

// Small helper so `with_token` can be chainable without a `mut self` binding dance.
fn return_self(c: AgentClient) -> AgentClient {
    c
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>), AgentError> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| AgentError::BadResponse("no header terminator".into()))?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| AgentError::BadResponse(format!("bad status line {status_line:?}")))?;
    let body = raw[split + 4..].to_vec();
    // De-chunk if the server used chunked encoding (the Go stdlib does not for fixed-size bodies, but
    // be tolerant).
    let body = if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        dechunk(&body)
    } else {
        body
    };
    Ok((status, body))
}

fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        match b.windows(2).position(|w| w == b"\r\n") {
            Some(nl) => {
                let size = std::str::from_utf8(&b[..nl])
                    .ok()
                    .and_then(|s| usize::from_str_radix(s.trim(), 16).ok())
                    .unwrap_or(0);
                b = &b[nl + 2..];
                if size == 0 {
                    break;
                }
                let take = size.min(b.len());
                out.extend_from_slice(&b[..take]);
                b = if b.len() >= take + 2 {
                    &b[take + 2..]
                } else {
                    &[]
                };
            }
            None => break,
        }
    }
    out
}

fn json_find_bool(s: &str, key: &str) -> Option<bool> {
    let i = s.find(key)? + key.len();
    let rest = s[i..].trim_start_matches([':', ' ']);
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

/// Parse the `entries:[{name,size,mode,is_dir,symlink},...]` array out of a `/files` response. The
/// agent emits a flat object per entry; we scan each `{...}` block. Small, tolerant, no serde dep.
fn parse_entries(body: &str) -> Vec<FileEntry> {
    let mut out = Vec::new();
    let Some(start) = body.find("\"entries\"") else {
        return out;
    };
    let arr = &body[start..];
    let Some(open) = arr.find('[') else {
        return out;
    };
    let bytes = arr.as_bytes();
    let mut i = open + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'}' => {
                i += 1;
            }
            b'{' => {
                let end = match find_obj_end(&arr[i..]) {
                    Some(n) => i + n,
                    None => break,
                };
                let obj = &arr[i..end];
                out.push(FileEntry {
                    name: json_find_string(obj, "\"name\"")
                        .map(|s| json_unescape(&s))
                        .unwrap_or_default(),
                    size: json_find_i64(obj, "\"size\"").unwrap_or(0),
                    mode: json_find_string(obj, "\"mode\"")
                        .map(|s| json_unescape(&s))
                        .unwrap_or_default(),
                    is_dir: json_find_bool(obj, "\"is_dir\"").unwrap_or(false),
                    symlink: json_find_bool(obj, "\"symlink\"").unwrap_or(false),
                });
                i = end;
            }
            b']' => break,
            _ => i += 1,
        }
    }
    out
}

/// Given a slice starting at `{`, return the index just past its matching `}` (string-aware).
fn find_obj_end(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if in_str {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == b'"' {
                in_str = false;
            }
        } else {
            match c {
                b'"' => in_str = true,
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(i + 1);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn url_encode(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                o.push(b as char)
            }
            _ => o.push_str(&format!("%{b:02X}")),
        }
    }
    o
}

fn json_escape(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn json_find_i64(s: &str, key: &str) -> Option<i64> {
    let i = s.find(key)? + key.len();
    let rest = s[i..].trim_start_matches([':', ' ']);
    let end = rest
        .find(|c: char| !(c.is_ascii_digit() || c == '-'))
        .unwrap_or(rest.len());
    rest[..end].parse().ok()
}

/// Find a JSON string value for `key` (the raw inner text, still escaped). Does not handle braces in
/// strings beyond stopping at the closing quote of the value.
fn json_find_string(s: &str, key: &str) -> Option<String> {
    let i = s.find(key)? + key.len();
    let rest = s[i..].trim_start_matches([':', ' ']);
    let rest = rest.strip_prefix('"')?;
    let mut end = 0;
    let bytes = rest.as_bytes();
    while end < bytes.len() {
        if bytes[end] == b'\\' {
            end += 2;
            continue;
        }
        if bytes[end] == b'"' {
            break;
        }
        end += 1;
    }
    Some(rest[..end].to_string())
}

fn json_unescape(s: &str) -> String {
    let mut o = String::new();
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            o.push(c);
            continue;
        }
        match it.next() {
            Some('n') => o.push('\n'),
            Some('r') => o.push('\r'),
            Some('t') => o.push('\t'),
            Some('"') => o.push('"'),
            Some('\\') => o.push('\\'),
            Some('/') => o.push('/'),
            Some('u') => {
                let hex: String = it.by_ref().take(4).collect();
                if let Ok(cp) = u32::from_str_radix(&hex, 16) {
                    if let Some(ch) = char::from_u32(cp) {
                        o.push(ch);
                    }
                }
            }
            Some(other) => o.push(other),
            None => {}
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_and_unescapes() {
        let s = "a\"b\\c\nd\te";
        let esc = json_escape(s);
        assert_eq!(esc, "\"a\\\"b\\\\c\\nd\\te\"");
        // find_string works on a synthetic object
        let obj = "{\"code\":0,\"stdout\":\"hi\\nthere\",\"stderr\":\"\"}";
        assert_eq!(json_find_i64(obj, "\"code\""), Some(0));
        let raw = json_find_string(obj, "\"stdout\"").unwrap();
        assert_eq!(json_unescape(&raw), "hi\nthere");
    }

    #[test]
    fn finds_negative_code_and_missing() {
        let obj = "{\"code\":127,\"stdout\":\"\",\"stderr\":\"nope\"}";
        assert_eq!(json_find_i64(obj, "\"code\""), Some(127));
        assert_eq!(json_find_i64(obj, "\"missing\""), None);
    }

    #[test]
    fn parses_http_response_and_dechunks() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
        let (s, b) = parse_http_response(raw).unwrap();
        assert_eq!(s, 200);
        assert_eq!(b, b"hi");
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
        let (s, b) = parse_http_response(chunked).unwrap();
        assert_eq!(s, 200);
        assert_eq!(b, b"abc");
    }

    #[test]
    fn parses_files_entries() {
        let body = r#"{"path":"/","entries":[{"name":"a","size":3,"mode":"-rw-r--r--","is_dir":false,"symlink":false},{"name":"d","size":4096,"mode":"drwxr-xr-x","is_dir":true,"symlink":false}]}"#;
        let es = parse_entries(body);
        assert_eq!(es.len(), 2);
        assert_eq!(es[0].name, "a");
        assert_eq!(es[0].size, 3);
        assert!(!es[0].is_dir);
        assert_eq!(es[1].name, "d");
        assert!(es[1].is_dir);
    }

    #[test]
    fn parses_health_bool_fields() {
        let body = r#"{"ok":true,"root":true,"version":"1.2.3"}"#;
        assert_eq!(json_find_bool(body, "\"ok\""), Some(true));
        assert_eq!(json_find_bool(body, "\"root\""), Some(true));
        assert_eq!(
            json_unescape(&json_find_string(body, "\"version\"").unwrap()),
            "1.2.3"
        );
        assert_eq!(json_find_bool(r#"{"ok":false}"#, "\"ok\""), Some(false));
    }

    #[test]
    fn binary_file_body_is_preserved() {
        // A response body with non-UTF8 bytes must survive parse_http_response unchanged.
        let mut raw = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n".to_vec();
        raw.extend_from_slice(&[0x00, 0xff, 0x80, 0x01]);
        let (s, b) = parse_http_response(&raw).unwrap();
        assert_eq!(s, 200);
        assert_eq!(b, vec![0x00, 0xff, 0x80, 0x01]);
    }

    #[test]
    fn url_encodes_specials() {
        assert_eq!(url_encode("/tmp/a b"), "/tmp/a%20b");
        assert_eq!(url_encode("/etc/passwd"), "/etc/passwd");
    }
}
