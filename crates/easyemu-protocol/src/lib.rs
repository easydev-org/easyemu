//! The wire protocol shared by the easyemu daemon and its clients.
//!
//! THIS IS THE JSON CONTRACT, AND IT IS A DROP-IN REPLACEMENT for the Go daemon's
//! `internal/protocol`. Every field name, every `omitempty`, and the strict refusal of unknown
//! fields are copied so a client written against the Go daemon talks to this one unchanged.
//!
//! WHY `deny_unknown_fields` MATTERS: MEASURED on the Go daemon — a `launch` that sent `{"os":...}`
//! was refused with `the body must be a Request: json: unknown field "os"` instead of silently
//! ignoring it and launching with a default. A request that is accepted but has its extra fields
//! dropped is a request whose author never learns they spelled a key wrong. The same strictness is
//! kept here on purpose (see `Request`).
//!
//! THE SHAPES BELOW ARE COPIED FROM `internal/protocol/protocol.go`, FIELD FOR FIELD.

use serde::{Deserialize, Serialize};

/// One request: the `POST /api/command` body, and also the shape the unix-socket transport carries.
///
/// EVERY FIELD IS OPTIONAL EXCEPT `command`, because a request is a tagged union over the command
/// name: `launch` reads `disk`/`args`, `click` reads `x`/`y`, `key` reads `key`, and so on. A struct
/// rather than an enum keeps the wire form exactly the Go daemon's flat object.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub command: String,

    // --- run / launch ---------------------------------------------------------------
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_disk: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vars: Option<std::collections::BTreeMap<String, String>>,

    // --- interactive surface --------------------------------------------------------
    /// `(0,0)` is the top-left pixel and a legal target, so `None` (absent) is different from `0`.
    /// `Option<i32>` keeps that distinction — the Go daemon learned this the hard way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x2: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y2: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,

    // --- launch ---------------------------------------------------------------------
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlay: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_sec: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh: Option<SshCredentials>,

    // --- recording / misc -----------------------------------------------------------
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fps: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gap_ms: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub what: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privileged: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SshCredentials {
    pub user: String,
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<i32>,
}

/// One response: the reply to every command.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Response {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<State>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screen: Option<Screen>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recording: Option<Recording>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facts: Option<std::collections::BTreeMap<String, String>>,
}

impl Response {
    pub fn ok() -> Self {
        Response { ok: true, ..Default::default() }
    }
    pub fn err(msg: impl Into<String>) -> Self {
        Response { ok: false, error: Some(msg.into()), ..Default::default() }
    }
}

/// The machine's snapshot, served by `/api/state` and on every mutating command's reply.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct State {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_index: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_count: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answered: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh: Option<String>,
    /// RFC3339 timestamp; the Go daemon emits `time.Time`. Kept as a string on the wire.
    #[serde(default)]
    pub started: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qemu: Option<QemuState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_ready: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qga_ready: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console: Option<ConsoleState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk: Option<DiskState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recording: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_ready: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame: Option<FrameState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest: Option<GuestState>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct QemuState {
    pub running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<i32>,
    pub phase: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct ConsoleState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub bytes: i64,
    pub idle_seconds: f64,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct DiskState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub allocated_mb: i64,
    pub grow_rate_mbps: f64,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct FrameState {
    pub width: i32,
    pub height: i32,
    pub age_seconds: f64,
    pub changed: bool,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct GuestState {
    pub phase: String,
    pub since_seconds: f64,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Screen {
    pub path: String,
    pub width: i32,
    pub height: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub png: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Recording {
    pub path: String,
    pub frames: i32,
    pub seconds: f64,
}

/// The command names, copied from the Go daemon so a client's string literals are unchanged.
pub mod command {
    pub const CLICK: &str = "click";
    pub const DOUBLE: &str = "double";
    pub const DRAG: &str = "drag";
    pub const MOVE: &str = "move";
    pub const KEY: &str = "key";
    pub const TYPE: &str = "type";
    pub const SCREENSHOT: &str = "screenshot";
    pub const STATE: &str = "state";
    pub const STOP: &str = "stop";
    pub const CREATE: &str = "create";
    pub const DESTROY: &str = "destroy";
    pub const LAUNCH: &str = "launch";
    pub const SSH: &str = "ssh";
    pub const QGA: &str = "qga";
    pub const START_RECORDING: &str = "startrecording";
    pub const STOP_RECORDING: &str = "stoprecording";
    pub const ACPI: &str = "acpi";
    pub const FACTS: &str = "facts";
    pub const SNAPSHOT: &str = "snapshot";
    pub const ADB: &str = "adb";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_roundtrips_and_keeps_known_fields() {
        let j = r#"{"command":"launch","disk":"/disks/x.raw","args":["-m","1536"],
                    "overlay":false,"timeout_sec":30}"#;
        let r: Request = serde_json::from_str(j).unwrap();
        assert_eq!(r.command, "launch");
        assert_eq!(r.disk.as_deref(), Some("/disks/x.raw"));
        assert_eq!(r.args.as_ref().unwrap().len(), 2);
        assert_eq!(r.overlay, Some(false));
    }

    #[test]
    fn unknown_field_is_refused_like_the_go_daemon() {
        // `os` was the field the Go daemon refused with `json: unknown field "os"`. Here it is a known
        // field, so use a genuinely unknown one.
        let j = r#"{"command":"launch","bogus_field":1}"#;
        let e = serde_json::from_str::<Request>(j).unwrap_err();
        assert!(e.to_string().contains("unknown field"), "got: {e}");
    }

    #[test]
    fn click_zero_zero_is_present_not_absent() {
        let r: Request = serde_json::from_str(r#"{"command":"click","x":0,"y":0}"#).unwrap();
        assert_eq!(r.x, Some(0));
        assert_eq!(r.y, Some(0));
    }

    #[test]
    fn state_omits_none_and_serializes_status() {
        let s = State { status: "idle".into(), ..Default::default() };
        let j = serde_json::to_string(&s).unwrap();
        assert!(j.contains("\"status\":\"idle\""));
        assert!(!j.contains("qemu"), "None fields must be omitted: {j}");
    }

    #[test]
    fn response_helpers() {
        assert!(Response::ok().ok);
        let e = Response::err("boom");
        assert!(!e.ok && e.error.as_deref() == Some("boom"));
    }
}
