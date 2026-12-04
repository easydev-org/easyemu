//! Generate the easyvm-agent protocol v2 Rust types from `proto/agent.proto`.
//!
//! The `.proto` is the guest agent's own definition (github.com/easydev-org/easyvm-agent), copied
//! verbatim so the wire matches byte-for-byte. prost-build turns it into typed structs; `agent_reverse`
//! uses them. Generate at build time so a `.proto` change is a single source of truth (no hand-edited
//! generated file drifting from the agent).
fn main() {
    println!("cargo:rerun-if-changed=proto/agent.proto");
    prost_build::Config::new()
        .compile_protos(&["proto/agent.proto"], &["proto"])
        .expect("compile easyvm-agent protobuf");
}
