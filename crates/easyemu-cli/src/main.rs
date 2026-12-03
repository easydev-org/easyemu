//! easyemu daemon entry point.
//!
//! M0 STANDS UP THE PROCESS AND THE PROTOCOL, NOT THE HTTP SERVER YET. `serve` parses its flags,
//! initialises logging, reports whether KVM is present, and prints the reserved state as JSON — enough
//! to prove the binary builds and the protocol crate round-trips. M1 adds the KVM machine; M2 adds the
//! axum HTTP surface with the same paths the Go daemon serves.

use std::process::ExitCode;

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("serve") => match serve(args.collect()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("easyemu serve: {e:#}");
                ExitCode::FAILURE
            }
        },
        Some("-h" | "--help" | "help") | None => {
            print_usage();
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("easyemu: unknown command {other:?}");
            print_usage();
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    println!(
        "easyemu — a KVM microvm/q35 daemon\n\
         \n\
         USAGE:\n  \
         easyemu serve --work DIR [--http :8080]\n"
    );
}

fn serve(args: Vec<String>) -> anyhow::Result<()> {
    let mut work: Option<String> = None;
    let mut http = "127.0.0.1:8080".to_string();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--work" => work = it.next(),
            "--http" => http = it.next().unwrap_or(http),
            other => anyhow::bail!("unknown flag {other:?}"),
        }
    }
    let work = work.ok_or_else(|| anyhow::anyhow!("serve: --work is required"))?;

    tracing::info!(work = %work, http = %http, kvm = easyemu_vmm::kvm_available(),
        "easyemu daemon starting (M0)");

    // Prove the protocol crate is wired: emit a State the way /api/state will.
    let state = easyemu_protocol::State {
        status: "idle".into(),
        message: Some("M0 skeleton: HTTP surface lands in M2".into()),
        ..Default::default()
    };
    println!("{}", serde_json::to_string_pretty(&state)?);
    Ok(())
}
