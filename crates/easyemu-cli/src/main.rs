//! easyemu daemon entry point.
//!
//! M1: `easyemu run --config FILE` loads easyemu's own machine config (TOML), validates it, builds a
//! microvm on KVM, and runs the vCPU until the guest halts — capturing serial to `console.log`. This
//! is the first milestone that BOOTS a guest. The built-in VNC/display and the input protocol land in
//! later milestones; the pc/UEFI machine is its own path.

use std::process::ExitCode;

use easyemu_config::MachineConfig;

mod daemon;

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("run") => match run(args.collect()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("easyemu run: {e:#}");
                ExitCode::FAILURE
            }
        },
        Some("serve") => match serve(args.collect()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("easyemu serve: {e:#}");
                ExitCode::FAILURE
            }
        },
        Some("agent") => match agent(args.collect()) {
            Ok(code) => ExitCode::from(code as u8),
            Err(e) => {
                eprintln!("easyemu agent: {e:#}");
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

/// `easyemu serve --config machine.toml --listen 127.0.0.1:8080` — run the VM and expose an HTTP
/// control plane (a drop-in-shaped subset of easyvm's daemon API: POST /api/command, GET /api/state,
/// /api/screen.png). The VM runs on a worker thread; the HTTP thread drives it via shared handles.
fn serve(args: Vec<String>) -> anyhow::Result<()> {
    let mut config_path: Option<String> = None;
    let mut listen = "127.0.0.1:8080".to_string();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--config" => config_path = it.next(),
            "--listen" => listen = it.next().ok_or_else(|| anyhow::anyhow!("--listen needs a value"))?,
            other => anyhow::bail!("unknown flag {other:?}"),
        }
    }
    let path = config_path.ok_or_else(|| anyhow::anyhow!("serve: --config is required"))?;
    let text = std::fs::read_to_string(&path)?;
    let config = MachineConfig::from_toml(&text)?;
    tracing::info!(machine = ?config.machine, "serve: loaded config");
    easyemu_vmm::install_signal_handlers();
    if !easyemu_vmm::kvm_available() {
        anyhow::bail!("KVM is not available (/dev/kvm missing)");
    }
    let mut vm = match config.machine {
        easyemu_config::MachineKind::Pc => {
            if config.kernel.is_some() { easyemu_vmm::MicroVm::create_pc_kernel(&config)? }
            else { easyemu_vmm::MicroVm::create_pc(&config)? }
        }
        easyemu_config::MachineKind::Microvm => easyemu_vmm::MicroVm::create(&config)?,
    };
    // Capture the control handles BEFORE the VM moves to the run thread.
    let input = vm.input_queue();
    let fb = vm.display_fb();
    let (ram_host, ram_len) = vm.ram_region();
    let vnc = config.display.as_ref().map(|d| d.vnc.clone());
    // Guest agent address: the guest's bridge IP is unknown to us generically; the share/net config
    // points at the host bridge. We expose the agent only if the caller set net + the guest IP is
    // derivable. For now leave agent_addr None unless a metrics/share host hints it; the `/api/command
    // agent` path reports "no guest agent configured" cleanly.
    let agent_addr: Option<String> = None;
    let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let control = std::sync::Arc::new(daemon::VmControl {
        input,
        fb,
        agent_addr,
        running: running.clone(),
        started: std::time::SystemTime::now(),
        vnc: vnc.clone(),
        ram: if ram_host != 0 { Some((ram_host, ram_len)) } else { None },
    });

    // Start the display/share/metrics listeners (so the daemon's screenshot has a framebuffer and the
    // guest has its network/share, same as `run`).
    if let Some(disp) = &config.display {
        if let Some(fb) = &control.fb {
            let _ = easyemu_vmm::vnc::spawn_with_input(&disp.vnc, fb.clone(), control.input.clone());
        }
    }
    if let Some(sh) = &config.share {
        let _ = easyemu_vmm::share::spawn(&sh.listen, std::path::PathBuf::from(&sh.dir));
    }
    if let Some(m) = &config.metrics {
        let _ = easyemu_vmm::share::spawn(&m.listen, std::path::PathBuf::from(&config.work_dir));
    }

    // Run the VM on a worker thread (run() blocks). When it stops, mark not-running.
    let run_running = running.clone();
    std::thread::spawn(move || {
        if let Err(e) = vm.run() {
            tracing::warn!(err = %e, "VM run ended with error");
        }
        run_running.store(false, std::sync::atomic::Ordering::SeqCst);
        tracing::info!("serve: VM run thread finished");
    });

    let d = daemon::Daemon::serve(&listen, control)?;
    tracing::info!(addr = %d.addr, "easyemu serve: control API listening (POST /api/command, GET /api/state, /api/screen.png)");
    if let Some(v) = &vnc { tracing::info!(vnc = %v, "VNC"); }
    tracing::info!("ready");
    // Block until the VM stops — via SIGTERM/SIGINT (sets SHUTDOWN, kicks the vCPU) or the daemon's
    // `stop` command (request_stop). Either way `running` flips false when the run thread exits, so the
    // process then returns and destructors flush the overlay.
    while running.load(std::sync::atomic::Ordering::SeqCst) {
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    tracing::info!("stopped");
    Ok(())
}

/// `easyemu agent` — drive the in-guest easyvm-agent over HTTP (the guest must be reachable on the
/// bridge, which our real TAP provides). Subcommands: exec, get, put, health.
///
///   easyemu agent --host 172.30.1.2 exec -- uname -a
///   easyemu agent --host 172.30.1.2 exec --sh "curl -fsS http://172.30.1.1:8080/shared/x"
///   easyemu agent --host 172.30.1.2 get /etc/os-release
///   easyemu agent --host 172.30.1.2 put /tmp/x ./local-file
///   easyemu agent --host 172.30.1.2 ls /var/log
///   easyemu agent --host 172.30.1.2 rm /tmp/x
///   easyemu agent --host 172.30.1.2 shutdown
///   easyemu agent --host 172.30.1.2 health --wait 60
fn agent(args: Vec<String>) -> anyhow::Result<i32> {
    use easyemu_vmm::guest_agent::AgentClient;
    use std::time::Duration;
    let mut host = String::new();
    let mut port: u16 = 0;
    let mut token = String::new();
    let mut rest: Vec<String> = Vec::new();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--host" => host = it.next().ok_or_else(|| anyhow::anyhow!("--host needs a value"))?,
            "--port" => port = it.next().ok_or_else(|| anyhow::anyhow!("--port needs a value"))?.parse()?,
            "--token" => token = it.next().ok_or_else(|| anyhow::anyhow!("--token needs a value"))?,
            other => { rest.push(other.to_string()); rest.extend(it); break; }
        }
    }
    if host.is_empty() { anyhow::bail!("--host <guest-ip> is required"); }
    let sub = rest.first().map(|s| s.as_str()).unwrap_or("");
    let mut client = AgentClient::new(&host, port)?;
    if !token.is_empty() { client = client.with_token(token); }
    match sub {
        "health" => {
            let wait = rest.get(1).and_then(|s| s.parse().ok()).unwrap_or(30u64);
            client.wait_ready(Duration::from_secs(wait)).map_err(|e| anyhow::anyhow!("{e}"))?;
            match client.health() {
                Ok(h) => println!("agent at {host} reachable: root={} version={}", h.root, h.version),
                Err(_) => println!("agent at {host} reachable"),
            }
            Ok(0)
        }
        "exec" => {
            // after "exec": either "--sh <line>" or "--" argv...
            let mut i = 1;
            let (code, out, err) = if rest.get(i).map(|s| s.as_str()) == Some("--sh") {
                let sh = rest.get(i + 1).ok_or_else(|| anyhow::anyhow!("--sh needs a line"))?;
                let r = client.exec_sh(sh, 3600).map_err(|e| anyhow::anyhow!("{e}"))?;
                (r.code, r.stdout, r.stderr)
            } else {
                if rest.get(i).map(|s| s.as_str()) == Some("--") { i += 1; }
                let argv: Vec<&str> = rest[i..].iter().map(|s| s.as_str()).collect();
                if argv.is_empty() { anyhow::bail!("exec needs a command (or --sh <line>)"); }
                let r = client.exec_argv(&argv, 3600).map_err(|e| anyhow::anyhow!("{e}"))?;
                (r.code, r.stdout, r.stderr)
            };
            print!("{out}");
            if !err.is_empty() { eprint!("{err}"); }
            Ok(code)
        }
        "get" => {
            let path = rest.get(1).ok_or_else(|| anyhow::anyhow!("get needs a guest path"))?;
            let data = client.read_file(path).map_err(|e| anyhow::anyhow!("{e}"))?;
            use std::io::Write;
            std::io::stdout().write_all(&data)?;
            Ok(0)
        }
        "put" => {
            let gpath = rest.get(1).ok_or_else(|| anyhow::anyhow!("put needs <guest-path> <local-file>"))?;
            let lpath = rest.get(2).ok_or_else(|| anyhow::anyhow!("put needs <guest-path> <local-file>"))?;
            let data = std::fs::read(lpath)?;
            client.write_file(gpath, &data).map_err(|e| anyhow::anyhow!("{e}"))?;
            eprintln!("wrote {} bytes to {gpath}", data.len());
            Ok(0)
        }
        "ls" => {
            let path = rest.get(1).map(|s| s.as_str()).unwrap_or("/");
            let entries = client.list_dir(path).map_err(|e| anyhow::anyhow!("{e}"))?;
            for e in entries {
                let kind = if e.is_dir { "d" } else if e.symlink { "l" } else { "-" };
                println!("{kind} {:>12}  {}", e.size, e.name);
            }
            Ok(0)
        }
        "rm" => {
            let path = rest.get(1).ok_or_else(|| anyhow::anyhow!("rm needs a guest path"))?;
            client.delete_file(path).map_err(|e| anyhow::anyhow!("{e}"))?;
            Ok(0)
        }
        "shutdown" => {
            client.shutdown().map_err(|e| anyhow::anyhow!("{e}"))?;
            eprintln!("agent at {host}: shutdown requested");
            Ok(0)
        }
        other => anyhow::bail!("unknown agent subcommand {other:?} (exec|get|put|ls|rm|shutdown|health)"),
    }
}

fn print_usage() {
    println!(
        "easyemu — a KVM microvm/pc daemon\n\nUSAGE:\n  easyemu run --config machine.toml [--no-boot]\n  easyemu agent --host <guest-ip> exec|get|put|ls|rm|shutdown|health ...\n"
    );
}

fn run(args: Vec<String>) -> anyhow::Result<()> {
    let mut config_path: Option<String> = None;
    let mut no_boot = false;
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--config" => config_path = it.next(),
            "--no-boot" => no_boot = true,
            other => anyhow::bail!("unknown flag {other:?}"),
        }
    }
    let path = config_path.ok_or_else(|| anyhow::anyhow!("run: --config is required"))?;
    let text = std::fs::read_to_string(&path)?;
    let config = MachineConfig::from_toml(&text)?;
    tracing::info!(machine = ?config.machine, memory_mib = config.memory_mib, vcpus = config.vcpus,
        "loaded config");

    // Install SIGTERM/SIGINT handling before creating the VM, so a stop request during setup is
    // honoured (the run loop sees SHUTDOWN and returns cleanly) instead of default-terminating.
    easyemu_vmm::install_signal_handlers();

    if !easyemu_vmm::kvm_available() {
        anyhow::bail!("KVM is not available (/dev/kvm missing) - cannot boot a guest here");
    }

    let mut vm = match config.machine {
        easyemu_config::MachineKind::Pc => {
            if config.kernel.is_some() {
                easyemu_vmm::MicroVm::create_pc_kernel(&config)?
            } else {
                easyemu_vmm::MicroVm::create_pc(&config)?
            }
        }
        easyemu_config::MachineKind::Microvm => easyemu_vmm::MicroVm::create(&config)?,
    };
    tracing::info!("guest created; running until it halts (serial -> {:?})", config.serial_log);
    if no_boot {
        // Hold the fully-built VMM idle without running the vCPU, so its own memory footprint can be
        // measured with the guest RAM still untouched (lazy mmap). Sleeps forever.
        tracing::info!("--no-boot: VM built, vCPU not started; idling for footprint measurement");
        loop { std::thread::sleep(std::time::Duration::from_secs(3600)); }
    }
    if let Some(disp) = &config.display {
        match vm.display_fb() {
            Some(fb) => match easyemu_vmm::vnc::spawn_with_input(&disp.vnc, fb, vm.input_queue()) {
                Ok(addr) => tracing::info!(vnc = %addr, "built-in VNC server listening (with input)"),
                Err(e) => tracing::warn!(err = %e, listen = %disp.vnc, "VNC bind failed"),
            },
            None => tracing::warn!("display configured but no virtio-gpu framebuffer is available"),
        }
    }
    if let Some(sh) = &config.share {
        match easyemu_vmm::share::spawn(&sh.listen, std::path::PathBuf::from(&sh.dir)) {
            Ok(addr) => tracing::info!(share = %addr, dir = %sh.dir,
                "host HTTP share listening (guest: curl http://<host>:<port>/shared/<name>)"),
            Err(e) => tracing::warn!(err = %e, listen = %sh.listen, "share bind failed"),
        }
    }
    // Standalone metrics/status endpoint. Reuses the share server (which serves /metrics, /status,
    // /healthz regardless of the directory), pointed at the work_dir.
    if let Some(m) = &config.metrics {
        match easyemu_vmm::share::spawn(&m.listen, std::path::PathBuf::from(&config.work_dir)) {
            Ok(addr) => tracing::info!(metrics = %addr, "metrics endpoint listening (/metrics, /status)"),
            Err(e) => tracing::warn!(err = %e, listen = %m.listen, "metrics bind failed"),
        }
    }
    // Optional periodic metrics snapshot to the log (for a log-scraping supervisor).
    if let Some(secs) = config.metrics_interval_secs.filter(|s| *s > 0) {
        std::thread::spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_secs(secs));
            tracing::info!(status = %easyemu_vmm::metrics::global().render_status().trim_end(), "metrics");
        });
    }
    // Readiness: all listeners are bound and the VMM is about to enter the run loop. A supervisor
    // (systemd Type=notify, k8s readiness) can watch for this line; SIGTERM from here on stops cleanly.
    tracing::info!("ready");
    vm.run()?;
    tracing::info!("stopped");
    Ok(())
}
