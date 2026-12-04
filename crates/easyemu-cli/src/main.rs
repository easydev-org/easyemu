//! easyemu daemon entry point.
//!
//! M1: `easyemu run --config FILE` loads easyemu's own machine config (TOML), validates it, builds a
//! microvm on KVM, and runs the vCPU until the guest halts — capturing serial to `console.log`. This
//! is the first milestone that BOOTS a guest. The built-in VNC/display and the input protocol land in
//! later milestones; the pc/UEFI machine is its own path.

use std::process::ExitCode;

use easyemu_config::MachineConfig;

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
        "easyemu — a KVM microvm/pc daemon\n\nUSAGE:\n  easyemu run --config machine.toml\n"
    );
}

fn run(args: Vec<String>) -> anyhow::Result<()> {
    let mut config_path: Option<String> = None;
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--config" => config_path = it.next(),
            other => anyhow::bail!("unknown flag {other:?}"),
        }
    }
    let path = config_path.ok_or_else(|| anyhow::anyhow!("run: --config is required"))?;
    let text = std::fs::read_to_string(&path)?;
    let config = MachineConfig::from_toml(&text)?;
    tracing::info!(machine = ?config.machine, memory_mib = config.memory_mib, vcpus = config.vcpus,
        "loaded config");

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
    if std::env::var("EASYEMU_NO_BOOT").is_ok() {
        // Diagnostic: hold the fully-built VMM idle without running the vCPU, so its own memory
        // footprint can be measured with the guest RAM still untouched (lazy mmap). Sleeps forever.
        tracing::info!("EASYEMU_NO_BOOT: VM built, vCPU not started; idling for footprint measurement");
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
    vm.run()?;
    Ok(())
}
