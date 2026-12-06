//! easyemu daemon control plane — a drop-in-shaped subset of easyvm's daemon HTTP API.
//!
//! THE SHAPE (modelled on easyvm's `internal/daemon`): one process owns one VM and exposes an HTTP
//! control surface so a supervisor or client drives it with `POST /api/command {json}` instead of
//! re-launching `easyemu run` each time. This is the piece that lets easyemu replace `easyvm daemon +
//! qemu` for the operations a walkthrough uses: launch/stop, state, and the interactive surface
//! (screenshot/key/click/type).
//!
//! WHAT IS WIRE-COMPATIBLE (so an easyvm client can talk to it): `POST /api/command` takes a
//! `{command, ...}` JSON body and returns `{ok, error?, state?}`; `GET /api/state` returns the `State`;
//! `GET /api/screen.png` streams a PNG of the framebuffer. Commands implemented here:
//!   ping, state/status, launch, stop/shutdown, screenshot, key, click, double, type, move, balloon
//! Each maps onto what the VMM already exposes (input queue, framebuffer, stop flag, balloon).
//!
//! WHAT IS DELIBERATELY NOT HERE YET: journal/artifact/egress and the walkthrough ("run a .walk file")
//! engine. Those are easyvm-product surfaces, not VMM capabilities; this daemon covers the VM lifecycle
//! and interaction that a client needs to *operate* a booted machine.
//!
//! CONCURRENCY: `MicroVm::run()` blocks the calling thread, so the daemon spawns it on a worker thread
//! and shares three already-`Arc` handles with it: the input queue (key/mouse), the framebuffer
//! (screenshot), and a stop flag (via `easyemu_vmm::request_stop`). The HTTP thread never blocks.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use easyemu_config::{MachineConfig, MachineKind};
use easyemu_vmm::agent_reverse::{AgentListener, AgentSession};
use easyemu_vmm::guest_agent::AgentClient;
use easyemu_vmm::virtio_gpu::SharedFb;
use easyemu_vmm::virtio_input::InputEvent;

/// Shared control handles for one running VM. Cheap to clone into the HTTP threads.
pub struct VmControl {
    pub input: Arc<Mutex<std::collections::VecDeque<InputEvent>>>,
    pub fb: Option<SharedFb>,
    pub agent_addr: Option<String>,
    pub running: Arc<AtomicBool>,
    pub started: std::time::SystemTime,
    pub vnc: Option<String>,
    /// Guest RAM (host_base, len) so the daemon can snapshot it. None if unavailable.
    pub ram: Option<(usize, u64)>,
    /// The reverse agent listener (guest dials out to us). None when `serve` was not given an
    /// `--agent-listen` address; then the `agent` command falls back to the forward HTTP client.
    pub agent: Option<Arc<AgentListener>>,
}

/// The daemon: VM control + its bound HTTP address.
pub struct Daemon {
    /// The startup `--config` VM, if any. The live VM is in `CURRENT` (which `launch`/`stop` mutate);
    /// this keeps the initial handle alive so its run thread / fd owners are not dropped early.
    #[allow(dead_code)]
    pub control: Option<Arc<VmControl>>,
    pub addr: std::net::SocketAddr,
}

/// The CURRENT VM slot: `launch` replaces it, `stop` clears it. The startup `--config` VM is the initial
/// occupant. VM-specific commands (state/screenshot/key/…/stop/snapshot) act on whatever is current.
/// (`easyemu serve` is one-VM-at-a-time, like easyvm's single slot.)
static CURRENT: Mutex<Option<Arc<VmControl>>> = Mutex::new(None);

/// The daemon-wide reverse agent listener, shared by every VM slot (a `launch` replaces the VM but the
/// agent channel is a property of the daemon, not the guest). Set once by `serve`.
static AGENT_LISTENER: Mutex<Option<Arc<AgentListener>>> = Mutex::new(None);

/// Install the daemon-wide reverse agent listener (`serve --agent-listen`). Later `launch`ed VMs
/// inherit it in `spawn_vm`.
pub fn set_agent_listener(l: Option<Arc<AgentListener>>) {
    *AGENT_LISTENER.lock().unwrap_or_else(|e| e.into_inner()) = l;
}
fn agent_listener() -> Option<Arc<AgentListener>> {
    AGENT_LISTENER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

fn set_current(c: Arc<VmControl>) {
    *CURRENT.lock().unwrap_or_else(|e| e.into_inner()) = Some(c);
}
fn current() -> Option<Arc<VmControl>> {
    CURRENT.lock().unwrap_or_else(|e| e.into_inner()).clone()
}
fn clear_current() {
    *CURRENT.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

impl Daemon {
    /// Start the control HTTP server on `listen`, driving `control`. Returns once the listener is bound;
    /// the accept loop runs on a background thread.
    pub fn serve(listen: &str, control: Option<Arc<VmControl>>) -> std::io::Result<Daemon> {
        let listener = TcpListener::bind(listen)?;
        let addr = listener.local_addr()?;
        if let Some(c) = &control {
            set_current(c.clone());
        }
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                match stream {
                    Ok(s) => {
                        std::thread::spawn(move || {
                            if let Err(e) = handle_conn(s) {
                                tracing::debug!(err = %e, "daemon control connection closed");
                            }
                        });
                    }
                    Err(e) => tracing::debug!(err = %e, "daemon accept failed"),
                }
            }
        });
        Ok(Daemon { control, addr })
    }
}

/// Build a VM from `config`, start its listeners (VNC/share/metrics) and its run thread, and return
/// the control handles. Used by both `serve` (startup) and `launch` (per request). The run thread ends
/// when the VM stops (request_stop) or the guest halts.
pub fn spawn_vm(config: &MachineConfig) -> anyhow::Result<Arc<VmControl>> {
    let mut vm = match config.machine {
        MachineKind::Pc => {
            if config.kernel.is_some() {
                easyemu_vmm::MicroVm::create_pc_kernel(config)?
            } else {
                easyemu_vmm::MicroVm::create_pc(config)?
            }
        }
        MachineKind::Microvm => easyemu_vmm::MicroVm::create(config)?,
    };
    let input = vm.input_queue();
    let fb = vm.display_fb();
    let (ram_host, ram_len) = vm.ram_region();
    let vnc = config.display.as_ref().map(|d| d.vnc.clone());
    let running = Arc::new(AtomicBool::new(true));
    let ctl = Arc::new(VmControl {
        input: input.clone(),
        fb: fb.clone(),
        agent_addr: None,
        running: running.clone(),
        started: std::time::SystemTime::now(),
        vnc: vnc.clone(),
        ram: if ram_host != 0 {
            Some((ram_host, ram_len))
        } else {
            None
        },
        agent: agent_listener(),
    });
    if let Some(disp) = &config.display {
        if let Some(fb) = &fb {
            let _ = easyemu_vmm::vnc::spawn_with_input(&disp.vnc, fb.clone(), input.clone());
        }
    }
    if let Some(sh) = &config.share {
        let _ = easyemu_vmm::share::spawn(&sh.listen, std::path::PathBuf::from(&sh.dir));
    }
    if let Some(m) = &config.metrics {
        let _ = easyemu_vmm::share::spawn(&m.listen, std::path::PathBuf::from(&config.work_dir));
    }
    std::thread::spawn(move || {
        if let Err(e) = vm.run() {
            tracing::warn!(err = %e, "VM run ended with error");
        }
        running.store(false, Ordering::SeqCst);
        tracing::info!("VM run thread finished");
    });
    Ok(ctl)
}

fn handle_conn(mut s: TcpStream) -> std::io::Result<()> {
    let mut head = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = s.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        head.extend_from_slice(&buf[..n]);
        if head.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if head.len() > 1 << 20 {
            return respond(&mut s, 431, "text/plain", b"head too large");
        }
    }
    let split = head
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(head.len());
    let head_str = String::from_utf8_lossy(&head[..split]).to_string();
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split(' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let path = target.split('?').next().unwrap_or("");

    // Body (Content-Length only; the daemon API uses small JSON bodies).
    let clen = head_str
        .to_ascii_lowercase()
        .split("content-length:")
        .nth(1)
        .and_then(|rest| rest.split("\r\n").next())
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = head[split + 4..].to_vec();
    while body.len() < clen {
        let n = s.read(&mut buf)?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&buf[..n]);
    }
    let body: &[u8] = &body[..body.len().min(clen)];

    // Routes.
    match (method, path) {
        ("GET", "/healthz") => respond(&mut s, 200, "text/plain", b"ok\n"),
        ("GET", "/api/state") | ("GET", "/api/status") => {
            let st = match current() {
                Some(c) => state_json(&c),
                None => state_absent(),
            };
            respond(&mut s, 200, "application/json", st.as_bytes())
        }
        ("GET", "/api/screen.png") | ("GET", "/screen.png") => {
            match current().as_ref().and_then(screenshot_png) {
                Some(png) => respond(&mut s, 200, "image/png", &png),
                None => respond(&mut s, 404, "text/plain", b"no framebuffer\n"),
            }
        }
        ("POST", "/api/command") | ("POST", "/api/state") => {
            let req = match serde_json::from_slice::<serde_json::Value>(body) {
                Ok(v) => v,
                Err(e) => {
                    return respond(
                        &mut s,
                        400,
                        "application/json",
                        format!("{{\"ok\":false,\"error\":\"bad json: {e}\"}}").as_bytes(),
                    )
                }
            };
            let resp = dispatch(current(), &req);
            respond(&mut s, 200, "application/json", resp.as_bytes())
        }
        _ => respond(&mut s, 404, "text/plain", b"not found\n"),
    }
}

/// Dispatch one `{command, ...}` request and return a JSON response body `{ok, ...}`.
/// Build a `MachineConfig` from an easyvm-style `launch` request. Accepts `kernel`, `disk`, `cmdline`,
/// `memory_mib`, `vcpus`, `work_dir`, `acpi`, and easyvm's verbatim `args` (a qemu argv) — we parse the
/// `-kernel/-initrd/-append/-m/-smp/-machine microvm,…` subset and any `-drive file=…` as the disk.
/// Shape 1 (`config` TOML) is handled by the caller before reaching here.
fn translate_launch(req: &serde_json::Value) -> Result<MachineConfig, String> {
    let s = |k: &str| req.get(k).and_then(|v| v.as_str()).map(|s| s.to_string());
    let u32v = |k: &str| req.get(k).and_then(|v| v.as_u64()).map(|n| n as u32);
    let mut kernel = s("kernel");
    let mut initrd = s("initrd");
    let mut cmdline = s("cmdline");
    let mut disk = s("disk");
    let mut mem = u32v("memory_mib");
    let mut vcpus = u32v("vcpus");
    // Whether the guest wants the acpi=off layout. easyvm passes the machine flags inside `-machine
    // microvm,accel=kvm,acpi=off,pic=on,...`; the BSD/microvm walkthroughs use acpi=off (their
    // kernels' own hints say `hint.acpi.0.disabled="1"`). We MUST honour that here — ignoring it
    // makes an acpi=off guest run with acpi=true, which for FreeBSD means the virtio-blk root disk is
    // only discoverable via ACPI/LNRO0005 and ACPI-mode SMP bring-up, and for NetBSD means the wrong
    // IRQ topology (both observed as boot failures on the CI). Default: acpi on.
    let mut acpi_off = matches!(req.get("acpi").and_then(|v| v.as_bool()), Some(false));
    // Parse easyvm's qemu argv subset if present.
    if let Some(args) = req.get("args").and_then(|v| v.as_array()) {
        let args: Vec<&str> = args.iter().filter_map(|a| a.as_str()).collect();
        let mut i = 0;
        while i < args.len() {
            let a = args[i];
            let next = args.get(i + 1).copied();
            match a {
                "-machine" => {
                    // microvm,accel=kvm,acpi=off,pic=on,... — pull acpi=off/on out of the option list.
                    if let Some(m) = next {
                        for opt in m.split(',') {
                            if opt == "acpi=off" || opt == "acpi=false" {
                                acpi_off = true;
                            } else if opt == "acpi=on" || opt == "acpi=true" {
                                acpi_off = false;
                            }
                        }
                    }
                    i += 1;
                }
                "-kernel" => {
                    kernel = next.map(|s| s.to_string());
                    i += 1;
                }
                "-initrd" | "-initrd-file" => {
                    initrd = next.map(|s| s.to_string());
                    i += 1;
                }
                "-append" => {
                    cmdline = next.map(|s| s.to_string());
                    i += 1;
                }
                "-m" => {
                    if let Some(v) = next {
                        mem = v.trim_end_matches('M').trim_end_matches('m').parse().ok();
                    }
                    i += 1;
                }
                "-smp" => {
                    if let Some(v) = next {
                        vcpus = v.split(',').next().and_then(|n| n.parse().ok()).or(vcpus);
                    }
                    i += 1;
                }
                d if d.starts_with("-drive") || d == "-hda" => {
                    // -drive file=PATH,...  or -hda PATH
                    let spec = next.unwrap_or("").to_string();
                    if let Some(f) = spec.split(',').find_map(|kv| kv.strip_prefix("file=")) {
                        disk = Some(f.to_string());
                    } else if d == "-hda" && !spec.is_empty() {
                        disk = Some(spec);
                    }
                    if next.is_some() {
                        i += 1;
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }
    let kernel = kernel.ok_or("launch needs a kernel (or a -kernel in args, or a config)")?;
    let mut toml = String::new();
    toml.push_str("machine = \"microvm\"\n");
    // qemu's `microvm` machine defaults to split-irqchip (default_kernel_irqchip_split=true), and that
    // is the only irqchip mode that boots a FreeBSD -smp 2 guest here (the in-kernel irqchip path
    // stalls at smp_init / the AP bring-up). easyemu's config default is `kernel`, so a daemon that
    // relied on the default ran the wrong irqchip; emit `split` explicitly to match qemu/CH.
    toml.push_str("irqchip = \"split\"\n");
    toml.push_str(&format!("kernel = {}\n", json_str(&kernel)));
    if let Some(i) = &initrd {
        toml.push_str(&format!("initrd = {}\n", json_str(i)));
    }
    if let Some(c) = &cmdline {
        toml.push_str(&format!("cmdline = {}\n", json_str(c)));
    }
    toml.push_str(&format!("memory_mib = {}\n", mem.unwrap_or(1024)));
    let vcpus = vcpus.unwrap_or(1);
    toml.push_str(&format!("vcpus = {vcpus}\n"));
    // vcpus>1 MEANS the guest asked for SMP (e.g. qemu `-smp 2`). easyemu gates AP bring-up behind
    // `smp`, which defaults to false; leaving it unset here made the daemon run only the BSP while
    // the MP table advertised 2 CPUs — FreeBSD then panics "AP #1 (PHY# 1) failed!" (the CI failure).
    if vcpus > 1 {
        toml.push_str("smp = true\n");
    }
    let work_dir = s("work_dir").unwrap_or_else(|| "/tmp/easyemu-daemon".into());
    toml.push_str(&format!("work_dir = {}\n", json_str(&work_dir)));
    // Expose the serial console at <work_dir>/console.log (like easyvm) unless the caller overrides it.
    let serial = s("serial_log").unwrap_or_else(|| format!("{work_dir}/console.log"));
    toml.push_str(&format!("serial_log = {}\n", json_str(&serial)));
    if acpi_off {
        toml.push_str("acpi = false\nmptable = true\n");
    }
    if let Some(d) = &disk {
        toml.push_str(&format!(
            "[[disks]]\npath = {}\noverlay = true\n",
            json_str(d)
        ));
    }
    if let Some(vnc) = s("vnc") {
        toml.push_str(&format!("[display]\nvnc = {}\n", json_str(&vnc)));
    }
    MachineConfig::from_toml(&toml).map_err(|e| format!("launch config: {e}"))
}

/// Handle `{"command":"launch", ...}`: build a `MachineConfig`, tear down any current VM, start the new
/// one in the slot, and return the JSON response. Does not require a pre-existing VM.
fn launch_vm(req: &serde_json::Value) -> String {
    let ok = |extra: &str| format!("{{\"ok\":true{extra}}}");
    let err = |m: &str| format!("{{\"ok\":false,\"error\":{}}}", json_str(m));
    // Build the config from either an inline TOML `config`, or easyvm-style fields / verbatim qemu `args`.
    let config = match req.get("config").and_then(|v| v.as_str()) {
        Some(toml_text) => match MachineConfig::from_toml(toml_text) {
            Ok(c) => c,
            Err(e) => return err(&format!("bad config: {e}")),
        },
        None => match translate_launch(req) {
            Ok(c) => c,
            Err(e) => return err(&e),
        },
    };
    // Replace the current VM: stop the old one, wait for its run thread to leave KVM_RUN and drop, then
    // build the new one. `request_vm_stop` stops only that guest, not the daemon.
    if current().is_some() {
        easyemu_vmm::request_vm_stop();
        for _ in 0..50 {
            if current().is_none_or(|c| !c.running.load(Ordering::SeqCst)) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        clear_current();
    }
    easyemu_vmm::install_signal_handlers();
    match spawn_vm(&config) {
        Ok(ctl) => {
            set_current(ctl);
            ok(",\"launched\":true")
        }
        Err(e) => err(&format!("launch: {e:#}")),
    }
}

fn dispatch(ctl_opt: Option<Arc<VmControl>>, req: &serde_json::Value) -> String {
    let cmd = req.get("command").and_then(|c| c.as_str()).unwrap_or("");
    let ok = |extra: &str| format!("{{\"ok\":true{extra}}}");
    let err = |m: &str| format!("{{\"ok\":false,\"error\":{}}}", json_str(m));
    // `launch` builds/replaces the VM slot, so it does NOT need a current VM. Handle it before the
    // "needs a VM" guard below.
    if cmd == "launch" {
        return launch_vm(req);
    }
    // The `agent` channel is a property of the DAEMON, not the guest: the listener is bound by
    // `serve --agent-listen` and the guest dials out to it. So `agent` works even when no VM slot is
    // populated (not_started) — dispatch it here before the "needs a VM" guard.
    if cmd == "agent" || cmd == "qga" {
        return agent_cmd_standalone(req);
    }
    // Commands that need a live VM. `ping`, `state`, `launch` work without one; everything else reports
    // "not started" if no VM is present, which is the state right after `serve` with no --config / launch.
    let needs_vm = matches!(
        cmd,
        "stop"
            | "shutdown"
            | "destroy"
            | "screenshot"
            | "key"
            | "type"
            | "click"
            | "double"
            | "move"
            | "pause"
            | "resume"
            | "snapshot"
            | "restore"
            | "hotplug"
            | "add_disk"
            | "hotunplug"
            | "remove_disk"
    );
    if needs_vm && ctl_opt.is_none() {
        return err("no VM running (not started); POST launch first");
    }
    let ctl_owned: Arc<VmControl> = match ctl_opt {
        Some(c) => c,
        None => match cmd {
            // ping and state still answer without a VM.
            "ping" => return format!("{{\"ok\":true,\"pong\":true,\"state\":{}}}", state_absent()),
            "state" | "status" => return format!("{{\"ok\":true,\"state\":{}}}", state_absent()),
            _ => return err("no VM running"),
        },
    };
    let ctl = &ctl_owned;
    match cmd {
        "ping" => format!(
            "{{\"ok\":true,\"pong\":true,\"state\":{}}}",
            state_json(ctl)
        ),
        "state" | "status" => format!("{{\"ok\":true,\"state\":{}}}", state_json(ctl)),
        "stop" | "shutdown" | "destroy" => {
            easyemu_vmm::request_vm_stop();
            ctl.running.store(false, Ordering::SeqCst);
            // Return the daemon to the "not_started" state so the next `state` reflects no VM and a
            // subsequent `launch` starts fresh (easyvm's stop teardown frees the slot).
            clear_current();
            ok("")
        }
        "screenshot" => match screenshot_png(ctl) {
            Some(png) => {
                // easyvm returns {screen:{path,width,height,png(base64)}}. We inline base64 PNG.
                let (w, h) = fb_dims(ctl);
                format!("{{\"ok\":true,\"screen\":{{\"path\":\"\",\"width\":{},\"height\":{},\"png\":\"{}\"}}}}",
                    w, h, base64(&png))
            }
            None => err("no framebuffer"),
        },
        "key" => {
            let k = req.get("key").and_then(|v| v.as_str()).unwrap_or("");
            match key_to_keysym(k) {
                Some(codes) => {
                    let mut q = ctl.input.lock().unwrap_or_else(|e| e.into_inner());
                    for (sym, down) in codes {
                        q.push_back(InputEvent::key(sym, down));
                    }
                    q.push_back(InputEvent::syn());
                    ok("")
                }
                None => err("unknown key"),
            }
        }
        "type" => {
            let text = req.get("text").and_then(|v| v.as_str()).unwrap_or("");
            let gap = req.get("gap_ms").and_then(|v| v.as_u64()).unwrap_or(0) as u64;
            type_text(ctl, text, gap);
            ok("")
        }
        "click" | "double" => {
            let (x, y) = match (
                req.get("x").and_then(|v| v.as_i64()),
                req.get("y").and_then(|v| v.as_i64()),
            ) {
                (Some(x), Some(y)) => (x, y),
                _ => return err("click needs x and y"),
            };
            let times = if cmd == "double" { 2 } else { 1 };
            click(ctl, x, y, times);
            ok("")
        }
        "move" => {
            let (x, y) = match (
                req.get("x").and_then(|v| v.as_i64()),
                req.get("y").and_then(|v| v.as_i64()),
            ) {
                (Some(x), Some(y)) => (x, y),
                _ => return err("move needs x and y"),
            };
            move_to(ctl, x, y);
            ok("")
        }
        "hotplug" | "add_disk" => {
            let path = req.get("path").and_then(|v| v.as_str()).unwrap_or("");
            if path.is_empty() {
                return err("hotplug needs path");
            }
            easyemu_vmm::request_hotplug(path);
            // Guest-side rescan: Linux's virtio-mmio is not a hotplug bus, so the pre-declared slot-6
            // ACPI node (LNRO0005) starts with no driver and must be (re)bound after the device appears.
            // virtio-mmio binds devices in ACPI order, so the unbound node is the one without a driver —
            // we bind whichever LNRO node has no driver. This needs the guest agent reachable; if a
            // `guest` IP is given (or the daemon has one), do it and report the resulting device.
            let guest = req
                .get("guest")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .or_else(|| ctl.agent_addr.clone());
            if let Some(g) = guest {
                std::thread::sleep(std::time::Duration::from_millis(150)); // let the mmio device settle
                let host = g.rsplit_once(':').map(|(h, _)| h).unwrap_or(&g).to_string();
                if let Ok(c) = AgentClient::new(&host, 47590) {
                    let sh = "for d in /sys/bus/platform/devices/LNRO*; do \
                              if [ ! -e $d/driver ]; then echo $(basename $d) > /sys/bus/platform/drivers/virtio-mmio/bind; fi; \
                              done; sleep 1; grep vdb /proc/partitions || true";
                    match c.exec_sh(sh, 30) {
                        Ok(r) => {
                            return ok(&format!(
                                ",\"hotplug\":{},\"guest_rescan\":{}",
                                json_str(path),
                                json_str(r.stdout.trim())
                            ))
                        }
                        Err(e) => {
                            return ok(&format!(
                                ",\"hotplug\":{},\"rescan_error\":{}",
                                json_str(path),
                                json_str(&e.to_string())
                            ))
                        }
                    }
                }
            }
            ok(&format!(",\"hotplug\":{}", json_str(path)))
        }
        "hotunplug" | "remove_disk" => {
            easyemu_vmm::request_hotplug("");
            ok(",\"hotunplug\":true")
        }
        "pause" => {
            easyemu_vmm::pause_vm();
            ok("")
        }
        "resume" => {
            easyemu_vmm::resume_vm();
            ok("")
        }
        "restore" => {
            let path = req
                .get("path")
                .and_then(|v| v.as_str())
                .unwrap_or("/tmp/easyemu.snap");
            let Some((host, len)) = ctl.ram.clone() else {
                return err("no RAM region to restore");
            };
            easyemu_vmm::pause_vm();
            easyemu_vmm::snapshot::request_load(path, (host, len));
            let mut waited = 0;
            loop {
                if let Some(r) = easyemu_vmm::snapshot::take_result() {
                    easyemu_vmm::resume_vm();
                    return match r {
                        Ok(()) => ok(",\"restored\":true"),
                        Err(e) => err(&format!("restore: {e}")),
                    };
                }
                if waited >= 10000 {
                    easyemu_vmm::resume_vm();
                    return err("restore timed out");
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
                waited += 10;
            }
        }
        "snapshot" => {
            let path = req
                .get("path")
                .and_then(|v| v.as_str())
                .unwrap_or("/tmp/easyemu.snap");
            let Some((host, len)) = ctl.ram.clone() else {
                return err("no RAM region to snapshot");
            };
            // Pause so the run loop leaves KVM_RUN; it then services request_save on its own thread
            // (which owns the vcpu). Poll for the result, then resume.
            easyemu_vmm::pause_vm();
            easyemu_vmm::snapshot::request_save(path, (host, len));
            let mut waited = 0;
            loop {
                if let Some(r) = easyemu_vmm::snapshot::take_result() {
                    easyemu_vmm::resume_vm();
                    return match r {
                        Ok(()) => ok(&format!(",\"snapshot\":{}", json_str(path))),
                        Err(e) => err(&format!("snapshot: {e}")),
                    };
                }
                if waited >= 10000 {
                    easyemu_vmm::resume_vm();
                    return err("snapshot timed out");
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
                waited += 10;
            }
        }
        "balloon" => {
            // We can't reach into the running MicroVm from here (it's owned by the run thread), so this
            // is a no-op acknowledgement unless a channel is wired. Report not-supported for now.
            err("balloon is controlled by the VMM, not the daemon yet")
        }
        other => err(&format!("unknown command {other:?}")),
    }
}

/// State when the daemon has launched no VM (serve started without --config, or after stop). This is the
/// "not_started" state a client checks before calling `launch`.
fn state_absent() -> String {
    "{\"status\":\"not_started\",\"qemu\":{\"running\":false}}".to_string()
}

fn state_json(ctl: &Arc<VmControl>) -> String {
    let running = ctl.running.load(Ordering::SeqCst);
    let status = if running { "running" } else { "finished" };
    let started = ctl
        .started
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let uptime = now_secs().saturating_sub(started);
    let mut fields = vec![
        format!("\"status\":\"{status}\""),
        format!("\"started\":{started}"),
        format!("\"uptime_sec\":{uptime}"),
        format!("\"qemu\":{{\"running\":{running}}}"),
    ];
    if let Some(vnc) = &ctl.vnc {
        fields.push(format!("\"vnc\":{}", json_str(vnc)));
    }
    if let Some(a) = &ctl.agent_addr {
        fields.push(format!("\"agent\":{}", json_str(a)));
    }
    format!("{{{}}}", fields.join(","))
}

fn fb_dims(ctl: &Arc<VmControl>) -> (u32, u32) {
    match &ctl.fb {
        Some(fb) => {
            let f = fb.lock().unwrap_or_else(|e| e.into_inner());
            (f.width, f.height)
        }
        None => (0, 0),
    }
}

/// Encode the current framebuffer (BGRA) as a PNG. None if no display.
fn screenshot_png(ctl: &Arc<VmControl>) -> Option<Vec<u8>> {
    let fb = ctl.fb.as_ref()?;
    let (px, w, h) = {
        let f = fb.lock().unwrap_or_else(|e| e.into_inner());
        (f.pixels.clone(), f.width, f.height)
    };
    if w == 0 || h == 0 {
        return None;
    }
    Some(encode_png_rgb(&px, w, h))
}

// ---- input helpers -------------------------------------------------------------------------

/// Map an easyvm-style key token (`ret`, `esc`, `ctrl+alt+t`, `a`) to (keysym, down) pairs. We emit
/// the modifier press, the key press, then the releases in reverse — a well-formed key chord.
fn key_to_keysym(spec: &str) -> Option<Vec<(u16, bool)>> {
    let mut mods: Vec<u16> = Vec::new();
    let mut key: Option<u16> = None;
    for part in spec.split('+') {
        let p = part.trim().to_ascii_lowercase();
        let m = match p.as_str() {
            "ctrl" | "control" => Some(29u16),
            "shift" => Some(42),
            "alt" => Some(56),
            "super" | "meta" | "win" => Some(125),
            _ => None,
        };
        if let Some(mc) = m {
            mods.push(mc);
        } else {
            key = token_to_keycode(&p);
        }
    }
    let kc = key?;
    let mut out: Vec<(u16, bool)> = Vec::new();
    for mc in &mods {
        out.push((*mc, true));
    }
    out.push((kc, true));
    out.push((kc, false));
    for mc in mods.iter().rev() {
        out.push((*mc, false));
    }
    Some(out)
}

/// A single key token -> Linux KEY code (a small table; letters/digits via the same layout as VNC).
fn token_to_keycode(tok: &str) -> Option<u16> {
    let one = |c: char| -> Option<u16> {
        match c {
            'a'..='z' => Some(match c {
                'a' => 30,
                'b' => 48,
                'c' => 46,
                'd' => 32,
                'e' => 18,
                'f' => 33,
                'g' => 34,
                'h' => 35,
                'i' => 23,
                'j' => 36,
                'k' => 37,
                'l' => 38,
                'm' => 50,
                'n' => 49,
                'o' => 24,
                'p' => 25,
                'q' => 16,
                'r' => 19,
                's' => 31,
                't' => 20,
                'u' => 22,
                'v' => 47,
                'w' => 17,
                'x' => 45,
                'y' => 21,
                'z' => 44,
                _ => return None,
            }),
            '1'..='9' => Some(2 + (c as u16 - '1' as u16)),
            '0' => Some(11),
            ' ' => Some(57),
            _ => None,
        }
    };
    match tok {
        "ret" | "return" | "enter" => Some(28),
        "esc" | "escape" => Some(1),
        "tab" => Some(15),
        "space" => Some(57),
        "backspace" | "bs" => Some(14),
        "del" | "delete" => Some(111),
        "up" => Some(103),
        "down" => Some(108),
        "left" => Some(105),
        "right" => Some(106),
        "home" => Some(102),
        "end" => Some(107),
        "pageup" | "pgup" => Some(104),
        "pagedown" | "pgdn" => Some(109),
        _ if tok.chars().count() == 1 => one(tok.chars().next().unwrap()),
        _ => None,
    }
}

fn type_text(ctl: &Arc<VmControl>, text: &str, _gap_ms: u64) {
    let mut q = ctl.input.lock().unwrap_or_else(|e| e.into_inner());
    for ch in text.chars() {
        // Uppercase letters need Shift held.
        let (code, shift) = if ch.is_ascii_uppercase() {
            (token_to_keycode(&ch.to_ascii_lowercase().to_string()), true)
        } else {
            (token_to_keycode(&ch.to_string()), false)
        };
        let Some(code) = code else { continue };
        if shift {
            q.push_back(InputEvent::key(42, true));
        }
        q.push_back(InputEvent::key(code, true));
        q.push_back(InputEvent::key(code, false));
        if shift {
            q.push_back(InputEvent::key(42, false));
        }
        q.push_back(InputEvent::syn());
    }
}

fn click(ctl: &Arc<VmControl>, x: i64, y: i64, times: usize) {
    let (w, h) = fb_dims(ctl);
    let mut q = ctl.input.lock().unwrap_or_else(|e| e.into_inner());
    let ax = scale(x, w);
    let ay = scale(y, h);
    for _ in 0..times {
        q.push_back(InputEvent::abs(0x00, ax));
        q.push_back(InputEvent::abs(0x01, ay));
        q.push_back(InputEvent::key(0x110, true)); // BTN_LEFT
        q.push_back(InputEvent::syn());
        q.push_back(InputEvent::key(0x110, false));
        q.push_back(InputEvent::syn());
    }
}

fn move_to(ctl: &Arc<VmControl>, x: i64, y: i64) {
    let (w, h) = fb_dims(ctl);
    let mut q = ctl.input.lock().unwrap_or_else(|e| e.into_inner());
    q.push_back(InputEvent::abs(0x00, scale(x, w)));
    q.push_back(InputEvent::abs(0x01, scale(y, h)));
    q.push_back(InputEvent::syn());
}

fn scale(v: i64, dim: u32) -> u32 {
    let d = dim.max(1) as i64;
    ((v.clamp(0, d - 1) as i64) * 32767 / (d - 1).max(1)) as u32
}

/// The `/api/command {"command":"agent", ...}` handler. The client speaks the easyvm `/api` shape —
/// `agent_path` (`/healthz`, `/info`, `/exec`, `/shutdown`) plus an optional `agent_body` JSON — and
/// this maps it onto the reverse channel's protocol-v2 ops (the same mapping easyvm's daemon does).
///
/// PREFERS THE REVERSE CHANNEL: if `serve` was started with `--agent-listen`, the guest's
/// `easyvm-agent -connect` is already connected and we send the request over that accepted socket.
/// Only when there is no listener do we fall back to the older forward HTTP client (a guest that runs
/// an HTTP agent on :47590), so both deployments keep working.
/// `agent` when there may be no VM slot: uses only the daemon-wide listener (or the forward fallback
/// without a guest address). Used by `dispatch` before the needs-a-VM guard.
/// Parse an easyvm `agent` request: the PATH is in `text` (easyvm client) or `agent_path` (legacy),
/// the BODY in `agent_body` (JSON string) or `body` (JSON string or value → serialized), the timeout
/// in `timeout_sec`. Returns (path, body, timeout_secs).
fn parse_agent_request(req: &serde_json::Value) -> (String, String, u64) {
    let path = req
        .get("text")
        .and_then(|v| v.as_str())
        .or_else(|| req.get("agent_path").and_then(|v| v.as_str()))
        .unwrap_or("")
        .to_string();
    let body = if let Some(s) = req.get("agent_body").and_then(|v| v.as_str()) {
        s.to_string()
    } else {
        match req.get("body") {
            Some(serde_json::Value::String(s)) => s.clone(),
            Some(v) if !v.is_null() => serde_json::to_string(v).unwrap_or_default(),
            _ => String::new(),
        }
    };
    let timeout = req
        .get("timeout_sec")
        .and_then(|v| v.as_u64())
        .unwrap_or(120);
    (path, body, timeout)
}

fn agent_cmd_standalone(req: &serde_json::Value) -> String {
    let (path, body, timeout) = parse_agent_request(req);
    match agent_listener() {
        Some(listener) => match listener.session() {
            Some(sess) => match agent_reverse_dispatch(&sess, &path, &body, timeout) {
                Ok((output, status)) => format!(
                    "{{\"ok\":true,\"output\":{},\"status\":{}}}", json_str(&output), status),
                Err(e) => err_json(&e),
            },
            None => err_json("the guest agent has not connected yet (it must run `easyvm-agent -connect <host>:<port>` at boot)"),
        },
        None => err_json("no agent channel: start `serve` with --agent-listen <bridge-ip:47590> so the guest's easyvm-agent can connect out"),
    }
}

fn err_json(m: &str) -> String {
    format!("{{\"ok\":false,\"error\":{}}}", json_str(m))
}

/// Map the easyvm `/api` agent path onto a protocol-v2 op over the reverse session. Returns
/// `(output, status)` where `status` is the exec exit code (or 200 for non-exec ops), matching how
/// easyvm's `Response{Output, Status}` is read by clients.
fn agent_reverse_dispatch(
    sess: &AgentSession,
    path: &str,
    body: &str,
    timeout_secs: u64,
) -> Result<(String, i32), String> {
    let path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let t = std::time::Duration::from_secs(timeout_secs.max(1));
    match path.as_str() {
        "/healthz" => { sess.ping().map_err(|e| e.to_string())?; Ok((r#"{"ok":true}"#.to_string(), 200)) }
        "/info" => {
            let i = sess.info().map_err(|e| e.to_string())?;
            let ops: Vec<String> = i.ops.iter().map(|o| format!("\"{}\"", o.replace('"', "\\\""))).collect();
            Ok((format!(
                "{{\"version\":{},\"protocol\":{},\"os\":{},\"arch\":{},\"privileged\":{},\"ops\":[{}]}}",
                json_str(&i.version), i.protocol, json_str(&i.os), json_str(&i.arch), i.privileged, ops.join(",")),
                200))
        }
        "/exec" => {
            let (sh, argv) = parse_exec_body(body)?;
            let r = sess.exec(&sh, &argv, t).map_err(|e| e.to_string())?;
            let mut out = r.stdout;
            out.extend_from_slice(&r.stderr);
            Ok((String::from_utf8_lossy(&out).into_owned(), r.code))
        }
        "/shutdown" => { sess.shutdown().map_err(|e| e.to_string())?; Ok((r#"{"shutting_down":true}"#.to_string(), 200)) }
        other => Err(format!(
            "`agent` does not serve {other} over the reverse channel; it serves /healthz, /info, /exec, /shutdown")),
    }
}

/// Parse an `/exec` body: `{"sh":"..."}` or `{"argv":["prog",...]}` (exactly one).
fn parse_exec_body(body: &str) -> Result<(String, Vec<String>), String> {
    let v: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("the /exec body is not JSON: {e}"))?;
    let sh = v
        .get("sh")
        .and_then(|s| s.as_str())
        .unwrap_or("")
        .to_string();
    let argv: Vec<String> = v
        .get("argv")
        .and_then(|a| a.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    if sh.is_empty() && argv.is_empty() {
        return Err("`/exec` needs `sh` or `argv`".into());
    }
    Ok((sh, argv))
}

// ---- PNG encoder (store-only deflate; no external deps) ------------------------------------

fn encode_png_rgb(bgra: &[u8], w: u32, h: u32) -> Vec<u8> {
    // Build raw scanlines: filter byte 0 + RGB triples from BGRA.
    let mut raw = Vec::with_capacity((w as usize * 3 + 1) * h as usize);
    for y in 0..h as usize {
        raw.push(0u8); // filter: none
        for x in 0..w as usize {
            let o = (y * w as usize + x) * 4;
            let (b, g, r) = if o + 2 < bgra.len() {
                (bgra[o], bgra[o + 1], bgra[o + 2])
            } else {
                (0, 0, 0)
            };
            raw.push(r);
            raw.push(g);
            raw.push(b);
        }
    }
    let idat = zlib_store(&raw);
    let mut png = Vec::new();
    png.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]); // 8-bit, colour type 2 (RGB), deflate, filter 0, no interlace
    write_chunk(&mut png, b"IHDR", &ihdr);
    write_chunk(&mut png, b"IDAT", &idat);
    write_chunk(&mut png, b"IEND", &[]);
    png
}

fn write_chunk(out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(data);
    let mut crc = crc32(&tag[..]);
    crc = crc32_update(crc, data);
    out.extend_from_slice(&(crc ^ 0xffff_ffff).to_be_bytes());
}

fn zlib_store(data: &[u8]) -> Vec<u8> {
    // zlib header (0x78 0x01) + deflate stored blocks + adler32.
    let mut out = vec![0x78, 0x01];
    let mut i = 0;
    while i < data.len() {
        let n = (data.len() - i).min(0xffff);
        let last = i + n >= data.len();
        out.push(if last { 1 } else { 0 });
        out.extend_from_slice(&(n as u16).to_le_bytes());
        out.extend_from_slice(&(!(n as u16)).to_le_bytes());
        out.extend_from_slice(&data[i..i + n]);
        i += n;
    }
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &x in data {
        a = (a + x as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

fn crc32(data: &[u8]) -> u32 {
    crc32_update(0xffff_ffff, data)
}
fn crc32_update(crc: u32, data: &[u8]) -> u32 {
    let mut c = crc;
    for &byte in data {
        c ^= byte as u32;
        for _ in 0..8 {
            let mask = (c & 1).wrapping_neg();
            c = (c >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    c
}

// ---- json/content helpers ------------------------------------------------------------------

fn json_str(s: &str) -> String {
    // Minimal JSON string escaping.
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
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

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        o.push(T[((n >> 18) & 63) as usize] as char);
        o.push(T[((n >> 12) & 63) as usize] as char);
        o.push(if chunk.len() > 1 {
            T[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        o.push(if chunk.len() > 2 {
            T[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    o
}

fn respond(s: &mut TcpStream, status: u16, ctype: &str, body: &[u8]) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        431 => "Request Header Fields Too Large",
        _ => "OK",
    };
    let head = format!("HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    s.write_all(head.as_bytes())?;
    s.write_all(body)?;
    s.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn png_has_signature_and_chunks() {
        let px = vec![0u8; 4 * 4 * 4]; // 4x4 BGRA
        let png = encode_png_rgb(&px, 4, 4);
        assert_eq!(
            &png[0..8],
            &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]
        );
        assert!(png.windows(4).any(|w| w == b"IHDR"));
        assert!(png.windows(4).any(|w| w == b"IDAT"));
        assert!(png.windows(4).any(|w| w == b"IEND"));
    }
    #[test]
    fn key_chord_shape() {
        let c = key_to_keysym("ctrl+alt+t").unwrap();
        // ctrl down, alt down, t down, t up, alt up, ctrl up
        assert_eq!(c.len(), 6);
        assert_eq!(c[0], (29, true));
        assert_eq!(c[1], (56, true));
    }
    #[test]
    fn base64_roundtrip_len() {
        assert_eq!(base64(b"abc"), "YWJj");
        assert_eq!(base64(b"ab"), "YWI=");
        assert_eq!(base64(b"a"), "YQ==");
    }

    #[test]
    fn agent_request_easyvm_dropin_fields() {
        // easyvm client: path in `text`, body in `agent_body` (JSON string).
        let r = serde_json::json!({"command":"agent","text":"/exec","agent_body":"{\"cmd\":\"id\"}","timeout_sec":30});
        let (p, b, t) = parse_agent_request(&r);
        assert_eq!(p, "/exec");
        assert_eq!(b, "{\"cmd\":\"id\"}");
        assert_eq!(t, 30);
        // legacy names still work.
        let r = serde_json::json!({"agent_path":"/healthz"});
        let (p, b, t) = parse_agent_request(&r);
        assert_eq!((p.as_str(), b.as_str(), t), ("/healthz", "", 120));
        // `body` as a JSON VALUE is serialized; `text` wins over `agent_path`.
        let r = serde_json::json!({"text":"/exec","agent_path":"/x","body":{"cmd":"ls"}});
        let (p, b, _) = parse_agent_request(&r);
        assert_eq!(p, "/exec");
        assert_eq!(b, "{\"cmd\":\"ls\"}");
    }

    #[test]
    fn translate_launch_honours_machine_acpi_off() {
        // easyvm's BSD walkthrough passes acpi=off inside -machine; translate_launch must honour it,
        // otherwise the guest runs with acpi=true and boot fails (FreeBSD mountroot / NetBSD IRQ).
        let req = serde_json::json!({
            "args": [
                "-machine", "microvm,accel=kvm,acpi=off,pic=on,rtc=on,pcie=off,graphics=off",
                "-smp", "2", "-m", "1024",
                "-kernel", "/k/freebsd-kern.bin",
                "-drive", "file=/k/freebsd.raw,if=none,format=raw,id=target",
                "-append", "console=comconsole vfs.root.mountfrom=ufs:/dev/vtbd0"
            ]
        });
        let cfg = translate_launch(&req).unwrap();
        assert_eq!(cfg.acpi, false, "acpi=off from -machine must disable acpi");
        assert_eq!(cfg.mptable, true, "acpi=off implies mptable");
        assert_eq!(cfg.vcpus, 2);
        assert_eq!(cfg.smp, true, "vcpus>1 must enable SMP AP bring-up");
        assert!(
            matches!(cfg.irqchip, easyemu_config::Irqchip::Split),
            "microvm defaults to split-irqchip (qemu parity); FreeBSD -smp 2 needs it"
        );

        // acpi=on stays on even if the request has no explicit acpi field.
        let req2 = serde_json::json!({
            "args": ["-machine", "microvm,acpi=on", "-kernel", "/k", "-smp", "1"]
        });
        let cfg2 = translate_launch(&req2).unwrap();
        assert_eq!(cfg2.acpi, true);
    }
}
