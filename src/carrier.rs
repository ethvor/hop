use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::config::{
    HopConfig, cache_dir, lookup, parse_cloudflare_host, validate_interface_name,
    validate_wg_interface_name,
};
use crate::connect::find_cloudflared_bin;
use crate::graph::{Route, RouteStep, connect_tcp_bound, connect_udp_bound};

pub const FLOW_WG: u8 = 0;
pub const FLOW_ROSENPASS: u8 = 1;
pub const FLOW_KEEPALIVE: u8 = 2;
/// Accommodates full 1420B inner MTU after WireGuard UDP encapsulation (~1480-1500B).
pub const MAX_CARRIER_DGRAM_LEN: usize = 1500;
const CARRIER_IDLE_TIMEOUT: Duration = Duration::from_secs(180);

/// Reads a single 3-byte framed datagram `[flow_id: u8][len: u16 BE][payload <= 1420B]`.
/// Returns `Ok(None)` cleanly on EOF; rejects oversized or unknown frames.
pub fn read_carrier_frame<R: Read>(r: &mut R) -> Result<Option<(u8, Vec<u8>)>> {
    let mut hdr = [0u8; 3];
    let mut read_n = 0usize;
    while read_n < 3 {
        match r.read(&mut hdr[read_n..]) {
            Ok(0) => {
                if read_n == 0 {
                    return Ok(None);
                }
                bail!("truncated carrier frame header");
            }
            Ok(n) => read_n += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    let flow_id = hdr[0];
    if flow_id > FLOW_KEEPALIVE {
        bail!("unknown carrier flow_id {flow_id}");
    }
    let len = u16::from_be_bytes([hdr[1], hdr[2]]) as usize;
    if len > MAX_CARRIER_DGRAM_LEN {
        bail!("carrier frame length {len} exceeds max MTU bound {MAX_CARRIER_DGRAM_LEN}");
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut payload)?;
    }
    Ok(Some((flow_id, payload)))
}

/// Writes one 3-byte framed datagram atomically under `writer`.
pub fn write_carrier_frame<W: Write>(w: &mut W, flow_id: u8, payload: &[u8]) -> Result<()> {
    if payload.len() > MAX_CARRIER_DGRAM_LEN {
        bail!(
            "refusing to frame {} byte datagram (> {MAX_CARRIER_DGRAM_LEN})",
            payload.len()
        );
    }
    let mut frame = Vec::with_capacity(3 + payload.len());
    frame.push(flow_id);
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    w.write_all(&frame)?;
    w.flush()?;
    Ok(())
}

fn validate_handle_name(handle: &str) -> Result<&str> {
    let h = handle.trim();
    if h.is_empty()
        || h.len() > 64
        || !h
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        bail!("invalid carrier handle '{handle}'");
    }
    Ok(h)
}

/// Server-side blind UDP datagram carrier (`hop carrier serve --handle <opaque_handle>`).
/// Looks up ONLY locally enrolled `carrier_handles[handle]` (never arbitrary CLI IP:port).
/// Relays opaque WireGuard (`flow 0`) and Rosenpass (`flow 1`) UDP ciphertext over stdio.
pub fn cmd_carrier_serve(cfg: &HopConfig, handle: &str) -> Result<()> {
    let handle = validate_handle_name(handle)?;
    let entry = cfg.carrier_handles.get(handle).with_context(|| {
        format!("carrier handle '{handle}' is not enrolled in [carrier_handles]")
    })?;

    let wg_addr: SocketAddr = entry
        .wg_target
        .to_socket_addrs()
        .with_context(|| format!("failed resolving wg_target '{}'", entry.wg_target))?
        .next()
        .with_context(|| format!("no socket address for wg_target '{}'", entry.wg_target))?;

    let wg_sock = connect_udp_bound(wg_addr, entry.bind_interface.as_deref())?;
    wg_sock.set_read_timeout(Some(Duration::from_millis(500)))?;

    let rp_sock = if let Some(rp_raw) = entry.rosenpass_target.as_deref() {
        let rp_addr: SocketAddr = rp_raw
            .to_socket_addrs()
            .with_context(|| format!("failed resolving rosenpass_target '{rp_raw}'"))?
            .next()
            .with_context(|| format!("no socket address for rosenpass_target '{rp_raw}'"))?;
        let s = connect_udp_bound(rp_addr, entry.bind_interface.as_deref())?;
        s.set_read_timeout(Some(Duration::from_millis(500)))?;
        Some(s)
    } else {
        None
    };

    let running = Arc::new(AtomicBool::new(true));
    let last_activity = Arc::new(Mutex::new(std::time::Instant::now()));
    let stdout_lock = Arc::new(Mutex::new(io::stdout()));

    // Spawn WG return pump (UDP -> framed stdout)
    let wg_recv = wg_sock.try_clone()?;
    let run_wg = Arc::clone(&running);
    let act_wg = Arc::clone(&last_activity);
    let out_wg = Arc::clone(&stdout_lock);
    let t_wg = thread::spawn(move || {
        let mut buf = [0u8; MAX_CARRIER_DGRAM_LEN + 64];
        while run_wg.load(Ordering::Relaxed) {
            match wg_recv.recv(&mut buf) {
                Ok(n) if n > 0 && n <= MAX_CARRIER_DGRAM_LEN => {
                    if let Ok(mut ts) = act_wg.lock() {
                        *ts = std::time::Instant::now();
                    }
                    let Ok(mut out) = out_wg.lock() else {
                        break;
                    };
                    if write_carrier_frame(&mut *out, FLOW_WG, &buf[..n]).is_err() {
                        run_wg.store(false, Ordering::Relaxed);
                        break;
                    }
                }
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    if act_wg
                        .lock()
                        .is_ok_and(|ts| ts.elapsed() > CARRIER_IDLE_TIMEOUT)
                    {
                        run_wg.store(false, Ordering::Relaxed);
                        // Main thread may be blocked on stdin.read(); exit cleanly on idle timeout
                        std::process::exit(0);
                    }
                }
                Err(_) => {
                    run_wg.store(false, Ordering::Relaxed);
                    break;
                }
            }
        }
    });

    // Spawn Rosenpass return pump if configured
    let t_rp = if let Some(ref rp) = rp_sock {
        let rp_recv = rp.try_clone()?;
        let run_rp = Arc::clone(&running);
        let act_rp = Arc::clone(&last_activity);
        let out_rp = Arc::clone(&stdout_lock);
        Some(thread::spawn(move || {
            let mut buf = [0u8; MAX_CARRIER_DGRAM_LEN + 64];
            while run_rp.load(Ordering::Relaxed) {
                match rp_recv.recv(&mut buf) {
                    Ok(n) if n > 0 && n <= MAX_CARRIER_DGRAM_LEN => {
                        if let Ok(mut ts) = act_rp.lock() {
                            *ts = std::time::Instant::now();
                        }
                        let Ok(mut out) = out_rp.lock() else {
                            break;
                        };
                        if write_carrier_frame(&mut *out, FLOW_ROSENPASS, &buf[..n]).is_err() {
                            run_rp.store(false, Ordering::Relaxed);
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock
                                | io::ErrorKind::TimedOut
                                | io::ErrorKind::Interrupted
                        ) => {}
                    Err(_) => {
                        run_rp.store(false, Ordering::Relaxed);
                        break;
                    }
                }
            }
        }))
    } else {
        None
    };

    // Main loop: framed stdin -> upstream UDP
    let mut stdin = io::stdin().lock();
    while running.load(Ordering::Relaxed) {
        match read_carrier_frame(&mut stdin) {
            Ok(Some((flow, payload))) => {
                if let Ok(mut ts) = last_activity.lock() {
                    *ts = std::time::Instant::now();
                }
                match flow {
                    FLOW_WG => {
                        let _ = wg_sock.send(&payload);
                    }
                    FLOW_ROSENPASS => {
                        if let Some(ref rp) = rp_sock {
                            let _ = rp.send(&payload);
                        }
                    }
                    FLOW_KEEPALIVE => {
                        if let Ok(mut out) = stdout_lock.lock() {
                            let _ = write_carrier_frame(&mut *out, FLOW_KEEPALIVE, &[]);
                        }
                    }
                    _ => break,
                }
            }
            Ok(None) | Err(_) => break,
        }
    }

    running.store(false, Ordering::Relaxed);
    let _ = t_wg.join();
    if let Some(t) = t_rp {
        let _ = t.join();
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveCarrierState {
    pub peer: String,
    pub handle: String,
    pub via: Vec<String>,
    pub wg_local: String,
    pub rp_local: String,
    pub pid: u32,
    pub started_unix: u64,
    pub wg_applied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_wg_endpoint: Option<String>,
}

struct CarrierOwnerGuard {
    _lock: File,
    state_path: PathBuf,
    restore_wg: Option<(HopConfig, String, String, String)>,
}

impl Drop for CarrierOwnerGuard {
    fn drop(&mut self) {
        if let Some((cfg, iface, pubkey, orig_endpoint)) = self.restore_wg.take() {
            let _ = apply_wg_peer_endpoint(&cfg, &iface, &pubkey, &orig_endpoint);
        }
        let _ = fs::remove_file(&self.state_path);
    }
}

fn carriers_dir() -> Result<PathBuf> {
    let dir = cache_dir()?.join("carriers");
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    Ok(dir)
}

fn acquire_carrier_lock(peer: &str) -> Result<(File, PathBuf)> {
    let clean_peer = validate_handle_name(peer)?;
    let dir = carriers_dir()?;
    let lock_path = dir.join(format!("{clean_peer}.lock"));
    let state_path = dir.join(format!("{clean_peer}.json"));
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts
        .open(&lock_path)
        .with_context(|| format!("failed opening carrier lock {}", lock_path.display()))?;
    file.try_lock().with_context(|| {
        format!("another hop carrier already owns peer '{peer}' (single-owner policy)")
    })?;
    Ok((file, state_path))
}

fn resolve_wg_bin_optional() -> Option<&'static str> {
    [
        "wg",
        "/opt/homebrew/bin/wg",
        "/usr/local/bin/wg",
        "/usr/bin/wg",
    ]
    .into_iter()
    .find(|&cand| {
        Command::new(cand)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    })
}

fn query_live_wg_peer_endpoint(cfg: &HopConfig, iface: &str, pubkey: &str) -> Option<String> {
    let wg = resolve_wg_bin_optional()?;
    let runtime_iface = crate::mesh::resolve_wg_runtime_interface(cfg, iface)
        .unwrap_or_else(|| iface.to_string());
    let out = Command::new(wg)
        .args(["show", &runtime_iface, "endpoints"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.split_whitespace();
        if let (Some(pk), Some(ep)) = (parts.next(), parts.next())
            && pk == pubkey
            && ep != "(none)"
        {
            return Some(ep.to_string());
        }
    }
    None
}

fn apply_wg_peer_endpoint(cfg: &HopConfig, iface: &str, pubkey: &str, endpoint: &str) -> Result<()> {
    let wg = resolve_wg_bin_optional().context("`wg` binary not found")?;
    let runtime_iface = crate::mesh::resolve_wg_runtime_interface(cfg, iface)
        .unwrap_or_else(|| iface.to_string());
    let out = Command::new(wg)
        .args(["set", &runtime_iface, "peer", pubkey, "endpoint", endpoint])
        .stdin(Stdio::null())
        .output()
        .context("failed executing `wg set`")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!("`wg set {runtime_iface} peer ... endpoint {endpoint}` failed: {stderr}");
    }
    Ok(())
}

/// Client-side blind UDP datagram carrier (`hop carrier dial`).
/// Binds local loopback UDP sockets for WireGuard (`flow 0`) and Rosenpass (`flow 1`),
/// opens a single enrolled SSH stream chain (1..=64 hops) to the carrier endpoint running
/// `hop carrier serve --handle <opaque_handle>`, and forwards encrypted UDP datagrams.
#[allow(clippy::too_many_arguments)]
pub fn cmd_carrier_dial(
    cfg: &HopConfig,
    peer: &str,
    handle: &str,
    via: &[String],
    wg_port: u16,
    rp_port: u16,
    apply_wg: bool,
) -> Result<()> {
    let handle = validate_handle_name(handle)?;
    let peer_dev = lookup(cfg, peer)?;
    if !peer_dev.is_inner(peer == cfg.self_label()) {
        bail!("carrier target '{peer}' must be an inner-tier device");
    }
    if via.is_empty() {
        bail!("specify at least one relay alias via `--via <relay>` (comma-separated for multi-hop)");
    }

    let (lock_file, state_path) = acquire_carrier_lock(peer)?;

    // Build explicit route through the requested relay aliases (may include outer relays!)
    let mut steps = Vec::with_capacity(via.len());
    for alias in via {
        let dev = lookup(cfg, alias)?;
        let hosts = dev.effective_hosts(cfg, alias == &cfg.self_label());
        let host = hosts
            .first()
            .cloned()
            .with_context(|| format!("relay '{alias}' has no configured host"))?;
        steps.push(RouteStep {
            alias: alias.clone(),
            host,
            rtt_ms: 0.0,
            egress_binding: dev.bind_interface.clone(),
        });
    }
    let carrier_route = Route {
        target: via.last().cloned().unwrap_or_default(),
        steps,
        total_rtt_ms: 0.0,
    };

    let wg_local = UdpSocket::bind(("127.0.0.1", wg_port))
        .with_context(|| format!("failed binding local WG loopback UDP port {wg_port}"))?;
    let rp_local = UdpSocket::bind(("127.0.0.1", rp_port))
        .with_context(|| format!("failed binding local Rosenpass loopback UDP port {rp_port}"))?;
    wg_local.set_read_timeout(Some(Duration::from_millis(500)))?;
    rp_local.set_read_timeout(Some(Duration::from_millis(500)))?;

    let wg_local_addr = wg_local.local_addr()?;
    let rp_local_addr = rp_local.local_addr()?;

    let mut ssh_cmd = crate::connect::build_ssh_command(cfg, &carrier_route, false, true)?;
    ssh_cmd
        .args(["hop", "carrier", "serve", "--handle", handle])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    let mut child = ssh_cmd.spawn().with_context(|| {
        format!(
            "failed starting blind carrier stream via {}",
            via.join(" -> ")
        )
    })?;

    let child_stdin = child.stdin.take().context("missing carrier child stdin")?;
    let mut child_stdout = child.stdout.take().context("missing carrier child stdout")?;

    let mut restore_wg = None;
    let mut wg_applied = false;
    let mut prior_endpoint = peer_dev.mesh_endpoint.clone();
    if apply_wg {
        if let Some(pk) = peer_dev.mesh_pubkey.as_deref() {
            let iface = validate_wg_interface_name(&cfg.mesh.interface)?.to_string();
            if let Some(live_ep) = query_live_wg_peer_endpoint(cfg, &iface, pk) {
                prior_endpoint = Some(live_ep);
            }
            apply_wg_peer_endpoint(cfg, &iface, pk, &wg_local_addr.to_string())?;
            wg_applied = true;
            if let Some(orig) = prior_endpoint.clone() {
                restore_wg = Some((cfg.clone(), iface, pk.to_string(), orig));
            }
        } else {
            bail!("cannot --apply-wg: peer '{peer}' has no mesh_pubkey configured");
        }
    }

    let state = ActiveCarrierState {
        peer: peer.to_string(),
        handle: handle.to_string(),
        via: via.to_vec(),
        wg_local: wg_local_addr.to_string(),
        rp_local: rp_local_addr.to_string(),
        pid: std::process::id(),
        started_unix: now_unix(),
        wg_applied,
        original_wg_endpoint: prior_endpoint,
    };
    let _ = fs::write(&state_path, serde_json::to_string_pretty(&state)?);

    let _guard = CarrierOwnerGuard {
        _lock: lock_file,
        state_path,
        restore_wg,
    };

    eprintln!(
        "[hop carrier] {peer} via {} (handle={handle}) wg={wg_local_addr} rosenpass={rp_local_addr}{}",
        via.join(" -> "),
        if wg_applied { " [wg endpoint applied]" } else { "" }
    );

    let running = Arc::new(AtomicBool::new(true));
    let stdin_lock = Arc::new(Mutex::new(child_stdin));
    let wg_peer_src: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let rp_peer_src: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));

    // Local WG UDP -> framed stream
    let wg_send_sock = wg_local.try_clone()?;
    let run_wg = Arc::clone(&running);
    let in_wg = Arc::clone(&stdin_lock);
    let src_wg = Arc::clone(&wg_peer_src);
    let t_wg = thread::spawn(move || {
        let mut buf = [0u8; MAX_CARRIER_DGRAM_LEN + 64];
        while run_wg.load(Ordering::Relaxed) {
            match wg_local.recv_from(&mut buf) {
                Ok((n, src)) if n > 0 && n <= MAX_CARRIER_DGRAM_LEN => {
                    if let Ok(mut slot) = src_wg.lock() {
                        *slot = Some(src);
                    }
                    let Ok(mut w) = in_wg.lock() else {
                        break;
                    };
                    if write_carrier_frame(&mut *w, FLOW_WG, &buf[..n]).is_err() {
                        run_wg.store(false, Ordering::Relaxed);
                        break;
                    }
                }
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => {
                    run_wg.store(false, Ordering::Relaxed);
                    break;
                }
            }
        }
    });

    // Local Rosenpass UDP -> framed stream
    let rp_send_sock = rp_local.try_clone()?;
    let run_rp = Arc::clone(&running);
    let in_rp = Arc::clone(&stdin_lock);
    let src_rp = Arc::clone(&rp_peer_src);
    let t_rp = thread::spawn(move || {
        let mut buf = [0u8; MAX_CARRIER_DGRAM_LEN + 64];
        while run_rp.load(Ordering::Relaxed) {
            match rp_local.recv_from(&mut buf) {
                Ok((n, src)) if n > 0 && n <= MAX_CARRIER_DGRAM_LEN => {
                    if let Ok(mut slot) = src_rp.lock() {
                        *slot = Some(src);
                    }
                    let Ok(mut w) = in_rp.lock() else {
                        break;
                    };
                    if write_carrier_frame(&mut *w, FLOW_ROSENPASS, &buf[..n]).is_err() {
                        run_rp.store(false, Ordering::Relaxed);
                        break;
                    }
                }
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => {
                    run_rp.store(false, Ordering::Relaxed);
                    break;
                }
            }
        }
    });

    // Framed stream stdout -> local WG / Rosenpass UDP sockets
    while running.load(Ordering::Relaxed) {
        match read_carrier_frame(&mut child_stdout) {
            Ok(Some((flow, payload))) => match flow {
                FLOW_WG => {
                    if let Ok(Some(dst)) = wg_peer_src.lock().map(|g| *g) {
                        let _ = wg_send_sock.send_to(&payload, dst);
                    }
                }
                FLOW_ROSENPASS => {
                    if let Ok(Some(dst)) = rp_peer_src.lock().map(|g| *g) {
                        let _ = rp_send_sock.send_to(&payload, dst);
                    }
                }
                FLOW_KEEPALIVE => {}
                _ => break,
            },
            Ok(None) | Err(_) => break,
        }
    }

    running.store(false, Ordering::Relaxed);
    let _ = child.kill();
    let _ = child.wait();
    let _ = t_wg.join();
    let _ = t_rp.join();
    Ok(())
}

pub fn cmd_carrier_status(as_json: bool) -> Result<()> {
    let dir = carriers_dir()?;
    let mut active = Vec::new();
    if let Ok(entries) = fs::read_dir(&dir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) == Some("json")
                && let Ok(raw) = fs::read_to_string(&p)
                && let Ok(st) = serde_json::from_str::<ActiveCarrierState>(&raw)
            {
                active.push(st);
            }
        }
    }
    if as_json {
        println!("{}", serde_json::to_string_pretty(&active)?);
        return Ok(());
    }
    if active.is_empty() {
        println!("No active blind UDP carriers.");
        return Ok(());
    }
    for c in active {
        println!(
            "  {} via {}  handle={}  wg={}  rosenpass={}  pid={}",
            c.peer,
            c.via.join(" -> "),
            c.handle,
            c.wg_local,
            c.rp_local,
            c.pid
        );
    }
    Ok(())
}

/// Restricted TCP stream forwarder (`hop stream --target <alias> [--host <h>] [--iface <nic>]`).
/// ONLY dials hosts explicitly enrolled for `<alias>` in THIS relay's own `devices.toml`.
pub fn cmd_stream(
    cfg: &HopConfig,
    target_alias: &str,
    host_opt: Option<&str>,
    iface_opt: Option<&str>,
) -> Result<()> {
    let dev = lookup(cfg, target_alias)?;
    let is_self = target_alias == cfg.self_label();
    if dev.is_inner(is_self) && cfg.security.require_inner_mesh {
        crate::mesh::verify_inner_mesh_active(cfg, target_alias)?;
    }
    let allowed_hosts = dev.effective_hosts(cfg, is_self);
    let chosen_host = match host_opt {
        Some(h) => {
            if !allowed_hosts.iter().any(|ah| ah == h) {
                bail!("host '{h}' is not enrolled for device '{target_alias}' in local config");
            }
            h.to_string()
        }
        None => allowed_hosts
            .first()
            .cloned()
            .with_context(|| format!("device '{target_alias}' has no enrolled hosts"))?,
    };
    let bind_iface = match iface_opt {
        Some(i) => {
            let clean = validate_interface_name(i)?;
            // Only permit interfaces explicitly enrolled on the device or routing config
            let iface_allowed = dev.bind_interface.as_deref() == Some(clean)
                || dev.interfaces.iter().any(|x| x == clean)
                || cfg.routing.egress_interfaces.iter().any(|x| x == clean);
            if !iface_allowed {
                bail!("interface '{clean}' is not enrolled for device '{target_alias}'");
            }
            Some(clean.to_string())
        }
        None => dev.bind_interface.clone(),
    };

    if let Some(cf_host) = parse_cloudflare_host(&chosen_host) {
        let cf_bin = find_cloudflared_bin()
            .context("cloudflared binary required for cf:// stream target")?;
        let status = Command::new(&cf_bin)
            .args(["access", "ssh", "--hostname", cf_host])
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()?;
        if !status.success() {
            std::process::exit(status.code().unwrap_or(1));
        }
        return Ok(());
    }

    let stream = connect_tcp_bound(
        &chosen_host,
        dev.ssh_port(),
        bind_iface.as_deref(),
        Duration::from_secs(4),
    )
    .with_context(|| format!("failed dialing {target_alias} ({chosen_host})"))?;

    bridge_tcp_stdio(stream)
}

fn copy_unbuffered<R: Read, W: Write>(r: &mut R, w: &mut W) {
    let mut buf = [0u8; 8192];
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if w.write_all(&buf[..n]).is_err() || w.flush().is_err() {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

fn bridge_tcp_stdio(stream: TcpStream) -> Result<()> {
    let mut reader = stream.try_clone()?;
    let mut writer = stream;

    // Detach stdin pump so remote socket EOF exits cleanly without hanging on open stdin
    let _t_in = thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        copy_unbuffered(&mut stdin, &mut writer);
        let _ = writer.shutdown(std::net::Shutdown::Write);
    });

    let mut stdout = io::stdout().lock();
    copy_unbuffered(&mut reader, &mut stdout);
    Ok(())
}

/// Flat depth-1 Unix domain socket bridge (`hop unix-cat <sock_path>`), used internally
/// by `hop proxy-chain` so 2..=64 hop SSH chains never nest `ProxyCommand` shell quoting.
#[cfg(unix)]
pub fn cmd_unix_cat(sock_path: &Path) -> Result<()> {
    use std::os::unix::net::UnixStream;
    let stream = UnixStream::connect(sock_path)
        .with_context(|| format!("failed connecting to chain socket {}", sock_path.display()))?;
    let mut reader = stream.try_clone()?;
    let mut writer = stream;

    // Detach stdin pump so remote EOF closes the bridge immediately
    let _t_in = thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        copy_unbuffered(&mut stdin, &mut writer);
        let _ = writer.shutdown(std::net::Shutdown::Write);
    });

    let mut stdout = io::stdout().lock();
    copy_unbuffered(&mut reader, &mut stdout);
    Ok(())
}

#[cfg(not(unix))]
pub fn cmd_unix_cat(_sock_path: &Path) -> Result<()> {
    bail!("unix-cat is supported on Unix platforms only")
}

/// Parses a flat `--hop` argument formatted as `alias,host` or `alias,host,iface`.
pub fn parse_hop_spec(raw: &str) -> Result<RouteStep> {
    let mut parts = raw.split(',');
    let alias = parts
        .next()
        .filter(|s| !s.is_empty())
        .with_context(|| format!("invalid --hop spec '{raw}': missing alias"))?
        .to_string();
    let host = parts
        .next()
        .filter(|s| !s.is_empty())
        .with_context(|| format!("invalid --hop spec '{raw}': missing host"))?
        .to_string();
    let egress_binding = parts
        .next()
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if parts.next().is_some() {
        bail!("invalid --hop spec '{raw}': too many ',' fields");
    }
    Ok(RouteStep {
        alias,
        host,
        rtt_ms: 0.0,
        egress_binding,
    })
}

/// Formats a `RouteStep` into a flat `--hop` argument (validating no `,` separator).
pub fn format_hop_spec(step: &RouteStep) -> Result<String> {
    if step.alias.contains(',')
        || step.host.contains(',')
        || step
            .egress_binding
            .as_deref()
            .is_some_and(|i| i.contains(','))
    {
        bail!("route step contains disallowed ',' delimiter");
    }
    match step.egress_binding.as_deref() {
        Some(iface) if !iface.is_empty() => Ok(format!("{},{},{iface}", step.alias, step.host)),
        _ => Ok(format!("{},{}", step.alias, step.host)),
    }
}

struct ChainDirGuard {
    dir: PathBuf,
    children: Vec<Child>,
}

impl Drop for ChainDirGuard {
    fn drop(&mut self) {
        for c in &mut self.children {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Linear 2..=64 hop SSH ProxyCommand executor (`hop proxy-chain --hop a|h ... [--batch]`).
/// Eliminates exponential recursive shell-quoting by linking each hop linearly over
/// single-use `0600` Unix domain sockets in a `0700` temp directory.
#[cfg(unix)]
pub fn cmd_proxy_chain(cfg: &HopConfig, raw_hops: &[String], batch: bool) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let mut steps = Vec::with_capacity(raw_hops.len());
    for h in raw_hops {
        steps.push(parse_hop_spec(h)?);
    }
    if steps.len() < 2 || steps.len() > 64 {
        bail!(
            "proxy-chain requires 2..=64 route steps (got {})",
            steps.len()
        );
    }

    // Re-validate every step against local config security policy
    let self_lbl = cfg.self_label();
    let final_alias = &steps[steps.len() - 1].alias;
    let strict_inner = cfg.security.require_inner_mesh && cfg.is_device_inner(final_alias);
    let allowed_relays = cfg.relay_aliases_for(final_alias);
    let hop_bin = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("hop"));
    let hop_bin_str = hop_bin.display().to_string();

    let base_dir = cache_dir()?.join("c");
    fs::create_dir_all(&base_dir)?;
    let _ = fs::set_permissions(&base_dir, fs::Permissions::from_mode(0o700));
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let chain_dir = base_dir.join(format!("ch-{}-{nonce}", std::process::id()));
    fs::create_dir_all(&chain_dir)?;
    fs::set_permissions(&chain_dir, fs::Permissions::from_mode(0o700))?;

    let mut guard = ChainDirGuard {
        dir: chain_dir.clone(),
        children: Vec::new(),
    };
    let mut pump_threads: Vec<thread::JoinHandle<()>> = Vec::new();
    let mut prev_sock: Option<PathBuf> = None;

    let relay_count = steps.len() - 1;
    for idx in 0..relay_count {
        let step = &steps[idx];
        let next_step = &steps[idx + 1];
        let dev = lookup(cfg, &step.alias)?;
        let next_dev = lookup(cfg, &next_step.alias)?;
        let is_inner = dev.is_inner(step.alias == self_lbl);

        // Enforce strict relay eligibility and host allowlist on every hop
        if strict_inner {
            if !allowed_relays.iter().any(|r| r == &step.alias) {
                bail!(
                    "refusing non-inner or disallowed relay '{}' for strict inner target '{}'",
                    step.alias,
                    final_alias
                );
            }
        } else if !dev.relay.unwrap_or(false) && !allowed_relays.iter().any(|r| r == &step.alias) {
            bail!(
                "refusing non-relay intermediate hop '{}' in proxy-chain",
                step.alias
            );
        }
        let allowed = dev.effective_hosts(cfg, step.alias == self_lbl);
        if !allowed.iter().any(|h| h == &step.host) {
            bail!(
                "refusing unenrolled host '{}' for relay '{}'",
                step.host,
                step.alias
            );
        }
        let next_allowed = next_dev.effective_hosts(cfg, next_step.alias == self_lbl);
        if !next_allowed.iter().any(|h| h == &next_step.host) {
            bail!(
                "refusing unenrolled next-hop host '{}' for '{}'",
                next_step.host,
                next_step.alias
            );
        }

        let mut cmd = Command::new("ssh");
        cmd.args(cfg.security.ssh_security_args(dev, is_inner)?);
        let hop_timeout = ((if batch { 4usize } else { 8usize }) + idx * 2).min(60);
        if batch {
            cmd.args([
                "-o",
                "BatchMode=yes",
                "-o",
                &format!("ConnectTimeout={hop_timeout}"),
            ]);
            cmd.env("SSH_ASKPASS", "/usr/bin/false")
                .env("SSH_ASKPASS_REQUIRE", "force");
        } else {
            cmd.args(["-o", &format!("ConnectTimeout={hop_timeout}")]);
        }
        if let Some(iface) = step
            .egress_binding
            .as_deref()
            .or(dev.bind_interface.as_deref())
            && idx == 0
        {
            let clean = validate_interface_name(iface)?;
            cmd.args(["-o", &format!("BindInterface={clean}")]);
        }
        if let Some(p) = dev.port {
            cmd.args(["-p", &p.to_string()]);
        }
        if let Some(key) = dev.expanded_identity_file() {
            cmd.args(["-i", &key]);
        }

        let effective_host = if let Some(cf_host) = parse_cloudflare_host(&step.host) {
            if let Some(ref psock) = prev_sock {
                cmd.args([
                    "-o",
                    &format!(
                        "ProxyCommand='{}' unix-cat '{}'",
                        hop_bin_str.replace('\'', "'\\''"),
                        psock.display().to_string().replace('\'', "'\\''")
                    ),
                ]);
            } else {
                let cf_bin = find_cloudflared_bin()
                    .context("cloudflared binary required for cf:// relay host")?;
                cmd.args([
                    "-o",
                    &format!(
                        "ProxyCommand='{}' access ssh --hostname '{}'",
                        cf_bin.replace('\'', "'\\''"),
                        cf_host.replace('\'', "'\\''")
                    ),
                ]);
            }
            cf_host.to_string()
        } else {
            if let Some(ref psock) = prev_sock {
                cmd.args([
                    "-o",
                    &format!(
                        "ProxyCommand='{}' unix-cat '{}'",
                        hop_bin_str.replace('\'', "'\\''"),
                        psock.display().to_string().replace('\'', "'\\''")
                    ),
                ]);
            }
            step.host.clone()
        };

        // Determine how this relay forwards to next_step
        if let Some(next_cf) = parse_cloudflare_host(&next_step.host) {
            cmd.arg(dev.target_spec(&effective_host));
            cmd.arg(format!(
                "cloudflared access ssh --hostname '{}'",
                next_cf.replace('\'', "'\\''")
            ));
        } else if let Some(ref next_iface) = next_step.egress_binding {
            // Honor explicit relay-side egress interface via enrolled `hop stream`
            let clean_iface = validate_interface_name(next_iface)?;
            cmd.arg(dev.target_spec(&effective_host));
            cmd.arg(format!(
                "hop stream --target '{}' --host '{}' --iface '{}'",
                next_step.alias.replace('\'', "'\\''"),
                next_step.host.replace('\'', "'\\''"),
                clean_iface
            ));
        } else {
            let next_port = next_dev.ssh_port();
            cmd.args(["-W", &format!("{}:{next_port}", next_step.host)]);
            cmd.arg(dev.target_spec(&effective_host));
        }

        let is_last_relay = idx + 1 == relay_count;
        if is_last_relay {
            // Final relay connects straight to our own stdin/stdout (the caller ssh's ProxyCommand)
            cmd.stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit());
            let mut child = cmd
                .spawn()
                .with_context(|| format!("failed spawning final relay hop '{}'", step.alias))?;
            let status = child.wait()?;
            // Always clean up chain dir and earlier relay children BEFORE exiting
            drop(guard);
            for t in pump_threads {
                let _ = t.join();
            }
            if !status.success() {
                std::process::exit(status.code().unwrap_or(1));
            }
            return Ok(());
        } else {
            // Intermediate relay: bridge child stdio onto a single-use 0600 Unix socket
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit());
            let mut child = cmd
                .spawn()
                .with_context(|| format!("failed spawning relay hop '{}'", step.alias))?;
            let mut c_in = child.stdin.take().context("missing relay stdin")?;
            let mut c_out = child.stdout.take().context("missing relay stdout")?;
            guard.children.push(child);

            let sock_path = chain_dir.join(format!("h{idx}.sock"));
            let listener = UnixListener::bind(&sock_path)?;
            fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))?;
            let sock_cleanup = sock_path.clone();

            let t = thread::spawn(move || {
                if let Ok((stream, _)) = listener.accept() {
                    let _ = fs::remove_file(&sock_cleanup);
                    let Ok(mut s_read) = stream.try_clone() else {
                        return;
                    };
                    let mut s_write = stream;
                    let t_down = thread::spawn(move || {
                        let _ = io::copy(&mut c_out, &mut s_write);
                        let _ = s_write.shutdown(std::net::Shutdown::Write);
                    });
                    let _ = io::copy(&mut s_read, &mut c_in);
                    drop(c_in);
                    let _ = t_down.join();
                }
            });
            pump_threads.push(t);
            prev_sock = Some(sock_path);
        }
    }

    drop(guard);
    for t in pump_threads {
        let _ = t.join();
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn cmd_proxy_chain(_cfg: &HopConfig, _raw_hops: &[String], _batch: bool) -> Result<()> {
    bail!("proxy-chain is supported on Unix platforms only")
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
