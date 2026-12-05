use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::Serialize;

use crate::config::{
    Device, DeviceTier, HopConfig, classify_host_transport_with_cfg, ip_in_cidr, lookup, mesh_dir,
    mesh_psk_path, parse_cidr, parse_cloudflare_host, validate_wg_interface_name,
};
use crate::ui::{Align, Style, Table, short_host};

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .with_context(|| format!("failed setting mode {:o} on {}", mode, path.display()))
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> Result<()> {
    Ok(())
}

fn ensure_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path).with_context(|| format!("failed creating {}", path.display()))?;
    set_mode(path, 0o700)?;
    Ok(())
}

/// Atomically writes a secret file with `0600` permissions from first creation (`create_new`),
/// never following symlinks and never modifying permissions of arbitrary caller directories.
fn write_secret_file(path: &Path, content: &str, chmod_parent: bool) -> Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if chmod_parent {
        ensure_private_dir(parent)?;
    } else if parent != Path::new(".") {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed creating {}", parent.display()))?;
    }

    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("hop-secret");
    let tmp_path = parent.join(format!(".{base_name}.hop-tmp-{pid}-{nanos}"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp_path)
        .with_context(|| format!("failed creating secure temp file {}", tmp_path.display()))?;
    if let Err(err) = file.write_all(content.as_bytes()).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("failed writing {}", tmp_path.display()));
    }
    drop(file);
    set_mode(&tmp_path, 0o600)?;
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("failed installing {}", path.display()));
    }
    Ok(())
}

/// Strictly decodes a canonical 44-character WireGuard base64 key/PSK into 32 non-zero bytes.
pub fn decode_wg_key(raw: &str) -> Option<[u8; 32]> {
    let s = raw.trim();
    let bytes = s.as_bytes();
    if bytes.len() != 44 || bytes[43] != b'=' {
        return None;
    }
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = [0u8; 32];
    let mut o = 0usize;
    for chunk in bytes[..40].as_chunks::<4>().0 {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let c = val(chunk[2])?;
        let d = val(chunk[3])?;
        out[o] = (a << 2) | (b >> 4);
        out[o + 1] = (b << 4) | (c >> 2);
        out[o + 2] = (c << 6) | d;
        o += 3;
    }
    // Final 3 base64 chars + '=' encode 2 bytes (18 bits -> 16 bits; low 2 bits MUST be zero).
    let a = val(bytes[40])?;
    let b = val(bytes[41])?;
    let c = val(bytes[42])?;
    if (c & 0x03) != 0 {
        return None;
    }
    out[30] = (a << 2) | (b >> 4);
    out[31] = (b << 4) | (c >> 2);
    if out.iter().all(|&x| x == 0) {
        return None;
    }
    Some(out)
}

pub fn is_valid_wg_key(raw: &str) -> bool {
    decode_wg_key(raw).is_some()
}

fn find_wg_bin() -> Result<PathBuf> {
    for cand in [
        "wg",
        "/opt/homebrew/bin/wg",
        "/usr/local/bin/wg",
        "/usr/bin/wg",
    ] {
        if Command::new(cand)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
        {
            return Ok(PathBuf::from(cand));
        }
    }
    bail!(
        "`wg` (wireguard-tools) not found in PATH. Install it via `brew install wireguard-tools wireguard-go` (macOS) or `apt install wireguard-tools` (Linux)."
    )
}

fn run_wg_gen(wg: &Path, subcmd: &str, stdin_data: Option<&str>) -> Result<String> {
    let mut cmd = Command::new(wg);
    cmd.arg(subcmd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed executing {} {subcmd}", wg.display()))?;
    if let Some(input) = stdin_data
        && let Some(mut sin) = child.stdin.take()
    {
        sin.write_all(input.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!("`wg {subcmd}` failed: {err}");
    }
    let val = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !is_valid_wg_key(&val) {
        bail!("`wg {subcmd}` produced unexpected key format");
    }
    Ok(val)
}

fn require_local_inner(cfg: &HopConfig) -> Result<String> {
    let self_lbl = cfg.self_label();
    if let Some(self_dev) = cfg.devices.get(&self_lbl)
        && self_dev.is_outer(true)
    {
        bail!(
            "refusing to run inner mesh key operations on outer-tier local device '{self_lbl}'"
        );
    }
    Ok(self_lbl)
}

fn require_inner_peer<'a>(cfg: &'a HopConfig, peer: &str) -> Result<(&'a Device, String)> {
    let self_lbl = require_local_inner(cfg)?;
    let dev = lookup(cfg, peer)?;
    if peer == self_lbl {
        bail!("'{peer}' is this local device; specify a remote inner peer");
    }
    if dev.is_outer(false) {
        bail!(
            "refusing to enroll outer-tier node '{peer}' into the inner WireGuard PSK mesh (set `tier = \"inner\"` / `trusted = true` only on devices you fully trust)"
        );
    }
    Ok((dev, self_lbl))
}

pub fn cmd_mesh_init(cfg: &HopConfig, mesh_ip: Option<&str>, force: bool) -> Result<()> {
    let self_lbl = require_local_inner(cfg)?;
    let wg = find_wg_bin()?;
    let dir = mesh_dir()?;
    let psks_dir = dir.join("psks");
    ensure_private_dir(&dir)?;
    ensure_private_dir(&psks_dir)?;

    let priv_path = dir.join("private.key");
    let pub_path = dir.join("public.key");

    let pubkey = if priv_path.is_file() && !force {
        let existing_priv = fs::read_to_string(&priv_path)
            .with_context(|| format!("failed reading {}", priv_path.display()))?;
        let trimmed = existing_priv.trim();
        if !is_valid_wg_key(trimmed) {
            bail!(
                "existing {} is malformed (re-run with --force to regenerate)",
                priv_path.display()
            );
        }
        let pk = run_wg_gen(&wg, "pubkey", Some(&format!("{trimmed}\n")))?;
        write_secret_file(&pub_path, &format!("{pk}\n"), true)?;
        pk
    } else {
        let privkey = run_wg_gen(&wg, "genkey", None)?;
        let pk = run_wg_gen(&wg, "pubkey", Some(&format!("{privkey}\n")))?;
        write_secret_file(&priv_path, &format!("{privkey}\n"), true)?;
        write_secret_file(&pub_path, &format!("{pk}\n"), true)?;
        pk
    };

    let effective_ip = mesh_ip
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| cfg.devices.get(&self_lbl).and_then(Device::clean_mesh_ip))
        .unwrap_or("10.99.0.x");

    let st = Style::stdout();
    st.header("hop mesh init", Some(&self_lbl));
    println!();
    println!("  private key: {}", st.dim(&priv_path.display().to_string()));
    println!("  public key:  {}", st.green(&pubkey));
    println!();
    println!("Add under [devices.{self_lbl}] in devices.toml on all inner nodes:");
    println!("  tier = \"inner\"");
    println!("  mesh_ip = \"{effective_ip}\"");
    println!("  mesh_pubkey = \"{pubkey}\"");
    Ok(())
}

pub fn cmd_mesh_psk(cfg: &HopConfig, peer: &str, rotate: bool, print_key: bool) -> Result<()> {
    let (_, self_lbl) = require_inner_peer(cfg, peer)?;
    let psk_path = mesh_psk_path(&self_lbl, peer)?;

    if psk_path.is_file() && !rotate {
        let existing = fs::read_to_string(&psk_path)?.trim().to_string();
        if !is_valid_wg_key(&existing) {
            bail!(
                "existing PSK at {} is malformed; re-run with --rotate",
                psk_path.display()
            );
        }
        if print_key {
            eprintln!(
                "[hop mesh] reusing existing 256-bit PSK for {self_lbl} <-> {peer} ({})",
                psk_path.display()
            );
            println!("{existing}");
        } else {
            println!(
                "Pairwise 256-bit PSK for {self_lbl} <-> {peer} already exists at {} (pass --rotate to replace or --print to emit).",
                psk_path.display()
            );
        }
        return Ok(());
    }

    let wg = find_wg_bin()?;
    let psk = run_wg_gen(&wg, "genpsk", None)?;
    write_secret_file(&psk_path, &format!("{psk}\n"), true)?;

    if print_key {
        eprintln!(
            "[hop mesh] saved 256-bit pairwise PSK (0600): {}",
            psk_path.display()
        );
        println!("{psk}");
        return Ok(());
    }

    let st = Style::stdout();
    st.header("hop mesh psk", Some(&format!("{self_lbl} <-> {peer}")));
    println!(
        "  saved 256-bit pairwise PSK (0600): {}",
        st.green(&psk_path.display().to_string())
    );
    println!();
    st.note(
        2,
        &format!(
            "Transfer this PSK offline/directly to '{peer}' (never via Tailscale control plane or cloud) via: hop mesh psk {peer} --print | ssh <{peer}> 'hop mesh import-psk {self_lbl}'"
        ),
    );
    Ok(())
}

pub fn cmd_mesh_import_psk(cfg: &HopConfig, peer: &str) -> Result<()> {
    let (_, self_lbl) = require_inner_peer(cfg, peer)?;
    let psk_path = mesh_psk_path(&self_lbl, peer)?;

    let mut buf = String::new();
    io::stdin()
        .read_to_string(&mut buf)
        .context("failed reading PSK from stdin")?;
    let psk = buf.trim();
    if !is_valid_wg_key(psk) {
        bail!(
            "invalid 256-bit WireGuard PSK on stdin (expected canonical non-zero 44-char base64 ending in '=')"
        );
    }
    write_secret_file(&psk_path, &format!("{psk}\n"), true)?;
    println!(
        "Imported 256-bit pairwise PSK for {self_lbl} <-> {peer} -> {}",
        psk_path.display()
    );
    Ok(())
}

fn validate_endpoint_host(host: &str) -> Result<()> {
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || matches!(b, b'#' | b';'))
    {
        bail!("invalid WireGuard endpoint host '{host}'");
    }
    Ok(())
}

fn parse_host_port(raw: &str) -> Result<(String, u16)> {
    let s = raw.trim();
    if s.is_empty() || s.contains('\n') || s.contains('\r') {
        bail!("invalid endpoint '{raw}'");
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (host, port_part) = rest
            .split_once("]:")
            .with_context(|| format!("invalid IPv6 endpoint '{raw}' (expected [ipv6]:port)"))?;
        let _: Ipv6Addr = host
            .parse()
            .with_context(|| format!("invalid IPv6 address in endpoint '{raw}'"))?;
        let port: u16 = port_part
            .parse()
            .with_context(|| format!("invalid port in endpoint '{raw}'"))?;
        if port == 0 {
            bail!("endpoint port cannot be 0 in '{raw}'");
        }
        return Ok((host.to_string(), port));
    }
    let (host, port_part) = s
        .rsplit_once(':')
        .with_context(|| format!("invalid endpoint '{raw}' (expected host:port)"))?;
    validate_endpoint_host(host)?;
    if host.contains(':') {
        bail!("IPv6 endpoint '{raw}' must bracket the address as [ipv6]:port");
    }
    let port: u16 = port_part
        .parse()
        .with_context(|| format!("invalid port in endpoint '{raw}'"))?;
    if port == 0 {
        bail!("endpoint port cannot be 0 in '{raw}'");
    }
    Ok((host.to_string(), port))
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.parse::<Ipv6Addr>().is_ok() {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn resolve_peer_endpoint(dev: &Device, default_port: u16) -> Result<Option<(String, u16)>> {
    if let Some(ep) = dev
        .mesh_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Ok(Some(parse_host_port(ep)?));
    }
    if default_port == 0 {
        bail!("[mesh] listen_port cannot be 0");
    }
    for h in &dev.hosts {
        let trimmed = h.trim();
        if trimmed.is_empty() || parse_cloudflare_host(trimmed).is_some() {
            continue;
        }
        validate_endpoint_host(trimmed)?;
        return Ok(Some((trimmed.to_string(), default_port)));
    }
    Ok(None)
}

#[derive(Serialize)]
struct RosenpassConfigFile {
    secret_key: String,
    public_key: String,
    listen: Vec<String>,
    peers: Vec<RosenpassPeerEntry>,
}

#[derive(Serialize)]
struct RosenpassPeerEntry {
    public_key: String,
    pre_shared_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    endpoint: Option<String>,
    device: String,
    peer: String,
}

pub fn cmd_mesh_render(cfg: &HopConfig, out_path: Option<&str>) -> Result<()> {
    let self_lbl = require_local_inner(cfg)?;
    let iface = validate_wg_interface_name(&cfg.mesh.interface)?;
    let (subnet_net, prefix_len) = parse_cidr(&cfg.mesh.subnet)?;
    let listen_port = cfg.mesh.listen_port;
    if listen_port == 0 {
        bail!("[mesh] listen_port must be 1..=65535");
    }

    let self_dev = lookup(cfg, &self_lbl).with_context(|| {
        format!("local device '{self_lbl}' must be declared in [devices.{self_lbl}]")
    })?;
    let self_ip = self_dev.parsed_mesh_ip()?.with_context(|| {
        format!("missing `mesh_ip` on [devices.{self_lbl}] (e.g. mesh_ip = \"10.99.0.2\")")
    })?;
    if !ip_in_cidr(self_ip, subnet_net, prefix_len) {
        bail!(
            "local device '{self_lbl}' mesh_ip '{self_ip}' is outside [mesh] subnet '{}'",
            cfg.mesh.subnet
        );
    }

    let dir = mesh_dir()?;
    let priv_path = dir.join("private.key");
    let privkey = fs::read_to_string(&priv_path)
        .with_context(|| {
            format!(
                "missing local WireGuard private key at {} (run `hop mesh init` first)",
                priv_path.display()
            )
        })?
        .trim()
        .to_string();
    if !is_valid_wg_key(&privkey) {
        bail!("malformed private key at {}", priv_path.display());
    }
    let self_pub_bytes = self_dev
        .mesh_pubkey
        .as_deref()
        .and_then(decode_wg_key)
        .or_else(|| {
            fs::read_to_string(dir.join("public.key"))
                .ok()
                .and_then(|s| decode_wg_key(&s))
        });

    let keepalive = cfg.mesh.keepalive_secs;
    let rp_local_port = if cfg.mesh.rosenpass {
        Some(
            listen_port
                .checked_add(1)
                .context("[mesh] listen_port=65535 leaves no port (+1) for Rosenpass")?,
        )
    } else {
        None
    };

    let mut seen_ips: BTreeSet<IpAddr> = BTreeSet::new();
    seen_ips.insert(self_ip);
    let mut seen_pubkeys: BTreeSet<[u8; 32]> = BTreeSet::new();
    if let Some(pk) = self_pub_bytes {
        seen_pubkeys.insert(pk);
    }

    let mut conf = String::new();
    conf.push_str("# Generated by `hop mesh render` — Zero-Trust Inner Hopnet (WireGuard + pairwise 256-bit PSK)\n");
    conf.push_str(&format!("# Local node: {self_lbl} ({self_ip}/{prefix_len})\n\n"));
    conf.push_str("[Interface]\n");
    conf.push_str(&format!("Address = {self_ip}/{prefix_len}\n"));
    conf.push_str(&format!("ListenPort = {listen_port}\n"));
    conf.push_str(&format!("PrivateKey = {privkey}\n"));

    let mut included_peers = 0usize;
    let mut rp_peers: Vec<RosenpassPeerEntry> = Vec::new();
    let mut has_v4_ep = false;
    let mut has_v6_ep = false;

    for (alias, dev) in &cfg.devices {
        if alias == &self_lbl {
            continue;
        }
        if dev.is_outer(false) {
            if dev.mesh_ip.is_some() || dev.mesh_pubkey.is_some() {
                eprintln!(
                    "[hop mesh] warning: skipping outer-tier node '{alias}' even though mesh fields are present"
                );
            }
            continue;
        }
        let Some(peer_ip) = dev.parsed_mesh_ip()? else {
            continue;
        };
        if !ip_in_cidr(peer_ip, subnet_net, prefix_len) {
            bail!(
                "inner device '{alias}' mesh_ip '{peer_ip}' is outside [mesh] subnet '{}'",
                cfg.mesh.subnet
            );
        }
        if !seen_ips.insert(peer_ip) {
            bail!("duplicate inner mesh_ip '{peer_ip}' detected on '{alias}'");
        }
        let Some(pubkey_raw) = dev
            .mesh_pubkey
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            bail!(
                "inner device '{alias}' has mesh_ip='{peer_ip}' but is missing `mesh_pubkey` (run `hop mesh init` on '{alias}')"
            );
        };
        let Some(pubkey_bytes) = decode_wg_key(pubkey_raw) else {
            bail!("inner device '{alias}' has malformed or all-zero `mesh_pubkey`");
        };
        if !seen_pubkeys.insert(pubkey_bytes) {
            bail!("duplicate WireGuard `mesh_pubkey` detected on '{alias}'");
        }
        let psk_path = mesh_psk_path(&self_lbl, alias)?;
        let psk = fs::read_to_string(&psk_path)
            .with_context(|| {
                format!(
                    "missing pairwise 256-bit PSK for {self_lbl} <-> {alias} at {} (run `hop mesh psk {alias}`)",
                    psk_path.display()
                )
            })?
            .trim()
            .to_string();
        if !is_valid_wg_key(&psk) {
            bail!("malformed or all-zero pairwise PSK at {}", psk_path.display());
        }

        let allowed = match peer_ip {
            IpAddr::V4(v4) => format!("{v4}/32"),
            IpAddr::V6(v6) => format!("{v6}/128"),
        };

        let clean_alias = alias.replace(['\r', '\n'], "_");
        conf.push_str(&format!("\n# Inner peer: {clean_alias}\n"));
        conf.push_str("[Peer]\n");
        conf.push_str(&format!("PublicKey = {pubkey_raw}\n"));
        conf.push_str(&format!("PresharedKey = {psk}\n"));
        conf.push_str(&format!("AllowedIPs = {allowed}\n"));
        let endpoint_parsed = resolve_peer_endpoint(dev, listen_port)?;
        if let Some((ref host, port)) = endpoint_parsed {
            if host.parse::<Ipv6Addr>().is_ok() {
                has_v6_ep = true;
            } else {
                has_v4_ep = true;
            }
            conf.push_str(&format!("Endpoint = {}\n", format_host_port(host, port)));
        }
        if keepalive > 0 {
            conf.push_str(&format!("PersistentKeepalive = {keepalive}\n"));
        }
        included_peers += 1;

        if cfg.mesh.rosenpass {
            let rp_ep = match &endpoint_parsed {
                Some((host, port)) => {
                    let rp_port = port.checked_add(1).with_context(|| {
                        format!("endpoint port {port} on '{alias}' cannot add +1 for Rosenpass")
                    })?;
                    Some(format_host_port(host, rp_port))
                }
                None => None,
            };
            let rt_iface =
                resolve_wg_runtime_interface(cfg, iface).unwrap_or_else(|| iface.to_string());
            rp_peers.push(RosenpassPeerEntry {
                public_key: dir.join(format!("rosenpass-{clean_alias}.pk")).display().to_string(),
                pre_shared_key: psk_path.display().to_string(),
                endpoint: rp_ep,
                device: rt_iface,
                peer: pubkey_raw.to_string(),
            });
        }
    }

    if included_peers == 0 {
        bail!(
            "no inner peers configured with both `mesh_ip` and `mesh_pubkey` (add inner peers in devices.toml first)"
        );
    }

    let (target_path, chmod_parent) = match out_path {
        Some(p) => (PathBuf::from(p), false),
        None => (dir.join(format!("{iface}.conf")), true),
    };
    write_secret_file(&target_path, &conf, chmod_parent)?;

    let st = Style::stdout();
    st.header(
        "hop mesh render",
        Some(&format!("{self_lbl} -> {included_peers} inner peer(s)")),
    );
    println!(
        "  wrote WireGuard config (0600): {}",
        st.green(&target_path.display().to_string())
    );

    if let Some(rp_port) = rp_local_port {
        let mut listeners = Vec::new();
        if has_v4_ep || !has_v6_ep {
            listeners.push(format!("0.0.0.0:{rp_port}"));
        }
        if has_v6_ep {
            listeners.push(format!("[::]:{rp_port}"));
        }
        let rp_doc = RosenpassConfigFile {
            secret_key: dir.join("rosenpass.sk").display().to_string(),
            public_key: dir.join("rosenpass.pk").display().to_string(),
            listen: listeners,
            peers: rp_peers,
        };
        let rp_text = toml::to_string_pretty(&rp_doc)?;
        let rp_path = dir.join("rosenpass.toml");
        write_secret_file(&rp_path, &rp_text, true)?;
        println!(
            "  wrote Rosenpass config (0600): {}",
            st.cyan(&rp_path.display().to_string())
        );
    }

    println!();
    if cfg!(target_os = "macos") {
        st.note(
            2,
            &format!(
                "To activate on macOS: import {} into the WireGuard app, or run: sudo install -d -m 700 /opt/homebrew/etc/wireguard && sudo install -m 600 {} /opt/homebrew/etc/wireguard/{iface}.conf && sudo wg-quick up {iface}",
                target_path.display(),
                target_path.display()
            ),
        );
    } else {
        st.note(
            2,
            &format!(
                "To activate on Linux: sudo install -m 600 {} /etc/wireguard/{iface}.conf && sudo systemctl enable --now wg-quick@{iface}",
                target_path.display()
            ),
        );
    }
    Ok(())
}

/// On macOS, `wg-quick` maps `<iface>` to `utunN` via `/var/run/wireguard/<iface>.name` (0400 root-only).
/// When running unprivileged, falls back to matching the exact `utunN` interface assigned `self`'s `mesh_ip` via `ifconfig`.
fn resolve_wg_runtime_interface(cfg: &HopConfig, logical_iface: &str) -> Option<String> {
    if cfg!(target_os = "macos") {
        let map_path = Path::new("/var/run/wireguard").join(format!("{logical_iface}.name"));
        if let Ok(raw) = fs::read_to_string(map_path) {
            let trimmed = raw.trim();
            if let Some(num) = trimmed.strip_prefix("utun")
                && !num.is_empty()
                && num.bytes().all(|b| b.is_ascii_digit())
            {
                return Some(trimmed.to_string());
            }
        }
        if let Some(self_ip) = cfg
            .devices
            .get(&cfg.self_label())
            .and_then(|d| d.parsed_mesh_ip().ok().flatten())
            && let Ok(out) = Command::new("/sbin/ifconfig")
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
            && out.status.success()
        {
            let needle = match self_ip {
                IpAddr::V4(v4) => format!("inet {v4} "),
                IpAddr::V6(v6) => format!("inet6 {v6}"),
            };
            let mut cur_utun: Option<String> = None;
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if !line.starts_with('\t') && !line.starts_with(' ') {
                    cur_utun = line
                        .split(':')
                        .next()
                        .map(str::trim)
                        .filter(|name| {
                            name.strip_prefix("utun")
                                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                        })
                        .map(str::to_string);
                } else if cur_utun.is_some() && line.contains(&needle) {
                    return cur_utun;
                }
            }
        }
    }
    Some(logical_iface.to_string())
}

#[derive(Debug, Clone, Default)]
struct WgPeerRuntime {
    has_psk: bool,
    endpoint: Option<String>,
    allowed_ips: Vec<String>,
    latest_handshake: u64,
    rx_bytes: u64,
    tx_bytes: u64,
}

enum WgDumpResult {
    Available {
        runtime_iface: String,
        peers: BTreeMap<String, WgPeerRuntime>,
    },
    Unavailable,
}

fn read_wg_runtime(cfg: &HopConfig, logical_iface: &str) -> WgDumpResult {
    let Ok(wg) = find_wg_bin() else {
        return WgDumpResult::Unavailable;
    };
    let rt_iface = resolve_wg_runtime_interface(cfg, logical_iface)
        .unwrap_or_else(|| logical_iface.to_string());
    let Ok(out) = Command::new(&wg)
        .args(["show", &rt_iface, "dump"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return WgDumpResult::Unavailable;
    };
    if !out.status.success() {
        return WgDumpResult::Unavailable;
    }
    let mut map = BTreeMap::new();
    let text = String::from_utf8_lossy(&out.stdout);
    for (idx, line) in text.lines().enumerate() {
        if idx == 0 {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() >= 7 {
            let pubkey = cols[0].trim().to_string();
            let psk_col = cols[1].trim();
            let ep = cols[2].trim();
            let allowed_ips = cols[3]
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "(none)")
                .map(str::to_string)
                .collect();
            let hs = cols[4].trim().parse::<u64>().unwrap_or(0);
            let rx = cols[5].trim().parse::<u64>().unwrap_or(0);
            let tx = cols[6].trim().parse::<u64>().unwrap_or(0);
            map.insert(
                pubkey,
                WgPeerRuntime {
                    has_psk: psk_col != "(none)" && !psk_col.is_empty(),
                    endpoint: (ep != "(none)" && !ep.is_empty()).then(|| ep.to_string()),
                    allowed_ips,
                    latest_handshake: hs,
                    rx_bytes: rx,
                    tx_bytes: tx,
                },
            );
        }
    }
    WgDumpResult::Available {
        runtime_iface: rt_iface,
        peers: map,
    }
}

/// Checks OS route table to confirm `ip` routes via the expected WireGuard/utun interface
/// (prevents a plain LAN route from masquerading as the inner PSK tunnel).
fn route_interface_for_ip(ip: IpAddr) -> Option<String> {
    if cfg!(target_os = "macos") {
        let mut cmd = Command::new("/sbin/route");
        cmd.arg("-n").arg("get");
        if ip.is_ipv6() {
            cmd.arg("-inet6");
        }
        cmd.arg(ip.to_string());
        let out = cmd.stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
        if !out.status.success() {
            return None;
        }
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            if let Some(rest) = line.trim().strip_prefix("interface:") {
                return Some(rest.trim().to_string());
            }
        }
        None
    } else {
        let out = Command::new("ip")
            .args(["route", "get", &ip.to_string()])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let tokens: Vec<&str> = stdout.split_whitespace().collect();
        for pair in tokens.windows(2) {
            if pair[0] == "dev" {
                return Some(pair[1].to_string());
            }
        }
        None
    }
}

/// Fail-closed check used when `security.require_inner_mesh = true`:
/// verifies that the target's `mesh_ip` actually routes through the configured WireGuard interface
/// (and if `wg show` is accessible, confirms the peer has an active PSK loaded).
pub(crate) fn verify_inner_mesh_active(cfg: &HopConfig, alias: &str) -> Result<()> {
    let iface = validate_wg_interface_name(&cfg.mesh.interface)?;
    let dev = lookup(cfg, alias)?;
    let target_ip = dev.parsed_mesh_ip()?.with_context(|| {
        format!("inner device '{alias}' has no valid literal `mesh_ip` for require_inner_mesh")
    })?;
    let expected_rt = resolve_wg_runtime_interface(cfg, iface);

    if let Some(route_dev) = route_interface_for_ip(target_ip) {
        let ok = if cfg!(target_os = "macos") {
            match expected_rt.as_deref() {
                Some(rt) if rt.starts_with("utun") => route_dev == rt,
                _ => {
                    bail!(
                        "refusing connection to inner device '{alias}' ({target_ip}): could not resolve exact WireGuard runtime interface for '{iface}' (will not trust arbitrary utun interface)"
                    );
                }
            }
        } else {
            route_dev == iface
        };
        if !ok {
            bail!(
                "refusing connection to inner device '{alias}' ({target_ip}): OS routes it over '{route_dev}' instead of WireGuard interface '{iface}' (bring up `wg-hop` first)"
            );
        }
    } else {
        bail!(
            "refusing connection to inner device '{alias}' ({target_ip}): no active WireGuard route found for '{iface}'"
        );
    }

    let pk = dev
        .mesh_pubkey
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .with_context(|| {
            format!(
                "refusing connection to inner device '{alias}': missing `mesh_pubkey` required for strict PSK verification"
            )
        })?;

    let WgDumpResult::Available { peers, .. } = read_wg_runtime(cfg, iface) else {
        bail!(
            "refusing connection to inner device '{alias}': unable to read live `wg show {iface} dump` to verify peer pubkey, AllowedIPs, and 256-bit PresharedKey"
        );
    };

    match peers.get(pk) {
        Some(rt) => {
            if !rt.has_psk {
                bail!(
                    "refusing connection to inner device '{alias}': WireGuard peer is loaded WITHOUT a 256-bit PresharedKey"
                );
            }
            let covers_target = rt.allowed_ips.iter().any(|cidr| {
                crate::config::parse_cidr(cidr)
                    .map(|(net, prefix)| crate::config::ip_in_cidr(target_ip, net, prefix))
                    .unwrap_or(false)
            });
            if !covers_target {
                bail!(
                    "refusing connection to inner device '{alias}': WireGuard peer AllowedIPs ({:?}) do not cover {target_ip}",
                    rt.allowed_ips
                );
            }
        }
        None => bail!(
            "refusing connection to inner device '{alias}': peer pubkey is not loaded on active WireGuard interface '{iface}'"
        ),
    }
    Ok(())
}

#[derive(Debug, Serialize)]
struct MeshPeerStatus {
    alias: String,
    tier: String,
    mesh_ip: Option<String>,
    has_pubkey: bool,
    has_psk_file: bool,
    live_handshake_unix: Option<u64>,
    live_psk_active: Option<bool>,
    live_endpoint: Option<String>,
    live_rx_bytes: Option<u64>,
    live_tx_bytes: Option<u64>,
}

pub fn cmd_mesh_status(cfg: &HopConfig, as_json: bool) -> Result<()> {
    let self_lbl = cfg.self_label();
    let iface = validate_wg_interface_name(&cfg.mesh.interface)?;
    let (runtime_up, runtime_iface, runtime_peers) = match read_wg_runtime(cfg, iface) {
        WgDumpResult::Available {
            runtime_iface,
            peers,
        } => (true, Some(runtime_iface), peers),
        WgDumpResult::Unavailable => (false, None, BTreeMap::new()),
    };

    let mut inner_peers = Vec::new();
    let mut outer_peers = Vec::new();

    for (alias, dev) in &cfg.devices {
        let is_self = alias == &self_lbl;
        let tier = dev.effective_tier(is_self);
        if tier == DeviceTier::Outer {
            outer_peers.push(alias.clone());
            continue;
        }
        let has_pubkey = dev.mesh_pubkey.as_deref().is_some_and(is_valid_wg_key);
        let has_psk_file = if is_self {
            true
        } else {
            mesh_psk_path(&self_lbl, alias)
                .ok()
                .and_then(|p| fs::read_to_string(p).ok())
                .is_some_and(|s| is_valid_wg_key(&s))
        };
        let rt = dev
            .mesh_pubkey
            .as_deref()
            .map(str::trim)
            .and_then(|pk| runtime_peers.get(pk));
        inner_peers.push(MeshPeerStatus {
            alias: alias.clone(),
            tier: tier.as_str().to_string(),
            mesh_ip: dev.clean_mesh_ip().map(str::to_string),
            has_pubkey,
            has_psk_file,
            live_handshake_unix: rt.map(|r| r.latest_handshake),
            live_psk_active: rt.map(|r| r.has_psk),
            live_endpoint: rt.and_then(|r| r.endpoint.clone()),
            live_rx_bytes: rt.map(|r| r.rx_bytes),
            live_tx_bytes: rt.map(|r| r.tx_bytes),
        });
    }

    if as_json {
        let payload = serde_json::json!({
            "schema": "hop.mesh.status/v1",
            "self_device": self_lbl,
            "interface": iface,
            "runtime_interface": runtime_iface,
            "subnet": cfg.mesh.subnet,
            "require_inner_mesh": cfg.security.require_inner_mesh,
            "rosenpass": cfg.mesh.rosenpass,
            "runtime_visible": runtime_up,
            "inner_peers": inner_peers,
            "outer_excluded": outer_peers,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    let st = Style::stdout();
    let iface_disp = match runtime_iface.as_deref() {
        Some(rt) if rt != iface => format!("{iface} -> {rt}"),
        _ => iface.to_string(),
    };
    st.header(
        "hop mesh status",
        Some(&format!(
            "{self_lbl}  (iface: {iface_disp}, subnet: {})",
            cfg.mesh.subnet
        )),
    );
    let mode = if cfg.security.require_inner_mesh {
        st.green("FAIL-CLOSED (inner PSK mesh mandatory)")
    } else {
        st.yellow("STAGED (inner PSK preferred, outer fallback allowed)")
    };
    println!("  policy: {mode}   kex: {}", st.cyan(&cfg.security.kex_policy));
    println!();

    let mut tbl = Table::new(
        2,
        &[
            ("INNER NODE", Align::Left),
            ("MESH IP", Align::Left),
            ("PUBKEY", Align::Left),
            ("PAIRWISE PSK", Align::Left),
            ("LIVE TUNNEL", Align::Left),
        ],
    );
    for p in &inner_peers {
        let is_self = p.alias == self_lbl;
        let name = if is_self {
            st.bold_cyan(&p.alias)
        } else {
            st.bold(&p.alias)
        };
        let ip = p
            .mesh_ip
            .as_deref()
            .map(str::to_string)
            .unwrap_or_else(|| st.dim("unset"));
        let pk = if p.has_pubkey {
            st.green("pinned")
        } else {
            st.yellow("missing")
        };
        let psk = if is_self {
            st.dim("local")
        } else if p.has_psk_file {
            st.green("256-bit OK")
        } else {
            st.red("MISSING")
        };
        let live = if is_self {
            if runtime_up {
                st.green("● iface up")
            } else {
                st.dim("· not visible (run as root or wg up)")
            }
        } else if let Some(hs) = p.live_handshake_unix {
            if hs > 0 && p.live_psk_active == Some(true) {
                st.green("● handshake + PSK")
            } else if p.live_psk_active == Some(true) {
                st.yellow("○ PSK loaded, idle")
            } else {
                st.red("✗ no PSK")
            }
        } else {
            st.dim("· idle/down")
        };
        tbl.row(vec![name, ip, pk, psk, live]);
    }
    tbl.print(&st);

    if !outer_peers.is_empty() {
        println!();
        let outer_disp: Vec<String> = outer_peers.iter().map(|n| st.yellow(n)).collect();
        st.wrapped_labeled(
            2,
            &st.dim("Outer nodes (excluded from inner PSK mesh):"),
            &outer_disp,
            ", ",
        );
    }
    Ok(())
}

fn known_hosts_path() -> Result<PathBuf> {
    let home = dirs::home_dir().context("could not resolve home directory")?;
    Ok(home.join(".ssh").join("known_hosts"))
}

fn known_host_lookup_token(host: &str, port: u16) -> String {
    let clean = host.trim();
    if port == 22 {
        clean.to_string()
    } else {
        format!("[{clean}]:{port}")
    }
}

/// Uses OpenSSH `ssh-keygen -F` when available so both plaintext and hashed known_hosts entries match accurately.
fn host_is_pinned(kh_path: &Path, host: &str, port: u16) -> bool {
    if !kh_path.is_file() {
        return false;
    }
    let token = known_host_lookup_token(host, port);
    if let Ok(out) = Command::new("ssh-keygen")
        .args(["-F", &token, "-f", &kh_path.display().to_string()])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        && out.status.success()
    {
        return String::from_utf8_lossy(&out.stdout)
            .lines()
            .any(|l| {
                let t = l.trim();
                !t.is_empty() && !t.starts_with('#') && t.split_whitespace().count() >= 3
            });
    }
    false
}

fn local_ssh_supports_mldsa44() -> bool {
    Command::new("ssh")
        .args(["-Q", "key"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .is_some_and(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .any(|l| l.trim() == "ssh-mldsa44-ed25519@openssh.com")
        })
}

fn read_identity_pubkey_type(dev: &Device) -> Option<String> {
    let key_path = dev.expanded_identity_file()?;
    let pub_path = if key_path.ends_with(".pub") {
        PathBuf::from(key_path)
    } else {
        PathBuf::from(format!("{key_path}.pub"))
    };
    let text = fs::read_to_string(pub_path).ok()?;
    let first = text.lines().find(|l| {
        let t = l.trim();
        !t.is_empty() && !t.starts_with('#')
    })?;
    first.split_whitespace().next().map(str::to_string)
}

pub fn cmd_keys_pin(cfg: &HopConfig, device_filter: Option<&str>, replace: bool) -> Result<()> {
    let self_lbl = cfg.self_label();
    let targets: Vec<(&String, &Device)> = match device_filter {
        Some(alias) => vec![(
            cfg.devices
                .get_key_value(alias)
                .with_context(|| format!("unknown device '{alias}'"))?
                .0,
            lookup(cfg, alias)?,
        )],
        None => cfg
            .devices
            .iter()
            .filter(|(a, _)| a.as_str() != self_lbl)
            .collect(),
    };

    let kh_path = known_hosts_path()?;
    let existing = match fs::read_to_string(&kh_path) {
        Ok(text) => text,
        Err(err) if err.kind() == ErrorKind::NotFound => String::new(),
        Err(err) => {
            return Err(err).with_context(|| format!("failed reading {}", kh_path.display()));
        }
    };
    let mut lines: Vec<String> = existing.lines().map(str::to_string).collect();
    let mut newly_pinned = 0usize;
    let mut unchanged = 0usize;
    let supports_mldsa = local_ssh_supports_mldsa44();
    let scan_types = if supports_mldsa {
        "mldsa44-ed25519,ed25519"
    } else {
        "ed25519"
    };

    let st = Style::stdout();
    st.header(
        "hop keys pin",
        Some(if supports_mldsa {
            "mldsa44-ed25519 + ed25519 host key pinning"
        } else {
            "ed25519 host key pinning"
        }),
    );

    for (alias, dev) in targets {
        let port = dev.ssh_port();
        let mut hosts = Vec::new();
        if dev.is_inner(false)
            && let Some(mip) = dev.clean_mesh_ip()
        {
            hosts.push(mip.to_string());
        }
        for h in &dev.hosts {
            if parse_cloudflare_host(h).is_none() && !hosts.iter().any(|x| x == h) {
                hosts.push(h.clone());
            }
        }
        for host in hosts {
            let out = Command::new("ssh-keyscan")
                .args(["-T", "3", "-p", &port.to_string(), "-t", scan_types, &host])
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output();
            let Ok(out) = out else {
                continue;
            };
            let scanned: Vec<String> = String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(str::trim)
                .filter(|l| {
                    !l.is_empty()
                        && !l.starts_with('#')
                        && (l.contains("ssh-mldsa44-ed25519@openssh.com")
                            || l.contains("ssh-ed25519"))
                })
                .map(str::to_string)
                .collect();
            if scanned.is_empty() {
                println!(
                    "  {} {}:{} {}",
                    st.dim("·"),
                    alias,
                    short_host(&host),
                    st.dim("(unreachable)")
                );
                continue;
            }
            for entry in &scanned {
                let parts: Vec<&str> = entry.split_whitespace().collect();
                if parts.len() < 3 {
                    continue;
                }
                let (host_token, key_type, key_blob) = (parts[0], parts[1], parts[2]);

                // Never silently overwrite an existing DIFFERENT pinned key unless --replace is explicit.
                let mut matched_exact = false;
                let mut conflict = false;
                for ln in &lines {
                    let lp: Vec<&str> = ln.split_whitespace().collect();
                    if lp.len() >= 3
                        && lp[0]
                            .split(',')
                            .any(|tok| tok.eq_ignore_ascii_case(host_token))
                        && lp[1] == key_type
                    {
                        if lp[2] == key_blob {
                            matched_exact = true;
                        } else {
                            conflict = true;
                        }
                    }
                }

                if matched_exact && !conflict {
                    unchanged += 1;
                    println!(
                        "  {} {} ({}) -> {}",
                        st.green("✓"),
                        st.bold(alias),
                        short_host(&host),
                        st.dim(&format!("{key_type} already pinned (matches)"))
                    );
                    continue;
                }
                if conflict && !replace {
                    bail!(
                        "HOST KEY CHANGED for '{alias}' ({host_token}, {key_type})! Refusing to overwrite existing pinned key (possible MITM). Verify out-of-band before re-running with `--replace`."
                    );
                }

                lines.retain(|ln| {
                    let lp: Vec<&str> = ln.split_whitespace().collect();
                    !(lp.len() >= 3 && lp[0] == host_token && lp[1] == key_type)
                });
                lines.push(entry.clone());
                newly_pinned += 1;
                println!(
                    "  {} {} ({}) -> {}",
                    st.green("✓"),
                    st.bold(alias),
                    short_host(&host),
                    if conflict {
                        st.yellow(&format!("{key_type} replaced (--replace)"))
                    } else {
                        st.green(&format!("{key_type} pinned"))
                    }
                );
            }
        }
    }

    if newly_pinned > 0 {
        let mut rendered = lines.join("\n");
        rendered.push('\n');
        write_secret_file(&kh_path, &rendered, true)?;
        println!(
            "\nPinned {newly_pinned} new PQ/Ed25519 host key(s) in {} ({unchanged} already matched).",
            kh_path.display()
        );
    } else if unchanged > 0 {
        println!("\nAll {unchanged} scanned host key(s) already match pinned entries.");
    } else if device_filter.is_some() {
        bail!("no reachable SSH host keys could be pinned for requested device");
    } else {
        println!("\nNo reachable hosts scanned.");
    }
    Ok(())
}

#[derive(Debug, Serialize)]
struct DoctorFinding {
    severity: String,
    code: String,
    target: String,
    message: String,
    remediation: String,
}

pub fn cmd_doctor(cfg: &HopConfig, as_json: bool) -> Result<()> {
    let self_lbl = cfg.self_label();
    let kh_path = known_hosts_path()?;

    let mut findings: Vec<DoctorFinding> = Vec::new();

    match cfg.security.kex_algorithms_for(None) {
        Ok(None) => findings.push(DoctorFinding {
            severity: "HIGH".into(),
            code: "HOP-SEC-KEX-AUTO".into(),
            target: "security.kex_policy".into(),
            message: "kex_policy='auto' allows classical-only SSH KEX downgrade".into(),
            remediation: "Set `kex_policy = \"pq-strict\"` or `\"non-nist-pq\"` under [security]"
                .into(),
        }),
        Err(e) => findings.push(DoctorFinding {
            severity: "CRITICAL".into(),
            code: "HOP-SEC-KEX-INVALID".into(),
            target: "security.kex_policy".into(),
            message: e.to_string(),
            remediation: "Use `pq-strict`, `non-nist-pq`, or `auto`".into(),
        }),
        Ok(Some(_)) => {}
    }

    if !cfg.security.strict_host_keys {
        findings.push(DoctorFinding {
            severity: "MEDIUM".into(),
            code: "HOP-SEC-TOFU".into(),
            target: "security.strict_host_keys".into(),
            message: "strict_host_keys=false permits Trust-On-First-Use host key acceptance".into(),
            remediation: "Run `hop keys pin` and set `strict_host_keys = true` under [security]"
                .into(),
        });
    }
    if cfg.security.forward_agent {
        findings.push(DoctorFinding {
            severity: "HIGH".into(),
            code: "HOP-SEC-AGENT-FWD".into(),
            target: "security.forward_agent".into(),
            message: "SSH agent forwarding is globally enabled".into(),
            remediation: "Set `forward_agent = false` under [security]".into(),
        });
    }
    if cfg.security.allow_legacy_et {
        findings.push(DoctorFinding {
            severity: "HIGH".into(),
            code: "HOP-SEC-LEGACY-ET".into(),
            target: "security.allow_legacy_et".into(),
            message: "Legacy Eternal Terminal (classical Curve25519) is permitted".into(),
            remediation: "Set `allow_legacy_et = false` under [security]".into(),
        });
    }

    if let Err(e) = validate_wg_interface_name(&cfg.mesh.interface) {
        findings.push(DoctorFinding {
            severity: "HIGH".into(),
            code: "HOP-MESH-INVALID-IFACE".into(),
            target: "mesh.interface".into(),
            message: e.to_string(),
            remediation: "Set a valid 1..=15 char WireGuard interface name under [mesh]".into(),
        });
    }
    if let Err(e) = parse_cidr(&cfg.mesh.subnet) {
        findings.push(DoctorFinding {
            severity: "HIGH".into(),
            code: "HOP-MESH-INVALID-SUBNET".into(),
            target: "mesh.subnet".into(),
            message: e.to_string(),
            remediation: "Set a valid CIDR like `10.99.0.0/24` under [mesh]".into(),
        });
    }

    let mut inner_count = 0usize;
    let mut inner_with_psk = 0usize;
    let mut outer_count = 0usize;
    let mut mldsa_identities = 0usize;
    let local_mldsa = local_ssh_supports_mldsa44();

    for (alias, dev) in &cfg.devices {
        let is_self = alias == &self_lbl;
        let is_inner = dev.is_inner(is_self);
        if is_inner {
            inner_count += 1;
        } else {
            outer_count += 1;
        }

        if !is_self
            && let Some(key_alg) = read_identity_pubkey_type(dev)
        {
            if key_alg == "ssh-mldsa44-ed25519@openssh.com" {
                mldsa_identities += 1;
            } else if key_alg == "ssh-rsa" {
                findings.push(DoctorFinding {
                    severity: "HIGH".into(),
                    code: "HOP-DEV-RSA-KEY".into(),
                    target: alias.clone(),
                    message: format!("device '{alias}' uses banned legacy ssh-rsa identity key"),
                    remediation: format!(
                        "Replace with ssh-mldsa44-ed25519@openssh.com (OpenSSH >= 10.5) or wg-hop-wrapped ed25519 on [devices.{alias}]"
                    ),
                });
            } else if key_alg == "ssh-ed25519"
                && local_mldsa
                && (!is_inner || !cfg.security.require_inner_mesh)
            {
                findings.push(DoctorFinding {
                    severity: "INFO".into(),
                    code: "HOP-DEV-STANDALONE-ED25519".into(),
                    target: alias.clone(),
                    message: format!(
                        "device '{alias}' uses standalone ssh-ed25519 identity without fail-closed wg-hop PSK wrapping"
                    ),
                    remediation: "Use ssh-mldsa44-ed25519@openssh.com on OpenSSH >= 10.5 targets or enable wg-hop + require_inner_mesh=true for < 10.5 inner targets".into(),
                });
            }
        }

        if dev.use_et == Some(true) {
            findings.push(DoctorFinding {
                severity: "LOW".into(),
                code: "HOP-DEV-LEGACY-ET".into(),
                target: alias.clone(),
                message: format!(
                    "device '{alias}' still sets `use_et = true` (classical Curve25519)"
                ),
                remediation: format!("Set `use_et = false` under [devices.{alias}]"),
            });
        }

        if let Err(e) = dev.parsed_mesh_ip() {
            findings.push(DoctorFinding {
                severity: "HIGH".into(),
                code: "HOP-DEV-INVALID-MESH-IP".into(),
                target: alias.clone(),
                message: e.to_string(),
                remediation: format!("Set a valid literal IPv4/IPv6 mesh_ip on [devices.{alias}]"),
            });
        }

        for h in &dev.hosts {
            if classify_host_transport_with_cfg(cfg, h) == "vpn/zt" {
                findings.push(DoctorFinding {
                    severity: "MEDIUM".into(),
                    code: "HOP-DEV-ZEROTIER".into(),
                    target: alias.clone(),
                    message: format!("device '{alias}' lists legacy ZeroTier/172.x address '{h}'"),
                    remediation: format!("Remove '{h}' from [devices.{alias}].hosts"),
                });
            }
            if !is_self {
                let effective = parse_cloudflare_host(h).unwrap_or(h);
                if !host_is_pinned(&kh_path, effective, dev.ssh_port()) {
                    findings.push(DoctorFinding {
                        severity: "MEDIUM".into(),
                        code: "HOP-DEV-UNPINNED-HOST".into(),
                        target: format!("{alias}:{effective}"),
                        message: format!(
                            "host '{effective}' on '{alias}' is not pinned in ~/.ssh/known_hosts"
                        ),
                        remediation: format!("Run `hop keys pin {alias}`"),
                    });
                }
            }
        }

        if !is_inner && (dev.mesh_ip.is_some() || dev.mesh_pubkey.is_some()) {
            findings.push(DoctorFinding {
                severity: "HIGH".into(),
                code: "HOP-OUTER-MESH-FIELDS".into(),
                target: alias.clone(),
                message: format!(
                    "outer-tier node '{alias}' has inner mesh_ip/mesh_pubkey configured"
                ),
                remediation: format!("Remove mesh_ip/mesh_pubkey from outer node [devices.{alias}]"),
            });
        }

        if is_inner && !is_self {
            let has_ip = dev.clean_mesh_ip().is_some();
            let has_pk = dev.mesh_pubkey.as_deref().is_some_and(is_valid_wg_key);
            let has_psk = mesh_psk_path(&self_lbl, alias)
                .ok()
                .and_then(|p| fs::read_to_string(p).ok())
                .is_some_and(|s| is_valid_wg_key(&s));

            if has_ip && has_pk && has_psk {
                inner_with_psk += 1;
                if let Some(mip) = dev.clean_mesh_ip()
                    && !host_is_pinned(&kh_path, mip, dev.ssh_port())
                {
                    findings.push(DoctorFinding {
                        severity: "MEDIUM".into(),
                        code: "HOP-MESH-UNPINNED-IP".into(),
                        target: format!("{alias}:{mip}"),
                        message: format!(
                            "inner mesh_ip '{mip}' for '{alias}' is not yet pinned in known_hosts"
                        ),
                        remediation: format!("Once mesh is up, run `hop keys pin {alias}`"),
                    });
                }
            } else {
                findings.push(DoctorFinding {
                    severity: if cfg.security.require_inner_mesh {
                        "HIGH".into()
                    } else {
                        "INFO".into()
                    },
                    code: "HOP-INNER-NO-PSK-MESH".into(),
                    target: alias.clone(),
                    message: format!(
                        "inner device '{alias}' is not yet paired into the WireGuard 256-bit PSK mesh (ip={has_ip}, pubkey={has_pk}, psk={has_psk})"
                    ),
                    remediation: format!(
                        "Run `hop mesh init` on both nodes and `hop mesh psk {alias}`"
                    ),
                });
            }
        }
    }

    if as_json {
        let payload = serde_json::json!({
            "schema": "hop.doctor/v1",
            "self_device": self_lbl,
            "security": cfg.security,
            "local_mldsa44_support": local_mldsa,
            "mldsa44_identities": mldsa_identities,
            "inner_devices": inner_count,
            "inner_psk_ready": inner_with_psk,
            "outer_devices": outer_count,
            "findings": findings,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    let st = Style::stdout();
    st.header(
        "hop doctor",
        Some(&format!("zero-trust security audit ({self_lbl})")),
    );
    println!();
    println!(
        "  SSH KEX: {}   ML-DSA-44 auth: {}   Host keys: {}   Inner PSK mesh: {}",
        st.cyan(&cfg.security.kex_policy),
        if local_mldsa {
            st.green(&format!("supported ({mldsa_identities} peer(s))"))
        } else {
            st.dim("client < 10.5")
        },
        if cfg.security.strict_host_keys {
            st.green("strict (pinned)")
        } else {
            st.yellow("accept-new")
        },
        if cfg.security.require_inner_mesh {
            st.green("REQUIRED (fail-closed)")
        } else {
            st.dim("optional/staged")
        }
    );
    println!(
        "  Tiers:   {} inner ({} remote PSK-paired), {} outer (excluded from inner mesh)",
        st.green(&inner_count.to_string()),
        inner_with_psk,
        st.yellow(&outer_count.to_string())
    );

    if findings.is_empty() {
        println!("\n  {} All zero-trust checks passed.", st.green("✓"));
        return Ok(());
    }

    println!();
    let mut tbl = Table::new(
        2,
        &[
            ("SEV", Align::Left),
            ("CODE", Align::Left),
            ("TARGET", Align::Left),
            ("DETAIL", Align::Left),
        ],
    );
    for f in &findings {
        let sev = match f.severity.as_str() {
            "CRITICAL" | "HIGH" => st.red(&f.severity),
            "MEDIUM" => st.yellow(&f.severity),
            _ => st.dim(&f.severity),
        };
        tbl.row(vec![
            sev,
            st.bold(&f.code),
            f.target.clone(),
            f.message.clone(),
        ]);
    }
    tbl.print(&st);
    Ok(())
}
