use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(target_os = "macos")]
use std::net::IpAddr;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::config::{HopConfig, invoking_user_home, validate_wg_interface_name};
use crate::mesh::{
    RosenpassConfigFile, RosenpassPeerEntry, RosenpassPlan, build_mesh_plan,
    read_regular_file_once, resolve_wg_runtime_interface,
};
use crate::ui::Style;
use crate::vault_crypto::{hex_encode, sha256_bytes};

#[cfg(unix)]
const ROOT_LIBEXEC_DIR: &str = "/usr/local/libexec/hop-mesh";

#[cfg(target_os = "macos")]
const ROOT_STATE_BASE: &str = "/Library/Application Support/hop-mesh";
#[cfg(target_os = "macos")]
const ROOT_META_BASE: &str = "/Library/Application Support/hop-mesh-meta";

#[cfg(target_os = "linux")]
const ROOT_STATE_BASE: &str = "/etc/hop-mesh";
#[cfg(target_os = "linux")]
const ROOT_META_BASE: &str = "/etc/hop-mesh-meta";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MeshInstallRecord {
    schema: String,
    managed_by: String,
    iface: String,
    self_lbl: String,
    rosenpass_installed: bool,
    installed_unix: u64,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct MeshDaemonState {
    pub(crate) platform: String,
    pub(crate) service_name: String,
    pub(crate) installed: bool,
    pub(crate) running: bool,
    pub(crate) rosenpass_configured: bool,
    pub(crate) rosenpass_installed: bool,
    pub(crate) summary: String,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn validate_daemon_iface_label(iface: &str) -> Result<&str> {
    let s = validate_wg_interface_name(iface)?;
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        bail!(
            "interface name '{s}' must contain only [A-Za-z0-9_-] for system daemon installation"
        );
    }
    Ok(s)
}

#[cfg(unix)]
fn require_root_user(action: &str) -> Result<()> {
    let out = Command::new("/usr/bin/id")
        .arg("-u")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .context("failed checking effective user ID via /usr/bin/id")?;
    let uid = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if uid != "0" {
        bail!(
            "`hop mesh daemon {action}` requires root privileges (run: sudo hop mesh daemon {action})"
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn require_root_user(action: &str) -> Result<()> {
    bail!("`hop mesh daemon {action}` is supported on macOS (LaunchDaemon) and Linux (systemd)");
}

#[cfg(unix)]
fn verify_root_owned_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("missing directory {}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        bail!(
            "refusing non-directory or symlink at {} (must be a root-owned directory)",
            path.display()
        );
    }
    if meta.uid() != 0 {
        bail!(
            "refusing non-root directory {} owned by uid {} (must be uid 0)",
            path.display(),
            meta.uid()
        );
    }
    Ok(())
}

/// Ensures `path` exists as a real, root-owned directory (not a symlink) with exact `mode`.
#[cfg(unix)]
fn ensure_root_owned_dir(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    match fs::symlink_metadata(path) {
        Ok(_) => verify_root_owned_dir(path)?,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
                && parent != Path::new("/")
            {
                if parent.exists() {
                    verify_root_owned_dir(parent)?;
                } else {
                    ensure_root_owned_dir(parent, 0o755)?;
                }
            }
            fs::create_dir(path)
                .with_context(|| format!("failed creating root dir {}", path.display()))?;
            verify_root_owned_dir(path)?;
        }
        Err(err) => {
            return Err(err).with_context(|| format!("failed inspecting {}", path.display()));
        }
    }
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .with_context(|| format!("failed setting mode {:o} on {}", mode, path.display()))?;
    Ok(())
}

#[cfg(unix)]
fn sync_parent_dir(parent: &Path) -> Result<()> {
    let dir = File::open(parent)
        .with_context(|| format!("failed opening {} for fsync", parent.display()))?;
    dir.sync_all()
        .with_context(|| format!("failed fsync on {}", parent.display()))
}

/// Atomically writes a root-owned file using `create_new`, `fchmod` on the open descriptor,
/// `sync_all`, rename, and parent-dir fsync. Verifies parent is a root-owned non-symlink dir.
#[cfg(unix)]
fn install_root_file_atomic(dest: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let parent = dest.parent().context("destination path missing parent")?;
    verify_root_owned_dir(parent)?;
    if let Ok(existing) = fs::symlink_metadata(dest)
        && existing.file_type().is_symlink()
    {
        bail!("refusing to overwrite symlink at {}", dest.display());
    }

    let pid = std::process::id();
    let base = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("hop-daemon");

    let mut attempt = 0u32;
    let (tmp, mut file) = loop {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let candidate = parent.join(format!(".{base}.hop-tmp-{pid}-{nanos}-{attempt}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true).mode(mode);
        match opts.open(&candidate) {
            Ok(f) => break (candidate, f),
            Err(err) if err.kind() == ErrorKind::AlreadyExists && attempt < 16 => attempt += 1,
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("failed creating {}", candidate.display()));
            }
        }
    };

    if let Err(err) = file
        .write_all(bytes)
        .and_then(|_| file.set_permissions(fs::Permissions::from_mode(mode)))
        .and_then(|_| file.sync_all())
    {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("failed writing {}", tmp.display()));
    }
    drop(file);
    if let Err(err) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("failed committing {}", dest.display()));
    }
    sync_parent_dir(parent)?;
    Ok(())
}

/// Exclusive per-interface root lock serializing install/uninstall operations.
#[cfg(any(target_os = "macos", target_os = "linux"))]
struct DaemonInstallLock {
    _file: File,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl DaemonInstallLock {
    fn acquire(iface: &str) -> Result<Self> {
        let meta_base = Path::new(ROOT_META_BASE);
        ensure_root_owned_dir(meta_base, 0o755)?;
        let lock_path = meta_base.join(format!(".{iface}.lock"));
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts
            .open(&lock_path)
            .with_context(|| format!("failed opening daemon lock {}", lock_path.display()))?;
        file.lock()
            .with_context(|| format!("failed acquiring daemon lock {}", lock_path.display()))?;
        Ok(Self { _file: file })
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn install_record_path(iface: &str) -> PathBuf {
    Path::new(ROOT_META_BASE).join(format!("{iface}.json"))
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn read_install_record(iface: &str) -> Option<MeshInstallRecord> {
    let path = install_record_path(iface);
    let meta = fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != 0 {
            return None;
        }
    }
    let raw = fs::read_to_string(&path).ok()?;
    let rec: MeshInstallRecord = serde_json::from_str(&raw).ok()?;
    (rec.managed_by == "hop" && rec.iface == iface).then_some(rec)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn write_install_record(rec: &MeshInstallRecord) -> Result<()> {
    ensure_root_owned_dir(Path::new(ROOT_META_BASE), 0o755)?;
    let bytes = serde_json::to_vec_pretty(rec)?;
    install_root_file_atomic(&install_record_path(&rec.iface), &bytes, 0o644)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn find_source_binary(name: &str) -> Option<PathBuf> {
    // Deliberately excludes ROOT_LIBEXEC_DIR so reinstall always compares against & refreshes from the real source binary.
    let mut candidates: Vec<PathBuf> = vec![
        PathBuf::from("/usr/bin").join(name),
        PathBuf::from("/usr/sbin").join(name),
        PathBuf::from("/sbin").join(name),
        PathBuf::from("/usr/local/bin").join(name),
        PathBuf::from("/opt/homebrew/bin").join(name),
    ];
    if let Some(home) = invoking_user_home().or_else(dirs::home_dir) {
        candidates.push(home.join(".local").join("bin").join(name));
        candidates.push(home.join(".cargo").join("bin").join(name));
    }
    for cand in candidates {
        if let Ok(canon) = fs::canonicalize(&cand)
            && canon.is_file()
        {
            return Some(canon);
        }
    }
    None
}

/// Opens the source binary ONCE, validates regular file via `fstat`, reads bytes from that exact
/// descriptor, computes SHA-256, and updates `/usr/local/libexec/hop-mesh/<name>` whenever the digest differs.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn install_root_binary(name: &str) -> Result<(PathBuf, String, u32, PathBuf)> {
    use std::os::unix::fs::MetadataExt;
    let src = find_source_binary(name).with_context(|| {
        format!(
            "required binary '{name}' not found (checked /usr/bin, /usr/sbin, /usr/local/bin, /opt/homebrew/bin, ~/.local/bin, ~/.cargo/bin)"
        )
    })?;
    let mut file =
        File::open(&src).with_context(|| format!("failed opening source binary {}", src.display()))?;
    let fmeta = file
        .metadata()
        .with_context(|| format!("failed fstat on {}", src.display()))?;
    if !fmeta.is_file() {
        bail!("refusing non-regular binary at {}", src.display());
    }
    let src_uid = fmeta.uid();
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .with_context(|| format!("failed reading binary {}", src.display()))?;
    if bytes.is_empty() {
        bail!("refusing empty binary at {}", src.display());
    }
    let digest = hex_encode(&sha256_bytes(&bytes));

    let libexec = Path::new(ROOT_LIBEXEC_DIR);
    ensure_root_owned_dir(libexec, 0o755)?;
    let dest = libexec.join(name);

    let already_same = fs::read(&dest)
        .ok()
        .is_some_and(|existing| hex_encode(&sha256_bytes(&existing)) == digest);
    if !already_same {
        install_root_file_atomic(&dest, &bytes, 0o755)?;
    }
    Ok((dest, digest, src_uid, src))
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn validate_rosenpass_strict(rp_bin: &Path, toml_path: &Path) -> Result<()> {
    let out = Command::new(rp_bin)
        .args(["validate", &toml_path.display().to_string()])
        .stdin(Stdio::null())
        .output()
        .context("failed executing rosenpass validate")?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let combined = format!("{stdout}\n{stderr}");
    // Note: rosenpass 0.2.3 prints validate output to stderr and can exit 0 on schema errors;
    // require BOTH explicit success markers and zero failure markers.
    let ok_schema = combined.contains("is valid TOML and conforms to the expected schema");
    let ok_logic = combined.contains("passed all logical checks");
    let has_err = combined.to_ascii_lowercase().contains("error")
        || combined.to_ascii_lowercase().contains("does not exist")
        || combined.to_ascii_lowercase().contains("invalid");
    if !out.status.success() || !ok_schema || !ok_logic || has_err {
        bail!(
            "rosenpass validate rejected {}: {}",
            toml_path.display(),
            combined.trim()
        );
    }
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn stage_rosenpass_into_dir(
    rp: &RosenpassPlan,
    staging_dir: &Path,
    final_state_dir: &Path,
    device_value: &str,
    toml_filename: &str,
    rp_bin: &Path,
) -> Result<PathBuf> {
    let psks_staging = staging_dir.join("psks");
    ensure_root_owned_dir(&psks_staging, 0o700)?;

    let sk_bytes = read_regular_file_once(&rp.src_sk_path, "Rosenpass secret key")?;
    let pk_bytes = read_regular_file_once(&rp.src_pk_path, "Rosenpass public key")?;
    let staging_sk = staging_dir.join("rosenpass.sk");
    let staging_pk = staging_dir.join("rosenpass.pk");
    install_root_file_atomic(&staging_sk, &sk_bytes, 0o600)?;
    install_root_file_atomic(&staging_pk, &pk_bytes, 0o644)?;

    let mut staging_peers = Vec::with_capacity(rp.peers.len());
    let mut final_peers = Vec::with_capacity(rp.peers.len());
    for peer in &rp.peers {
        let peer_pk_bytes = read_regular_file_once(
            &peer.src_pk_path,
            &format!("Rosenpass peer public key for '{}'", peer.clean_alias),
        )?;
        let st_peer_pk = staging_dir.join(format!("rosenpass-{}.pk", peer.clean_alias));
        let st_peer_psk = psks_staging.join(&peer.psk_filename);
        install_root_file_atomic(&st_peer_pk, &peer_pk_bytes, 0o644)?;
        // Reuse the EXACT validated PSK bytes already embedded in WireGuard config (no race/mismatch!).
        install_root_file_atomic(&st_peer_psk, peer.psk_content.as_bytes(), 0o600)?;

        staging_peers.push(RosenpassPeerEntry {
            public_key: st_peer_pk.display().to_string(),
            pre_shared_key: st_peer_psk.display().to_string(),
            endpoint: peer.endpoint.clone(),
            device: device_value.to_string(),
            peer: peer.wg_pubkey.clone(),
        });
        final_peers.push(RosenpassPeerEntry {
            public_key: final_state_dir
                .join(format!("rosenpass-{}.pk", peer.clean_alias))
                .display()
                .to_string(),
            pre_shared_key: final_state_dir
                .join("psks")
                .join(&peer.psk_filename)
                .display()
                .to_string(),
            endpoint: peer.endpoint.clone(),
            device: device_value.to_string(),
            peer: peer.wg_pubkey.clone(),
        });
    }

    // Validate against the staging paths BEFORE swapping into the live directory!
    let check_doc = RosenpassConfigFile {
        secret_key: staging_sk.display().to_string(),
        public_key: staging_pk.display().to_string(),
        listen: rp.listen.clone(),
        peers: staging_peers,
    };
    let check_toml = staging_dir.join(".validate.toml");
    install_root_file_atomic(
        &check_toml,
        toml::to_string_pretty(&check_doc)?.as_bytes(),
        0o600,
    )?;
    validate_rosenpass_strict(rp_bin, &check_toml)?;
    let _ = fs::remove_file(&check_toml);

    // Write the final config referencing `final_state_dir`.
    let final_doc = RosenpassConfigFile {
        secret_key: final_state_dir.join("rosenpass.sk").display().to_string(),
        public_key: final_state_dir.join("rosenpass.pk").display().to_string(),
        listen: rp.listen.clone(),
        peers: final_peers,
    };
    let toml_text = toml::to_string_pretty(&final_doc)?;
    let staged_toml = staging_dir.join(toml_filename);
    install_root_file_atomic(&staged_toml, toml_text.as_bytes(), 0o600)?;
    Ok(final_state_dir.join(toml_filename))
}

/// Atomically swaps `staging_dir` into `state_dir`, purging any removed peer keys/disabled Rosenpass state.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn promote_staged_state_dir(staging_dir: &Path, state_dir: &Path) -> Result<()> {
    let parent = state_dir.parent().context("state dir missing parent")?;
    verify_root_owned_dir(parent)?;
    let backup = parent.join(format!(
        ".{}.prev-{}",
        state_dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("hop"),
        std::process::id()
    ));
    if backup.exists() {
        let _ = fs::remove_dir_all(&backup);
    }
    let had_old = state_dir.exists();
    if had_old {
        fs::rename(state_dir, &backup)
            .with_context(|| format!("failed rotating old {}", state_dir.display()))?;
    }
    if let Err(err) = fs::rename(staging_dir, state_dir) {
        if had_old {
            let _ = fs::rename(&backup, state_dir);
        }
        return Err(err).with_context(|| format!("failed promoting {}", state_dir.display()));
    }
    sync_parent_dir(parent)?;
    if had_old {
        let _ = fs::remove_dir_all(&backup);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn systemctl_bin() -> &'static str {
    if Path::new("/usr/bin/systemctl").is_file() {
        "/usr/bin/systemctl"
    } else {
        "/bin/systemctl"
    }
}

pub(crate) fn probe_mesh_daemon_state(iface: &str, rosenpass_configured: bool) -> MeshDaemonState {
    let Ok(safe_iface) = validate_daemon_iface_label(iface) else {
        return MeshDaemonState {
            platform: std::env::consts::OS.to_string(),
            service_name: iface.to_string(),
            installed: false,
            running: false,
            rosenpass_configured,
            rosenpass_installed: false,
            summary: "invalid interface".to_string(),
        };
    };

    #[cfg(target_os = "macos")]
    {
        let label = format!("com.hop.mesh.{safe_iface}");
        let rec = read_install_record(safe_iface);
        let plist = PathBuf::from(format!("/Library/LaunchDaemons/{label}.plist"));
        let installed = rec.is_some() && plist.is_file();
        let rosenpass_installed = rec.as_ref().is_some_and(|r| r.rosenpass_installed);
        let running = if installed {
            Command::new("/bin/launchctl")
                .args(["print", &format!("system/{label}")])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .output()
                .ok()
                .filter(|o| o.status.success())
                .is_some_and(|o| {
                    let s = String::from_utf8_lossy(&o.stdout);
                    s.contains("state = running") || s.contains("pid = ")
                })
        } else {
            false
        };
        let summary = if running {
            format!("active ({label})")
        } else if installed {
            format!("installed, stopped ({label})")
        } else {
            "not installed".to_string()
        };
        MeshDaemonState {
            platform: "macos-launchd".to_string(),
            service_name: label,
            installed,
            running,
            rosenpass_configured,
            rosenpass_installed,
            summary,
        }
    }

    #[cfg(target_os = "linux")]
    {
        let wg_unit = format!("wg-quick@{safe_iface}.service");
        let rp_unit = format!("rosenpass-{safe_iface}.service");
        let rec = read_install_record(safe_iface);
        let installed = rec.is_some();
        let rosenpass_installed = rec.as_ref().is_some_and(|r| r.rosenpass_installed);
        let sc = systemctl_bin();
        let wg_active = Command::new(sc)
            .args(["is-active", "--quiet", &wg_unit])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        let rp_active = if rosenpass_installed {
            Command::new(sc)
                .args(["is-active", "--quiet", &rp_unit])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        } else {
            true
        };
        let running = installed && wg_active && rp_active;
        let summary = if running {
            if rosenpass_installed {
                format!("active ({wg_unit} + {rp_unit})")
            } else {
                format!("active ({wg_unit})")
            }
        } else if installed {
            format!("installed, partial/stopped ({wg_unit})")
        } else {
            "not installed".to_string()
        };
        MeshDaemonState {
            platform: "linux-systemd".to_string(),
            service_name: if rosenpass_installed {
                format!("{wg_unit}+{rp_unit}")
            } else {
                wg_unit
            },
            installed,
            running,
            rosenpass_configured,
            rosenpass_installed,
            summary,
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        MeshDaemonState {
            platform: std::env::consts::OS.to_string(),
            service_name: safe_iface.to_string(),
            installed: false,
            running: false,
            rosenpass_configured,
            rosenpass_installed: false,
            summary: "unsupported OS".to_string(),
        }
    }
}

pub fn cmd_mesh_daemon_status(cfg: &HopConfig, as_json: bool) -> Result<()> {
    let iface = validate_daemon_iface_label(&cfg.mesh.interface)?;
    let state = probe_mesh_daemon_state(iface, cfg.mesh.rosenpass);
    let rt_iface = resolve_wg_runtime_interface(cfg, iface);
    if as_json {
        let obj = serde_json::json!({
            "daemon": state,
            "interface": iface,
            "runtime_interface": rt_iface,
        });
        println!("{}", serde_json::to_string_pretty(&obj)?);
        return Ok(());
    }
    let st = Style::stdout();
    st.header("hop mesh daemon status", Some(iface));
    println!("  platform:             {}", state.platform);
    println!("  service:              {}", state.service_name);
    println!("  installed:            {}", state.installed);
    println!(
        "  running:              {}",
        if state.running {
            st.green("yes")
        } else {
            st.yellow("no")
        }
    );
    if let Some(rt) = rt_iface {
        println!("  runtime interface:    {rt}");
    }
    println!("  rosenpass configured: {}", state.rosenpass_configured);
    println!("  rosenpass installed:  {}", state.rosenpass_installed);
    println!("  status:               {}", state.summary);
    Ok(())
}

#[cfg(target_os = "macos")]
fn build_macos_launcher_script(
    iface: &str,
    state_dir: &Path,
    self_ip: IpAddr,
    prefix_len: u8,
    peer_ips: &[IpAddr],
    enable_rosenpass: bool,
) -> String {
    let state_str = state_dir.display().to_string();
    let ifconfig_line = match self_ip {
        IpAddr::V4(v4) => format!("/sbin/ifconfig \"$UTUN\" inet {v4}/{prefix_len} {v4} alias"),
        IpAddr::V6(v6) => format!("/sbin/ifconfig \"$UTUN\" inet6 {v6}/{prefix_len} alias"),
    };
    let mut apply_routes_body = String::new();
    let mut verify_routes_body = String::new();
    for ip in peer_ips {
        match ip {
            IpAddr::V4(v4) => {
                apply_routes_body.push_str(&format!(
                    "  /sbin/route -q -n add -inet {v4}/32 -interface \"$UTUN\" >/dev/null 2>&1 || /sbin/route -q -n change -inet {v4}/32 -interface \"$UTUN\" >/dev/null 2>&1 || true\n"
                ));
                verify_routes_body.push_str(&format!(
                    "  if ! /sbin/route -n get -inet {v4} 2>/dev/null | /usr/bin/grep -Eq \"^[[:space:]]*interface:[[:space:]]*$UTUN$\"; then return 1; fi\n"
                ));
            }
            IpAddr::V6(v6) => {
                apply_routes_body.push_str(&format!(
                    "  /sbin/route -q -n add -inet6 {v6}/128 -interface \"$UTUN\" >/dev/null 2>&1 || /sbin/route -q -n change -inet6 {v6}/128 -interface \"$UTUN\" >/dev/null 2>&1 || true\n"
                ));
                verify_routes_body.push_str(&format!(
                    "  if ! /sbin/route -n get -inet6 {v6} 2>/dev/null | /usr/bin/grep -Eq \"^[[:space:]]*interface:[[:space:]]*$UTUN$\"; then return 1; fi\n"
                ));
            }
        }
    }
    if apply_routes_body.is_empty() {
        apply_routes_body.push_str("  :\n");
        verify_routes_body.push_str("  :\n");
    }

    let rp_start_block = if enable_rosenpass {
        r#"umask 077
TMP_RP="$(/usr/bin/mktemp "$STATE_DIR/.rosenpass.XXXXXX")"
/usr/bin/sed "s/^device = \"__HOP_UTUN__\"$/device = \"$UTUN\"/" "$STATE_DIR/rosenpass.template.toml" > "$TMP_RP"
/bin/chmod 600 "$TMP_RP"
/bin/mv "$TMP_RP" "$STATE_DIR/rosenpass.toml"
"$LIBEXEC/rosenpass" exchange-config "$STATE_DIR/rosenpass.toml" &
RP_PID=$!
"#
    } else {
        ""
    };

    let alive_check = if enable_rosenpass {
        r#"kill -0 "$WG_PID" 2>/dev/null && kill -0 "$RP_PID" 2>/dev/null"#
    } else {
        r#"kill -0 "$WG_PID" 2>/dev/null"#
    };

    format!(
        r#"#!/bin/sh
set -eu
umask 077
export PATH="{ROOT_LIBEXEC_DIR}:/usr/sbin:/sbin:/usr/bin:/bin"
LIBEXEC="{ROOT_LIBEXEC_DIR}"
STATE_DIR="{state_str}"
IFACE="{iface}"
NAME_FILE="/var/run/wireguard/$IFACE.name"
WG_PID=""
RP_PID=""
UTUN=""

cleanup() {{
  trap - EXIT TERM INT
  if [ -n "$RP_PID" ]; then
    kill "$RP_PID" 2>/dev/null || true
    wait "$RP_PID" 2>/dev/null || true
  fi
  if [ -n "$WG_PID" ]; then
    kill "$WG_PID" 2>/dev/null || true
    wait "$WG_PID" 2>/dev/null || true
  fi
  if [ -n "$UTUN" ]; then
    rm -f "/var/run/wireguard/$UTUN.sock"
  fi
  rm -f "$NAME_FILE"
}}
trap cleanup EXIT
trap 'exit 143' TERM
trap 'exit 130' INT

apply_routes() {{
{apply_routes_body}}}

verify_routes() {{
{verify_routes_body}}}

mkdir -p /var/run/wireguard
if [ -f "$NAME_FILE" ]; then
  OLD_UTUN="$(cat "$NAME_FILE" 2>/dev/null || true)"
  case "$OLD_UTUN" in
    utun[0-9]*)
      if [ -S "/var/run/wireguard/$OLD_UTUN.sock" ] && "$LIBEXEC/wg" show "$OLD_UTUN" >/dev/null 2>&1; then
        echo "hop-mesh: refusing to start while another live tunnel ($OLD_UTUN) owns $NAME_FILE" >&2
        exit 1
      fi
      ;;
  esac
  rm -f "$NAME_FILE"
fi

WG_TUN_NAME_FILE="$NAME_FILE" "$LIBEXEC/wireguard-go" -f utun &
WG_PID=$!

i=0
while [ "$i" -lt 100 ]; do
  if [ -s "$NAME_FILE" ]; then
    CAND="$(cat "$NAME_FILE" 2>/dev/null || true)"
    case "$CAND" in
      utun[0-9]*)
        if [ -S "/var/run/wireguard/$CAND.sock" ]; then
          UTUN="$CAND"
          break
        fi
        ;;
    esac
  fi
  kill -0 "$WG_PID" 2>/dev/null || exit 1
  sleep 0.1
  i=$((i + 1))
done

if [ -z "$UTUN" ]; then
  echo "hop-mesh: timed out waiting for wireguard-go utun interface" >&2
  exit 1
fi

"$LIBEXEC/wg" setconf "$UTUN" "$STATE_DIR/wg-only.conf"
{ifconfig_line}
/sbin/ifconfig "$UTUN" up
apply_routes
if ! verify_routes; then
  echo "hop-mesh: route verification failed for $UTUN (conflicting route)" >&2
  exit 1
fi

{rp_start_block}
while {alive_check}; do
  if ! verify_routes; then
    apply_routes
    if ! verify_routes; then
      echo "hop-mesh: lost route on $UTUN and could not restore; restarting" >&2
      exit 1
    fi
  fi
  sleep 5
done
exit 1
"#
    )
}

#[cfg(target_os = "macos")]
fn build_macos_launchd_plist(label: &str, script_path: &Path, log_path: &Path) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{}</string>
  </array>
  <key>Umask</key>
  <integer>63</integer>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>5</integer>
  <key>StandardOutPath</key>
  <string>{}</string>
  <key>StandardErrorPath</key>
  <string>{}</string>
</dict>
</plist>
"#,
        script_path.display(),
        log_path.display(),
        log_path.display()
    )
}

#[cfg(target_os = "macos")]
fn ensure_private_log_file(log_path: &Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    verify_root_owned_dir(log_path.parent().context("log path missing parent")?)?;
    match fs::symlink_metadata(log_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() || meta.uid() != 0 {
                bail!(
                    "refusing non-root or symlink log file at {}",
                    log_path.display()
                );
            }
            fs::set_permissions(log_path, fs::Permissions::from_mode(0o600))?;
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true).mode(0o600);
            let f = opts
                .open(log_path)
                .with_context(|| format!("failed creating log {}", log_path.display()))?;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        Err(err) => return Err(err).context("failed inspecting log file"),
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn bootout_launchd_and_wait(label: &str) -> Result<()> {
    let target = format!("system/{label}");
    let out = Command::new("/bin/launchctl")
        .args(["bootout", &target])
        .stdin(Stdio::null())
        .output()
        .context("failed invoking /bin/launchctl bootout")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let not_loaded = err.contains("Could not find service")
            || err.contains("No such process")
            || out.status.code() == Some(3)
            || out.status.code() == Some(113);
        if !not_loaded {
            bail!("launchctl bootout {target} failed: {}", err.trim());
        }
        return Ok(());
    }
    for _ in 0..25 {
        let check = Command::new("/bin/launchctl")
            .args(["print", &target])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if check.is_ok_and(|s| !s.success()) {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    bail!("timed out waiting for LaunchDaemon {label} to exit after bootout");
}

pub fn cmd_mesh_daemon_install(cfg: &HopConfig, mesh_root: &Path) -> Result<()> {
    require_root_user("install")?;
    let iface = validate_daemon_iface_label(&cfg.mesh.interface)?;

    #[cfg(target_os = "macos")]
    {
        let _lock = DaemonInstallLock::acquire(iface)?;
        let existing_record = read_install_record(iface);
        let plan = build_mesh_plan(cfg, mesh_root, existing_record.is_some())?;

        let (wg_bin, wg_sha, wg_uid, wg_src) = install_root_binary("wg")?;
        let (_wggo_bin, wggo_sha, wggo_uid, wggo_src) = install_root_binary("wireguard-go")?;
        let rp_installed_info = if plan.rosenpass.is_some() {
            Some(install_root_binary("rosenpass")?)
        } else {
            None
        };

        verify_root_owned_dir(Path::new("/Library/LaunchDaemons"))?;
        let base_dir = Path::new(ROOT_STATE_BASE);
        ensure_root_owned_dir(base_dir, 0o700)?;
        let state_dir = base_dir.join(iface);
        let staging_dir = base_dir.join(format!(".{iface}.staging-{}", std::process::id()));
        if staging_dir.exists() {
            fs::remove_dir_all(&staging_dir)?;
        }
        ensure_root_owned_dir(&staging_dir, 0o700)?;

        // Stage and validate EVERYTHING before touching the running daemon!
        let stage_result: Result<()> = (|| {
            let wg_only_path = staging_dir.join("wg-only.conf");
            install_root_file_atomic(&wg_only_path, plan.wg_only_conf.as_bytes(), 0o600)?;
            if let Some(ref rp) = plan.rosenpass {
                let (rp_bin, _, _, _) = rp_installed_info.as_ref().unwrap();
                let _ = stage_rosenpass_into_dir(
                    rp,
                    &staging_dir,
                    &state_dir,
                    "__HOP_UTUN__",
                    "rosenpass.template.toml",
                    rp_bin,
                )?;
            }
            Ok(())
        })();
        if let Err(err) = stage_result {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }

        let label = format!("com.hop.mesh.{iface}");
        let script_path = Path::new(ROOT_LIBEXEC_DIR).join(format!("start-{iface}.sh"));
        let plist_path = PathBuf::from(format!("/Library/LaunchDaemons/{label}.plist"));
        let log_path = PathBuf::from(format!("/var/log/hop-mesh-{iface}.log"));

        ensure_private_log_file(&log_path)?;
        bootout_launchd_and_wait(&label)?;

        // Refuse to clobber an active unmanaged WireGuard tunnel on the same interface!
        let name_file = PathBuf::from(format!("/var/run/wireguard/{iface}.name"));
        if let Ok(existing_utun) = fs::read_to_string(&name_file) {
            let t = existing_utun.trim();
            if t.starts_with("utun")
                && Command::new(&wg_bin)
                    .args(["show", t])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success())
            {
                let _ = fs::remove_dir_all(&staging_dir);
                bail!(
                    "an unmanaged live WireGuard tunnel ({t}) currently owns '{iface}'; stop it first (`sudo wg-quick down {iface}`) and re-run `sudo hop mesh daemon install`"
                );
            }
        }

        promote_staged_state_dir(&staging_dir, &state_dir)?;

        let script = build_macos_launcher_script(
            iface,
            &state_dir,
            plan.self_ip,
            plan.prefix_len,
            &plan.peer_ips,
            plan.rosenpass.is_some(),
        );
        install_root_file_atomic(&script_path, script.as_bytes(), 0o755)?;
        let plist = build_macos_launchd_plist(&label, &script_path, &log_path);
        install_root_file_atomic(&plist_path, plist.as_bytes(), 0o644)?;
        write_install_record(&MeshInstallRecord {
            schema: "hop.mesh.install/v1".to_string(),
            managed_by: "hop".to_string(),
            iface: iface.to_string(),
            self_lbl: plan.self_lbl.clone(),
            rosenpass_installed: plan.rosenpass.is_some(),
            installed_unix: now_unix(),
        })?;

        // RunAtLoad=true starts the daemon cleanly on bootstrap (no redundant kickstart).
        let boot_out = Command::new("/bin/launchctl")
            .args(["bootstrap", "system", &plist_path.display().to_string()])
            .stdin(Stdio::null())
            .output()
            .context("failed invoking /bin/launchctl bootstrap")?;
        if !boot_out.status.success() {
            bail!(
                "launchctl bootstrap failed: {}",
                String::from_utf8_lossy(&boot_out.stderr).trim()
            );
        }

        // Verify real readiness: utun exists, `wg show <utun>` succeeds, and launchd job stays running!
        let mut live_utun = None;
        for _ in 0..25 {
            std::thread::sleep(std::time::Duration::from_millis(200));
            if let Ok(raw) = fs::read_to_string(&name_file) {
                let t = raw.trim();
                if t.starts_with("utun")
                    && Command::new(&wg_bin)
                        .args(["show", t])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .is_ok_and(|s| s.success())
                {
                    live_utun = Some(t.to_string());
                    break;
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(400));
        let daemon_state = probe_mesh_daemon_state(iface, cfg.mesh.rosenpass);
        if live_utun.is_none() || !daemon_state.running {
            let tail = fs::read_to_string(&log_path).unwrap_or_default();
            bail!(
                "LaunchDaemon '{label}' did not reach healthy running state (check {}):\n{}",
                log_path.display(),
                tail.lines().rev().take(15).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n")
            );
        }

        let st = Style::stdout();
        st.header("hop mesh daemon install", Some(&label));
        println!("  wg:           {} (uid={wg_uid}, sha256={})", wg_src.display(), &wg_sha[..16]);
        println!("  wireguard-go: {} (uid={wggo_uid}, sha256={})", wggo_src.display(), &wggo_sha[..16]);
        if let Some((_, rp_sha, rp_uid, rp_src)) = rp_installed_info.as_ref() {
            println!("  rosenpass:    {} (uid={rp_uid}, sha256={})", rp_src.display(), &rp_sha[..16]);
        }
        println!("  root state:   {}", st.cyan(&state_dir.display().to_string()));
        println!("  launchd:      {}", st.green(&plist_path.display().to_string()));
        println!("  log (0600):   {}", log_path.display());
        println!(
            "  live tunnel:  {}",
            st.green(&format!("{iface} -> {} (running)", live_utun.unwrap()))
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let _lock = DaemonInstallLock::acquire(iface)?;
        let existing_record = read_install_record(iface);
        let wg_dir = Path::new("/etc/wireguard");
        ensure_root_owned_dir(wg_dir, 0o700)?;
        let wg_conf_path = wg_dir.join(format!("{iface}.conf"));

        // Refuse to clobber an independently managed WireGuard config on first install!
        if existing_record.is_none() && wg_conf_path.exists() {
            let existing_text = fs::read_to_string(&wg_conf_path).unwrap_or_default();
            if !existing_text.starts_with("# Generated by `hop mesh render`") {
                bail!(
                    "refusing to overwrite existing unmanaged WireGuard config at {} (not managed by hop)",
                    wg_conf_path.display()
                );
            }
        }

        let plan = build_mesh_plan(cfg, mesh_root, existing_record.is_some())?;
        let (_wg_bin, wg_sha, wg_uid, wg_src) = install_root_binary("wg")?;
        let rp_installed_info = if plan.rosenpass.is_some() {
            Some(install_root_binary("rosenpass")?)
        } else {
            None
        };

        verify_root_owned_dir(Path::new("/etc/systemd/system"))?;
        let base_dir = Path::new(ROOT_STATE_BASE);
        ensure_root_owned_dir(base_dir, 0o700)?;
        let state_dir = base_dir.join(iface);
        let staging_dir = base_dir.join(format!(".{iface}.staging-{}", std::process::id()));
        if staging_dir.exists() {
            fs::remove_dir_all(&staging_dir)?;
        }

        let rp_final_toml = if let Some(ref rp) = plan.rosenpass {
            ensure_root_owned_dir(&staging_dir, 0o700)?;
            let (rp_bin, _, _, _) = rp_installed_info.as_ref().unwrap();
            match stage_rosenpass_into_dir(
                rp,
                &staging_dir,
                &state_dir,
                iface,
                "rosenpass.toml",
                rp_bin,
            ) {
                Ok(p) => Some(p),
                Err(err) => {
                    let _ = fs::remove_dir_all(&staging_dir);
                    return Err(err);
                }
            }
        } else {
            None
        };

        // All validation passed! Now commit atomically.
        install_root_file_atomic(&wg_conf_path, plan.wg_quick_conf.as_bytes(), 0o600)?;

        let wg_unit = format!("wg-quick@{iface}.service");
        let rp_unit = format!("rosenpass-{iface}.service");
        let rp_unit_path = PathBuf::from(format!("/etc/systemd/system/{rp_unit}"));
        let sc = systemctl_bin();

        if let Some(ref rp_toml) = rp_final_toml {
            promote_staged_state_dir(&staging_dir, &state_dir)?;
            let (rp_bin, _, _, _) = rp_installed_info.as_ref().unwrap();
            let unit_text = format!(
                r#"[Unit]
Description=Hop Mesh Rosenpass PQ-PSK Daemon ({iface})
After=network-online.target {wg_unit}
Requires={wg_unit}
PartOf={wg_unit}

[Service]
Type=simple
Environment="PATH={ROOT_LIBEXEC_DIR}:/usr/sbin:/sbin:/usr/bin:/bin"
ExecStart={} exchange-config {}
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target {wg_unit}
"#,
                rp_bin.display(),
                rp_toml.display()
            );
            install_root_file_atomic(&rp_unit_path, unit_text.as_bytes(), 0o644)?;
        } else {
            if rp_unit_path.exists() {
                let _ = Command::new(sc).args(["disable", "--now", &rp_unit]).status();
                let _ = fs::remove_file(&rp_unit_path);
            }
            if state_dir.exists() {
                fs::remove_dir_all(&state_dir)?;
            }
        }

        write_install_record(&MeshInstallRecord {
            schema: "hop.mesh.install/v1".to_string(),
            managed_by: "hop".to_string(),
            iface: iface.to_string(),
            self_lbl: plan.self_lbl.clone(),
            rosenpass_installed: plan.rosenpass.is_some(),
            installed_unix: now_unix(),
        })?;

        if !Command::new(sc).arg("daemon-reload").status()?.success() {
            bail!("systemctl daemon-reload failed");
        }
        let mut units = vec![wg_unit.as_str()];
        if plan.rosenpass.is_some() {
            units.push(rp_unit.as_str());
        }
        let mut enable_args = vec!["enable"];
        enable_args.extend(units.iter().copied());
        if !Command::new(sc).args(&enable_args).status()?.success() {
            bail!("systemctl enable failed");
        }
        let mut restart_args = vec!["restart"];
        restart_args.extend(units.iter().copied());
        if !Command::new(sc).args(&restart_args).status()?.success() {
            bail!("systemctl restart failed");
        }

        std::thread::sleep(std::time::Duration::from_millis(500));
        let daemon_state = probe_mesh_daemon_state(iface, cfg.mesh.rosenpass);
        if !daemon_state.running {
            bail!(
                "systemd daemon did not stay active after start (check `journalctl -u {wg_unit} -u {rp_unit}`)"
            );
        }

        let st = Style::stdout();
        st.header("hop mesh daemon install", Some(&wg_unit));
        println!("  wg:         {} (uid={wg_uid}, sha256={})", wg_src.display(), &wg_sha[..16]);
        if let Some((_, rp_sha, rp_uid, rp_src)) = rp_installed_info.as_ref() {
            println!("  rosenpass:  {} (uid={rp_uid}, sha256={})", rp_src.display(), &rp_sha[..16]);
        }
        println!("  wg config:  {}", st.green(&wg_conf_path.display().to_string()));
        println!("  status:     {}", st.green(&daemon_state.summary));
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (iface, mesh_root);
        bail!("`hop mesh daemon install` is supported on macOS and Linux only");
    }
}

pub fn cmd_mesh_daemon_uninstall(cfg: &HopConfig) -> Result<()> {
    require_root_user("uninstall")?;
    let iface = validate_daemon_iface_label(&cfg.mesh.interface)?;

    #[cfg(target_os = "macos")]
    {
        let _lock = DaemonInstallLock::acquire(iface)?;
        let Some(_rec) = read_install_record(iface) else {
            bail!(
                "no hop-managed LaunchDaemon record found for '{iface}' (refusing to touch unmanaged services)"
            );
        };
        let label = format!("com.hop.mesh.{iface}");
        let plist_path = PathBuf::from(format!("/Library/LaunchDaemons/{label}.plist"));
        let script_path = Path::new(ROOT_LIBEXEC_DIR).join(format!("start-{iface}.sh"));
        let state_dir = Path::new(ROOT_STATE_BASE).join(iface);
        let log_path = PathBuf::from(format!("/var/log/hop-mesh-{iface}.log"));

        bootout_launchd_and_wait(&label)?;

        for f in [&plist_path, &script_path, &log_path] {
            if let Err(err) = fs::remove_file(f)
                && err.kind() != ErrorKind::NotFound
            {
                return Err(err).with_context(|| format!("failed removing {}", f.display()));
            }
        }
        if state_dir.exists() {
            fs::remove_dir_all(&state_dir)
                .with_context(|| format!("failed removing {}", state_dir.display()))?;
        }
        let rec_path = install_record_path(iface);
        if let Err(err) = fs::remove_file(&rec_path)
            && err.kind() != ErrorKind::NotFound
        {
            return Err(err).with_context(|| format!("failed removing {}", rec_path.display()));
        }
        println!(
            "Uninstalled macOS LaunchDaemon '{label}', log, and root runtime state (keys in ~/.config/hop/mesh/ preserved)."
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let _lock = DaemonInstallLock::acquire(iface)?;
        let Some(_rec) = read_install_record(iface) else {
            bail!(
                "no hop-managed systemd installation record found for '{iface}' (refusing to stop or delete an unmanaged WireGuard VPN)"
            );
        };
        let wg_unit = format!("wg-quick@{iface}.service");
        let rp_unit = format!("rosenpass-{iface}.service");
        let rp_unit_path = PathBuf::from(format!("/etc/systemd/system/{rp_unit}"));
        let state_dir = Path::new(ROOT_STATE_BASE).join(iface);
        let wg_conf = PathBuf::from(format!("/etc/wireguard/{iface}.conf"));
        let sc = systemctl_bin();

        for unit in [&rp_unit, &wg_unit] {
            let out = Command::new(sc)
                .args(["disable", "--now", unit])
                .stdin(Stdio::null())
                .output()
                .with_context(|| format!("failed stopping/disabling {unit}"))?;
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr);
                let missing = err.contains("does not exist") || err.contains("not loaded");
                if !missing {
                    bail!("systemctl disable --now {unit} failed: {}", err.trim());
                }
            }
            if Command::new(sc)
                .args(["is-active", "--quiet", unit])
                .status()
                .is_ok_and(|s| s.success())
            {
                bail!("{unit} is still active after stop; refusing to delete its config");
            }
        }

        for f in [&rp_unit_path, &wg_conf] {
            if let Err(err) = fs::remove_file(f)
                && err.kind() != ErrorKind::NotFound
            {
                return Err(err).with_context(|| format!("failed removing {}", f.display()));
            }
        }
        if state_dir.exists() {
            fs::remove_dir_all(&state_dir)
                .with_context(|| format!("failed removing {}", state_dir.display()))?;
        }
        let rec_path = install_record_path(iface);
        if let Err(err) = fs::remove_file(&rec_path)
            && err.kind() != ErrorKind::NotFound
        {
            return Err(err).with_context(|| format!("failed removing {}", rec_path.display()));
        }
        if !Command::new(sc).arg("daemon-reload").status()?.success() {
            bail!("systemctl daemon-reload failed");
        }
        println!(
            "Uninstalled systemd services ({wg_unit}, {rp_unit}) and removed root runtime state (keys in ~/.config/hop/mesh/ preserved)."
        );
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = iface;
        bail!("`hop mesh daemon uninstall` is supported on macOS and Linux only");
    }
}
