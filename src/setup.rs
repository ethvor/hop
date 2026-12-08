#[cfg(target_os = "linux")]
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use anyhow::{Context, Result, bail};
use clap::ValueEnum;

use crate::config::{HopConfig, load_config, load_config_for_mesh_daemon};
use crate::connect::cmd_wake_setup;
#[cfg(target_os = "linux")]
use crate::lsa::write_private_file;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SetupComponent {
    /// Sync the running `hop` binary into `/usr/local/bin/hop` (Linux root/sudo)
    Bin,
    /// Arm persistent Wake-on-LAN (`ethtool wol g` + udev/systemd on Linux, NIC props on Windows, womp on macOS)
    Wol,
    /// Configure scoped passwordless shutdown/reboot/efibootmgr sudoers and systemd user linger (Linux)
    Power,
    /// Install/refresh `wg-hop` + Rosenpass mesh daemon (inner nodes with mesh keys)
    Mesh,
    /// Install/refresh unprivileged `hop routed` link-state routing daemon
    Routed,
    /// Install/refresh non-exec `hop waked` signed Wake-on-LAN outbound poller
    Waked,
}

impl SetupComponent {
    pub fn all() -> &'static [SetupComponent] {
        &[
            SetupComponent::Bin,
            SetupComponent::Wol,
            SetupComponent::Power,
            SetupComponent::Mesh,
            SetupComponent::Routed,
            SetupComponent::Waked,
        ]
    }

    pub fn label(self) -> &'static str {
        match self {
            SetupComponent::Bin => "bin",
            SetupComponent::Wol => "wol",
            SetupComponent::Power => "power",
            SetupComponent::Mesh => "mesh",
            SetupComponent::Routed => "routed",
            SetupComponent::Waked => "waked",
        }
    }
}

pub fn cmd_setup(only: &[SetupComponent]) -> Result<()> {
    let selected: Vec<SetupComponent> = if only.is_empty() {
        SetupComponent::all().to_vec()
    } else {
        let mut dedup = Vec::new();
        for c in only {
            if !dedup.contains(c) {
                dedup.push(*c);
            }
        }
        dedup
    };

    let (cfg_opt, mesh_root_opt) = load_setup_config();
    let mut failures: Vec<String> = Vec::new();

    for comp in selected {
        println!("==> [hop setup: {}]", comp.label());
        let res = match comp {
            SetupComponent::Bin => setup_bin(),
            SetupComponent::Wol => cmd_wake_setup(),
            SetupComponent::Power => setup_power(),
            SetupComponent::Mesh => setup_mesh(cfg_opt.as_ref(), mesh_root_opt.as_ref()),
            SetupComponent::Routed => setup_user_daemon("routed", cfg_opt.as_ref()),
            SetupComponent::Waked => setup_user_daemon("waked", cfg_opt.as_ref()),
        };
        if let Err(e) = res {
            eprintln!("  [fail] {}: {e}", comp.label());
            failures.push(format!("{}: {e}", comp.label()));
        }
    }

    if !failures.is_empty() {
        bail!("hop setup completed with {} error(s):\n  - {}", failures.len(), failures.join("\n  - "));
    }
    println!("==> hop setup complete.");
    Ok(())
}

fn load_setup_config() -> (Option<HopConfig>, Option<PathBuf>) {
    if let Ok((cfg, mesh_root)) = load_config_for_mesh_daemon() {
        return (Some(cfg), Some(mesh_root));
    }
    if let Ok(cfg) = load_config() {
        let mesh_root = crate::config::hop_config_dir().ok().map(|d| d.join("mesh"));
        return (Some(cfg), mesh_root);
    }
    (None, None)
}

#[cfg(unix)]
fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u32>().ok())
        == Some(0)
}

#[cfg(target_os = "linux")]
fn target_user_for_setup() -> Option<String> {
    if let Ok(u) = std::env::var("SUDO_USER") {
        let trimmed = u.trim().to_string();
        if !trimmed.is_empty() && trimmed != "root" {
            return Some(trimmed);
        }
    }
    if let Ok(u) = std::env::var("USER") {
        let trimmed = u.trim().to_string();
        if !trimmed.is_empty() && trimmed != "root" {
            return Some(trimmed);
        }
    }
    None
}

fn setup_bin() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let exe = std::env::current_exe().context("cannot resolve current hop binary")?;
        let dst = PathBuf::from("/usr/local/bin/hop");
        if exe == dst {
            println!("  already running from {}", dst.display());
            return Ok(());
        }
        if is_root() {
            let status = Command::new("install")
                .args(["-m", "0755"])
                .arg(&exe)
                .arg(&dst)
                .status()
                .context("failed running install -m 0755")?;
            if !status.success() {
                bail!("install -m 0755 {} {} failed", exe.display(), dst.display());
            }
            println!("  installed {} -> {}", exe.display(), dst.display());
        } else {
            println!(
                "  skipped (run `sudo {} setup --only bin` to sync into /usr/local/bin/hop)",
                exe.display()
            );
        }
        return Ok(());
    }
    #[cfg(not(target_os = "linux"))]
    {
        let exe = std::env::current_exe().context("cannot resolve current hop binary")?;
        println!("  using {}", exe.display());
        Ok(())
    }
}

fn setup_power() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let Some(user) = target_user_for_setup() else {
            println!("  running as root (no sudoers rule needed)");
            return Ok(());
        };
        if !user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            bail!("refusing unsafe username '{user}' in sudoers rule");
        }
        if !is_root() {
            println!("  skipped (run `sudo hop setup --only power` to write /etc/sudoers.d/90-hop-power and enable linger)");
            return Ok(());
        }
        let rule = format!(
            "{user} ALL=(root) NOPASSWD: /usr/sbin/shutdown, /sbin/shutdown, /usr/bin/systemctl poweroff, /usr/bin/systemctl reboot, /usr/bin/efibootmgr\n"
        );
        let sudoers_path = PathBuf::from("/etc/sudoers.d/90-hop-power");
        let tmp_path = PathBuf::from(format!("/etc/sudoers.d/.90-hop-power.tmp.{}", std::process::id()));
        write_private_file(&tmp_path, rule.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o440))?;
        }
        let check = Command::new("visudo")
            .args(["-cf"])
            .arg(&tmp_path)
            .output()
            .context("failed running visudo -cf")?;
        if !check.status.success() {
            let _ = fs::remove_file(&tmp_path);
            bail!(
                "visudo validation failed: {}",
                String::from_utf8_lossy(&check.stderr).trim()
            );
        }
        fs::rename(&tmp_path, &sudoers_path)?;
        println!(
            "  configured scoped passwordless shutdown/reboot/efibootmgr in {}",
            sudoers_path.display()
        );

        let linger = Command::new("loginctl")
            .args(["enable-linger", &user])
            .status();
        match linger {
            Ok(st) if st.success() => println!("  enabled systemd linger for {user}"),
            _ => println!("  skipped loginctl enable-linger (systemd-logind unavailable)"),
        }
        return Ok(());
    }
    #[cfg(not(target_os = "linux"))]
    {
        println!("  skipped (scoped sudoers + linger applies to Linux hosts)");
        Ok(())
    }
}

fn setup_mesh(cfg: Option<&HopConfig>, mesh_root: Option<&PathBuf>) -> Result<()> {
    let (Some(cfg), Some(mesh_root)) = (cfg, mesh_root) else {
        println!("  skipped (no devices.toml found yet)");
        return Ok(());
    };
    let self_lbl = cfg.self_label();
    let is_inner = cfg
        .devices
        .get(&self_lbl)
        .is_some_and(|d| d.is_inner(true));
    if !is_inner || !mesh_root.join("private.key").is_file() {
        println!("  skipped (device '{self_lbl}' is not an initialized inner mesh node)");
        return Ok(());
    }
    #[cfg(unix)]
    if !is_root() {
        println!("  skipped (run `sudo hop setup --only mesh` to install/restart wg-hop + rosenpass)");
        return Ok(());
    }
    crate::mesh_daemon::cmd_mesh_daemon_install(cfg, mesh_root)
}

fn setup_user_daemon(kind: &str, cfg: Option<&HopConfig>) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        // When invoked via `sudo hop setup`, re-exec `hop setup --only <kind>` as SUDO_USER
        // so `~/` config paths, wake_poll_token_file, and systemd --user resolve to the real owner.
        if is_root()
            && let Some(user) = target_user_for_setup()
        {
            let uid_out = Command::new("id").args(["-u", &user]).output()?;
            let uid = String::from_utf8_lossy(&uid_out.stdout).trim().to_string();
            let bin = if PathBuf::from("/usr/local/bin/hop").is_file() {
                "/usr/local/bin/hop".to_string()
            } else {
                std::env::current_exe()?.display().to_string()
            };
            let runtime_dir = format!("/run/user/{uid}");
            let dbus_addr = format!("unix:path=/run/user/{uid}/bus");
            let status = Command::new("sudo")
                .args([
                    "-u",
                    &user,
                    "env",
                    &format!("XDG_RUNTIME_DIR={runtime_dir}"),
                    &format!("DBUS_SESSION_BUS_ADDRESS={dbus_addr}"),
                    &bin,
                    "setup",
                    "--only",
                    kind,
                ])
                .status()
                .with_context(|| format!("failed running hop setup --only {kind} as {user}"))?;
            if !status.success() {
                bail!("hop setup --only {kind} as {user} exited with {status}");
            }
            return Ok(());
        }
    }

    let Some(cfg) = cfg else {
        println!("  skipped (no devices.toml found yet)");
        return Ok(());
    };
    if kind == "waked"
        && (cfg.hopnet.effective_wake_url().is_none()
            || cfg.hopnet.resolve_wake_poll_token().is_none())
    {
        println!("  skipped (no wake_url + wake_poll_token configured in devices.toml)");
        return Ok(());
    }

    match kind {
        "routed" => crate::routed::cmd_routed_service(cfg, "install"),
        "waked" => crate::waked::cmd_waked_service(cfg, "install"),
        other => bail!("unknown daemon '{other}'"),
    }
}
