use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use zeroize::Zeroizing;

use crate::config::vault_dir;

#[cfg(not(target_os = "macos"))]
use std::io::ErrorKind;
#[cfg(not(target_os = "macos"))]
use std::path::PathBuf;

pub const PRINCIPIA_VMK_SERVICE: &str = "principia-vault-vmk";
pub const PRINCIPIA_VMK_ACCOUNT: &str = "ethvor";

pub const HOP_PRK_SERVICE: &str = "hop-vault-prk";
pub const HOP_LOCAL_KEY_SERVICE: &str = "hop-vault-local-key";
pub const HOP_ANCHOR_SERVICE: &str = "hop-vault-anchor";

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

#[cfg(unix)]
fn sync_parent_dir(parent: &Path) -> Result<()> {
    let dir = File::open(parent)
        .with_context(|| format!("failed opening parent dir {} for fsync", parent.display()))?;
    dir.sync_all()
        .with_context(|| format!("failed syncing parent dir {}", parent.display()))
}

#[cfg(not(unix))]
fn sync_parent_dir(_parent: &Path) -> Result<()> {
    Ok(())
}

#[cfg(target_os = "windows")]
fn restrict_windows_acl(path: &Path) -> Result<()> {
    use std::process::{Command, Stdio};
    let user = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .context("could not determine Windows USERNAME for ACL restriction")?;
    let grant = format!("{user}:(F)");
    let status = Command::new("icacls")
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &grant])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .with_context(|| format!("failed running icacls on {}", path.display()))?;
    if !status.success() {
        bail!(
            "icacls failed to apply current-user-only ACL on {}",
            path.display()
        );
    }
    Ok(())
}

pub fn ensure_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path).with_context(|| format!("failed creating {}", path.display()))?;
    set_mode(path, 0o700)?;
    #[cfg(target_os = "windows")]
    restrict_windows_acl(path)?;
    Ok(())
}

/// Exclusive interprocess lock serializing vault load/verify/merge/commit transactions.
pub struct VaultFileLock {
    _file: File,
}

impl VaultFileLock {
    pub fn acquire() -> Result<Self> {
        let dir = vault_dir()?;
        ensure_private_dir(&dir)?;
        let lock_path = dir.join(".vault.lock");
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts
            .open(&lock_path)
            .with_context(|| format!("failed opening vault lock {}", lock_path.display()))?;
        file.lock()
            .with_context(|| format!("failed acquiring vault lock {}", lock_path.display()))?;
        Ok(Self { _file: file })
    }
}

fn write_atomic_inner(path: &Path, bytes: &[u8], enforce_parent_private: bool) -> Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if enforce_parent_private {
        ensure_private_dir(parent)?;
    } else if !parent.exists() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed creating {}", parent.display()))?;
    }

    let pid = std::process::id();
    let base = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("hop-vault");

    // Retry a few times with monotonic/nanosecond suffix to avoid temp name collisions.
    let mut attempt = 0u32;
    let (tmp, mut file) = loop {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let candidate = parent.join(format!(".{base}.hop-tmp-{pid}-{nanos}-{attempt}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(f) => break (candidate, f),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists && attempt < 16 => {
                attempt += 1;
            }
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("failed creating temp file {}", candidate.display()));
            }
        }
    };

    if let Err(err) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("failed writing {}", tmp.display()));
    }
    drop(file);
    set_mode(&tmp, 0o600)?;
    #[cfg(target_os = "windows")]
    if let Err(err) = restrict_windows_acl(&tmp) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("failed committing {}", path.display()));
    }
    sync_parent_dir(parent)?;
    Ok(())
}

/// Atomically writes a vault-owned file (`0700` parent, `0600` file, `sync_all`, rename, dir fsync).
pub fn write_atomic_vault_file(path: &Path, bytes: &[u8]) -> Result<()> {
    write_atomic_inner(path, bytes, true)
}

/// Atomically writes a user-selected output file (`0600` file, leaves existing parent permissions untouched).
pub fn write_atomic_user_file(path: &Path, bytes: &[u8]) -> Result<()> {
    write_atomic_inner(path, bytes, false)
}

/// Atomically renames an already-synced vault file and fsyncs its parent directory.
pub fn rename_and_sync_vault_file(from: &Path, to: &Path) -> Result<()> {
    fs::rename(from, to)
        .with_context(|| format!("failed promoting {} -> {}", from.display(), to.display()))?;
    if let Some(parent) = to.parent().filter(|p| !p.as_os_str().is_empty()) {
        sync_parent_dir(parent)?;
    }
    Ok(())
}

pub fn backend_name() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "macos-login-keychain (non-iCloud)"
    }
    #[cfg(target_os = "linux")]
    {
        "linux-0600-file"
    }
    #[cfg(target_os = "windows")]
    {
        "windows-dpapi-currentuser"
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        "file-0600"
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::*;
    use crate::vault_crypto::hex_encode;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    fn local_login_keychain_path() -> Result<PathBuf> {
        let home = dirs::home_dir().context("could not resolve home directory")?;
        let db = home
            .join("Library")
            .join("Keychains")
            .join("login.keychain-db");
        if !db.is_file() {
            bail!(
                "local macOS Login Keychain not found at {} (refusing fallback to default/iCloud keychain)",
                db.display()
            );
        }
        Ok(db)
    }

    fn validate_kc_label(val: &str, kind: &str) -> Result<()> {
        if val.is_empty()
            || val.len() > 256
            || !val
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '/'))
        {
            bail!("invalid macOS Keychain {kind} identifier '{val}'");
        }
        Ok(())
    }

    /// Reads from local `login.keychain-db` via Apple-signed `/usr/bin/security` so `hop`
    /// binary upgrades never break per-CDHash Keychain ACLs and `--from-principia` works cleanly.
    pub fn get_secret(service: &str, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        validate_kc_label(service, "service")?;
        validate_kc_label(account, "account")?;
        let db = local_login_keychain_path()?;
        let out = Command::new("/usr/bin/security")
            .args(["find-generic-password", "-s", service, "-a", account, "-w"])
            .arg(&db)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .context("failed invoking /usr/bin/security to read local Login Keychain")?;
        if out.status.success() {
            Ok(Some(Zeroizing::new(out.stdout)))
        } else {
            let err = String::from_utf8_lossy(&out.stderr);
            if err.contains("could not be found") {
                Ok(None)
            } else if err.contains("User interaction is not allowed") || err.contains("-25308") {
                bail!(
                    "macOS Login Keychain is locked or denied non-interactive access for '{service}/{account}' (unlock Login Keychain first)"
                );
            } else {
                bail!(
                    "macOS Login Keychain lookup failed for '{service}/{account}': {}",
                    err.trim()
                )
            }
        }
    }

    /// Writes to local `login.keychain-db` via `/usr/bin/security -i` with `-X <hex>` over stdin
    /// (zero secret exposure in CLI argv / `ps`, Apple-signed stable ACL across `hop` rebuilds).
    pub fn set_secret(service: &str, account: &str, secret: &[u8]) -> Result<()> {
        validate_kc_label(service, "service")?;
        validate_kc_label(account, "account")?;
        let db = local_login_keychain_path()?;
        let db_str = db
            .to_str()
            .context("non-UTF-8 macOS Login Keychain path")?;
        if db_str.contains('"') || db_str.contains('\n') || db_str.contains('\r') {
            bail!("unsupported characters in Login Keychain path");
        }
        let secret_hex = Zeroizing::new(hex_encode(secret));
        let stdin_cmd = Zeroizing::new(format!(
            "add-generic-password -U -s {service} -a {account} -X {} \"{db_str}\"\n",
            secret_hex.as_str()
        ));
        let mut child = Command::new("/usr/bin/security")
            .arg("-i")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("failed spawning /usr/bin/security -i for local Login Keychain write")?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(stdin_cmd.as_bytes())
                .context("failed piping Keychain command to /usr/bin/security -i")?;
        }
        let out = child
            .wait_with_output()
            .context("failed waiting for /usr/bin/security -i")?;
        let err = String::from_utf8_lossy(&out.stderr);
        if !out.status.success() || err.contains("returned -") {
            if err.contains("User interaction is not allowed") || err.contains("-25308") {
                bail!(
                    "macOS Login Keychain is locked or denied non-interactive write for '{service}/{account}' (unlock Login Keychain first)"
                );
            }
            bail!(
                "failed writing '{service}/{account}' into local Login Keychain: {}",
                err.trim()
            );
        }
        Ok(())
    }

    /// Metadata-only existence check (`security find-generic-password` WITHOUT `-w`) — never reads secret bytes.
    pub fn has_secret_metadata(service: &str, account: &str) -> Result<bool> {
        validate_kc_label(service, "service")?;
        validate_kc_label(account, "account")?;
        let db = local_login_keychain_path()?;
        let status = Command::new("/usr/bin/security")
            .args(["find-generic-password", "-s", service, "-a", account])
            .arg(&db)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .context("failed invoking /usr/bin/security for metadata lookup")?;
        Ok(status.success())
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod platform {
    use super::*;
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn secret_file_path(service: &str, account: &str) -> Result<PathBuf> {
        let enc = |s: &str| -> String {
            let mut out = String::with_capacity(s.len());
            for b in s.as_bytes() {
                if b.is_ascii_alphanumeric() || *b == b'-' {
                    out.push(*b as char);
                } else {
                    out.push_str(&format!("_{b:02x}"));
                }
            }
            out
        };
        Ok(vault_dir()?
            .join("secrets")
            .join(format!("{}--{}.sec", enc(service), enc(account))))
    }

    fn verify_private_secret_file(path: &Path) -> Result<(u64, u64, u32)> {
        let parent = path
            .parent()
            .context("secret path missing parent directory")?;
        let pmeta = fs::symlink_metadata(parent)
            .with_context(|| format!("failed inspecting secret dir {}", parent.display()))?;
        if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
            bail!(
                "refusing insecure secret directory {} (must be a regular directory, not a symlink)",
                parent.display()
            );
        }
        if (pmeta.permissions().mode() & 0o077) != 0 {
            bail!(
                "refusing insecure secret directory {} (mode {:o}; must be 0700)",
                parent.display(),
                pmeta.permissions().mode() & 0o777
            );
        }

        let meta = fs::symlink_metadata(path)
            .with_context(|| format!("failed inspecting secret file {}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            bail!(
                "refusing insecure secret file {} (must be a regular file, not a symlink)",
                path.display()
            );
        }
        if (meta.permissions().mode() & 0o077) != 0 {
            bail!(
                "refusing insecure secret file {} (mode {:o}; must be 0600)",
                path.display(),
                meta.permissions().mode() & 0o777
            );
        }
        if meta.uid() != pmeta.uid() {
            bail!(
                "refusing secret file {} owned by uid {} (expected uid {})",
                path.display(),
                meta.uid(),
                pmeta.uid()
            );
        }
        Ok((meta.dev(), meta.ino(), pmeta.uid()))
    }

    pub fn get_secret(service: &str, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let path = secret_file_path(service, account)?;
        if !path.exists() {
            return Ok(None);
        }
        let (dev, ino, expected_uid) = verify_private_secret_file(&path)?;
        let mut file = File::open(&path)
            .with_context(|| format!("failed opening secret {}", path.display()))?;
        let fmeta = file
            .metadata()
            .with_context(|| format!("failed fstat on {}", path.display()))?;
        if !fmeta.is_file()
            || fmeta.dev() != dev
            || fmeta.ino() != ino
            || (fmeta.permissions().mode() & 0o077) != 0
            || fmeta.uid() != expected_uid
        {
            bail!(
                "secret file {} changed or became insecure during open",
                path.display()
            );
        }
        let mut buf = Zeroizing::new(Vec::new());
        file.read_to_end(&mut buf)
            .with_context(|| format!("failed reading secret {}", path.display()))?;
        Ok(Some(buf))
    }

    pub fn set_secret(service: &str, account: &str, secret: &[u8]) -> Result<()> {
        let path = secret_file_path(service, account)?;
        write_atomic_vault_file(&path, secret)
    }

    pub fn has_secret_metadata(service: &str, account: &str) -> Result<bool> {
        let path = secret_file_path(service, account)?;
        match fs::symlink_metadata(&path) {
            Ok(meta) => Ok(meta.is_file() && !meta.file_type().is_symlink()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err).with_context(|| format!("failed inspecting {}", path.display())),
        }
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as B64_STD;
    use std::process::{Command, Stdio};

    fn secret_file_path(service: &str, account: &str) -> Result<PathBuf> {
        let enc = |s: &str| -> String {
            let mut out = String::with_capacity(s.len());
            for b in s.as_bytes() {
                if b.is_ascii_alphanumeric() || *b == b'-' {
                    out.push(*b as char);
                } else {
                    out.push_str(&format!("_{b:02x}"));
                }
            }
            out
        };
        Ok(vault_dir()?
            .join("secrets")
            .join(format!("{}--{}.dpapi", enc(service), enc(account))))
    }

    fn dpapi_run(script: &str, input_b64: &str) -> Result<Zeroizing<String>> {
        let mut child = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                script,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("failed spawning PowerShell for Windows CurrentUser DPAPI")?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(input_b64.as_bytes())
                .context("failed piping input to DPAPI helper")?;
        }
        let out = child
            .wait_with_output()
            .context("failed waiting for Windows DPAPI helper")?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!("Windows CurrentUser DPAPI operation failed: {}", err.trim());
        }
        let mut s = Zeroizing::new(
            String::from_utf8(out.stdout).context("non-UTF-8 output from Windows DPAPI helper")?,
        );
        let trimmed_len = s.trim_end().len();
        s.truncate(trimmed_len);
        Ok(s)
    }

    pub fn get_secret(service: &str, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let path = secret_file_path(service, account)?;
        let blob_b64 = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("failed reading DPAPI secret {}", path.display()));
            }
        };
        let script = r#"
Add-Type -AssemblyName System.Security
$in = [Console]::In.ReadToEnd().Trim()
$ct = [Convert]::FromBase64String($in)
$pt = [System.Security.Cryptography.ProtectedData]::Unprotect($ct, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
[Console]::Out.Write([Convert]::ToBase64String($pt))
"#;
        let pt_b64 = dpapi_run(script, blob_b64.trim())?;
        let bytes = Zeroizing::new(
            B64_STD
                .decode(pt_b64.as_bytes())
                .context("failed decoding DPAPI plaintext")?,
        );
        Ok(Some(bytes))
    }

    pub fn set_secret(service: &str, account: &str, secret: &[u8]) -> Result<()> {
        let path = secret_file_path(service, account)?;
        let pt_b64 = Zeroizing::new(B64_STD.encode(secret));
        let script = r#"
Add-Type -AssemblyName System.Security
$in = [Console]::In.ReadToEnd().Trim()
$pt = [Convert]::FromBase64String($in)
$ct = [System.Security.Cryptography.ProtectedData]::Protect($pt, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
[Console]::Out.Write([Convert]::ToBase64String($ct))
"#;
        let ct_b64 = dpapi_run(script, &pt_b64)?;
        write_atomic_vault_file(&path, ct_b64.as_bytes())
    }

    pub fn has_secret_metadata(service: &str, account: &str) -> Result<bool> {
        let path = secret_file_path(service, account)?;
        Ok(path.is_file())
    }
}

pub fn get_secret_utf8(service: &str, account: &str) -> Result<Option<Zeroizing<String>>> {
    let Some(mut bytes) = platform::get_secret(service, account)? else {
        return Ok(None);
    };
    let raw = std::mem::take(&mut *bytes);
    let mut s = Zeroizing::new(
        String::from_utf8(raw)
            .with_context(|| format!("non-UTF-8 secret stored for '{service}/{account}'"))?,
    );
    let trimmed_end = s.trim_end().len();
    s.truncate(trimmed_end);
    let leading_ws = s.len() - s.trim_start().len();
    if leading_ws > 0 {
        s.drain(..leading_ws);
    }
    Ok(Some(s))
}

pub fn set_secret_utf8(service: &str, account: &str, value: &str) -> Result<()> {
    platform::set_secret(service, account, value.as_bytes())
}

/// Metadata-only existence check that never loads secret payload bytes.
pub fn has_secret_metadata(service: &str, account: &str) -> Result<bool> {
    platform::has_secret_metadata(service, account)
}
