#[cfg(not(target_os = "macos"))]
use anyhow::Result;

#[cfg(target_os = "macos")]
mod macos {
    use std::fs::{self, File, OpenOptions};
    use std::io::{ErrorKind, Read, Write};
    use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use anyhow::{Context, Result, bail};
    use ring::rand::{SecureRandom, SystemRandom};
    use serde::{Deserialize, Serialize};
    use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

    use crate::config::vault_dir;
    use crate::vault_crypto::hex_encode;
    use crate::vault_store::{
        HOP_ANCHOR_SERVICE, HOP_LOCAL_KEY_SERVICE, HOP_PRK_SERVICE, direct_get_secret,
        direct_set_secret, ensure_private_dir, validate_kc_label, write_atomic_vault_file,
    };

    const AGENT_LABEL: &str = "com.hop.vault.agent";
    const MAX_BROKER_LINE_BYTES: usize = 8192;
    const MAX_BROKER_SECRET_BYTES: usize = 512;
    const DARWIN_MAX_SUN_PATH_BYTES: usize = 100;
    // Server Keychain subprocess timeout (4s) is strictly shorter than client I/O timeout (7s)
    // so a stalled Keychain call is aborted by the server BEFORE the client times out.
    const SERVER_READ_DEADLINE: Duration = Duration::from_secs(3);
    const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(7);

    fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (&x, &y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }

    fn hex_decode(s: &str) -> Result<Vec<u8>> {
        if !s.len().is_multiple_of(2) {
            bail!("odd hex length");
        }
        let bytes = s.as_bytes();
        let mut out = Vec::with_capacity(bytes.len() / 2);
        for chunk in bytes.as_chunks::<2>().0 {
            let hi = (chunk[0] as char)
                .to_digit(16)
                .context("invalid hex digit")?;
            let lo = (chunk[1] as char)
                .to_digit(16)
                .context("invalid hex digit")?;
            out.push(((hi << 4) | lo) as u8);
        }
        Ok(out)
    }

    #[derive(Debug, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
    struct BrokerRequest {
        token: String,
        op: String,
        #[serde(default)]
        service: Option<String>,
        #[serde(default)]
        account: Option<String>,
        #[serde(default)]
        secret_hex: Option<String>,
    }

    #[derive(Debug, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
    struct BrokerResponse {
        ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pid: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        found: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret_hex: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    }

    #[derive(Debug, Clone, Serialize)]
    pub struct VaultAgentStatus {
        pub installed: bool,
        pub running: bool,
        pub session: Option<String>,
        pub pid: Option<u32>,
        pub label: String,
        pub plist_path: String,
        pub socket_path: String,
        pub summary: String,
    }

    /// Strict allowlist: the Aqua broker ONLY proxies `hop`'s own vault PRK / local-key / anchor
    /// entries — never arbitrary macOS Keychain items or the canonical Principia VMK.
    pub fn is_broker_allowed_service(service: &str) -> bool {
        matches!(
            service,
            HOP_PRK_SERVICE | HOP_LOCAL_KEY_SERVICE | HOP_ANCHOR_SERVICE
        )
    }

    fn current_uid() -> Result<u32> {
        let out = Command::new("/usr/bin/id")
            .arg("-u")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .context("failed invoking /usr/bin/id -u")?;
        if !out.status.success() {
            bail!("`/usr/bin/id -u` exited with status {}", out.status);
        }
        let s = String::from_utf8_lossy(&out.stdout);
        s.trim()
            .parse::<u32>()
            .with_context(|| format!("invalid uid returned by /usr/bin/id -u: {}", s.trim()))
    }

    pub fn current_launchctl_session() -> Option<String> {
        let out = Command::new("/bin/launchctl")
            .arg("managername")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let name = String::from_utf8_lossy(&out.stdout).trim().to_string();
        (!name.is_empty()).then_some(name)
    }

    fn agent_run_dir() -> Result<PathBuf> {
        Ok(vault_dir()?.join("run"))
    }

    fn agent_sock_path() -> Result<PathBuf> {
        let path = agent_run_dir()?.join("agent.sock");
        if path.as_os_str().len() >= DARWIN_MAX_SUN_PATH_BYTES {
            bail!(
                "vault broker socket path '{}' ({} bytes) exceeds macOS Unix socket path limit ({} bytes); use a shorter HOP_CONFIG directory",
                path.display(),
                path.as_os_str().len(),
                DARWIN_MAX_SUN_PATH_BYTES
            );
        }
        Ok(path)
    }

    fn agent_token_path() -> Result<PathBuf> {
        Ok(agent_run_dir()?.join("agent.token"))
    }

    fn agent_lock_path() -> Result<PathBuf> {
        Ok(agent_run_dir()?.join(".agent.lock"))
    }

    fn agent_log_path() -> Result<PathBuf> {
        Ok(vault_dir()?.join("agent.log"))
    }

    fn agent_plist_path() -> Result<PathBuf> {
        let home = dirs::home_dir().context("could not resolve home directory")?;
        Ok(home
            .join("Library")
            .join("LaunchAgents")
            .join(format!("{AGENT_LABEL}.plist")))
    }

    fn ensure_not_symlink(path: &Path) -> Result<()> {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                bail!("refusing symlink at {}", path.display());
            }
            Ok(_) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err).with_context(|| format!("failed inspecting {}", path.display())),
        }
    }

    /// Best-effort strip of inherited macOS filesystem ACLs on private vault broker paths.
    fn clear_macos_acl(path: &Path) {
        let _ = Command::new("/bin/chmod")
            .arg("-N")
            .arg(path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    fn verify_private_dir_strict(path: &Path, expected_uid: u32) -> Result<()> {
        let meta = fs::symlink_metadata(path)
            .with_context(|| format!("failed inspecting {}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            bail!(
                "refusing insecure vault agent dir {} (must be a regular directory, not a symlink)",
                path.display()
            );
        }
        if meta.uid() != expected_uid {
            bail!(
                "refusing vault agent dir {} owned by uid {} (expected {})",
                path.display(),
                meta.uid(),
                expected_uid
            );
        }
        if (meta.permissions().mode() & 0o077) != 0 {
            bail!(
                "refusing vault agent dir {} with mode {:o} (must be 0700)",
                path.display(),
                meta.permissions().mode() & 0o777
            );
        }
        Ok(())
    }

    fn verify_private_run_tree(expected_uid: u32) -> Result<PathBuf> {
        let vdir = vault_dir()?;
        verify_private_dir_strict(&vdir, expected_uid)?;
        let rdir = vdir.join("run");
        verify_private_dir_strict(&rdir, expected_uid)?;
        Ok(rdir)
    }

    fn read_verified_token(path: &Path, expected_uid: u32) -> Result<Zeroizing<String>> {
        let meta = fs::symlink_metadata(path)
            .with_context(|| format!("failed inspecting broker token {}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            bail!(
                "refusing insecure broker token {} (must be a regular file)",
                path.display()
            );
        }
        if meta.uid() != expected_uid {
            bail!(
                "refusing broker token {} owned by uid {} (expected {})",
                path.display(),
                meta.uid(),
                expected_uid
            );
        }
        if (meta.permissions().mode() & 0o077) != 0 {
            bail!(
                "refusing broker token {} with mode {:o} (must be 0600)",
                path.display(),
                meta.permissions().mode() & 0o777
            );
        }
        let mut raw = Zeroizing::new(String::new());
        File::open(path)
            .with_context(|| format!("failed opening broker token {}", path.display()))?
            .take(256)
            .read_to_string(&mut raw)
            .with_context(|| format!("failed reading broker token {}", path.display()))?;
        let trimmed = Zeroizing::new(raw.trim().to_string());
        if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("malformed vault broker token at {}", path.display());
        }
        Ok(trimmed)
    }

    fn verify_socket_strict(path: &Path, expected_uid: u32) -> Result<()> {
        let meta = fs::symlink_metadata(path)
            .with_context(|| format!("vault broker socket not found at {}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
            bail!(
                "refusing insecure vault broker socket {} (must be a regular Unix socket)",
                path.display()
            );
        }
        if meta.uid() != expected_uid {
            bail!(
                "refusing vault broker socket {} owned by uid {} (expected {})",
                path.display(),
                meta.uid(),
                expected_uid
            );
        }
        if (meta.permissions().mode() & 0o077) != 0 {
            bail!(
                "refusing vault broker socket {} with mode {:o} (must be 0600)",
                path.display(),
                meta.permissions().mode() & 0o777
            );
        }
        Ok(())
    }

    /// Reads one newline-terminated line directly into a `Zeroizing<Vec<u8>>` without an
    /// unzeroized `BufReader` intermediate buffer, enforcing both a byte cap and a hard wall-clock
    /// deadline so partial/slow writes cannot stall the broker.
    fn read_line_zeroizing(
        stream: &mut UnixStream,
        max_bytes: usize,
        deadline: Instant,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let mut buf = Zeroizing::new(Vec::with_capacity(256));
        let mut chunk = Zeroizing::new([0u8; 256]);
        loop {
            let now = Instant::now();
            if now >= deadline {
                bail!("broker I/O deadline exceeded");
            }
            let remaining = deadline.saturating_duration_since(now);
            let _ = stream.set_read_timeout(Some(remaining.min(Duration::from_secs(2))));
            match stream.read(&mut chunk[..]) {
                Ok(0) => break,
                Ok(n) => {
                    if let Some(pos) = chunk[..n].iter().position(|&b| b == b'\n') {
                        if buf.len() + pos > max_bytes {
                            bail!("broker payload exceeded size bound");
                        }
                        buf.extend_from_slice(&chunk[..pos]);
                        return Ok(buf);
                    }
                    if buf.len() + n > max_bytes {
                        bail!("broker payload exceeded size bound");
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) =>
                {
                    if Instant::now() >= deadline {
                        bail!("broker I/O deadline exceeded");
                    }
                }
                Err(err) => return Err(err.into()),
            }
        }
        if buf.is_empty() {
            bail!("empty broker payload");
        }
        Ok(buf)
    }

    fn write_json_line_zeroizing<T: Serialize>(stream: &mut UnixStream, value: &T) -> Result<()> {
        let mut buf = Zeroizing::new(Vec::with_capacity(256));
        serde_json::to_writer(&mut *buf, value)?;
        buf.push(b'\n');
        stream.write_all(&buf)?;
        stream.flush()?;
        Ok(())
    }

    fn broker_roundtrip(req: &BrokerRequest) -> Result<BrokerResponse> {
        let uid = current_uid()?;
        let rdir = verify_private_run_tree(uid)?;
        let sock_path = agent_sock_path()?;
        if sock_path.parent() != Some(rdir.as_path()) {
            bail!("vault broker socket path escaped run directory");
        }
        verify_socket_strict(&sock_path, uid)?;

        let mut stream = UnixStream::connect(&sock_path).with_context(|| {
            format!("failed connecting to vault broker at {}", sock_path.display())
        })?;
        let _ = stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT));
        write_json_line_zeroizing(&mut stream, req)
            .context("failed sending request to macOS Aqua vault broker")?;

        let raw = read_line_zeroizing(
            &mut stream,
            MAX_BROKER_LINE_BYTES,
            Instant::now() + CLIENT_IO_TIMEOUT,
        )
        .context("failed reading response from macOS Aqua vault broker")?;
        let resp: BrokerResponse = serde_json::from_slice(&raw)
            .context("invalid JSON response from macOS Aqua vault broker")?;
        Ok(resp)
    }

    pub fn broker_ping() -> Result<(String, Option<u32>)> {
        let uid = current_uid()?;
        let rdir = verify_private_run_tree(uid)?;
        let token = read_verified_token(&rdir.join("agent.token"), uid)?;
        let req = BrokerRequest {
            token: (*token).clone(),
            op: "ping".to_string(),
            service: None,
            account: None,
            secret_hex: None,
        };
        let resp = broker_roundtrip(&req)?;
        if !resp.ok {
            bail!(
                "{}",
                resp.error
                    .clone()
                    .unwrap_or_else(|| "macOS Aqua vault broker rejected ping".to_string())
            );
        }
        Ok((
            resp.session
                .clone()
                .unwrap_or_else(|| "unknown".to_string()),
            resp.pid,
        ))
    }

    pub fn broker_get_secret(service: &str, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        if !is_broker_allowed_service(service) {
            bail!("service '{service}' is not permitted over the macOS Aqua vault broker");
        }
        validate_kc_label(service, "service")?;
        validate_kc_label(account, "account")?;
        let uid = current_uid()?;
        let rdir = verify_private_run_tree(uid)?;
        let token = read_verified_token(&rdir.join("agent.token"), uid)?;
        let req = BrokerRequest {
            token: (*token).clone(),
            op: "get".to_string(),
            service: Some(service.to_string()),
            account: Some(account.to_string()),
            secret_hex: None,
        };
        let resp = broker_roundtrip(&req)?;
        if !resp.ok {
            bail!(
                "{}",
                resp.error
                    .clone()
                    .unwrap_or_else(|| "macOS Aqua vault broker get failed".to_string())
            );
        }
        if resp.found != Some(true) {
            return Ok(None);
        }
        let hex_str = resp
            .secret_hex
            .as_deref()
            .context("macOS Aqua vault broker returned found=true without secret payload")?;
        let decoded = hex_decode(hex_str).context("malformed hex payload from vault broker")?;
        Ok(Some(Zeroizing::new(decoded)))
    }

    pub fn broker_set_secret(service: &str, account: &str, secret: &[u8]) -> Result<()> {
        if !is_broker_allowed_service(service) {
            bail!("service '{service}' is not permitted over the macOS Aqua vault broker");
        }
        validate_kc_label(service, "service")?;
        validate_kc_label(account, "account")?;
        if secret.len() > MAX_BROKER_SECRET_BYTES {
            bail!(
                "secret length {} exceeds broker limit ({MAX_BROKER_SECRET_BYTES})",
                secret.len()
            );
        }
        let uid = current_uid()?;
        let rdir = verify_private_run_tree(uid)?;
        let token = read_verified_token(&rdir.join("agent.token"), uid)?;
        let secret_hex = Zeroizing::new(hex_encode(secret));
        let req = BrokerRequest {
            token: (*token).clone(),
            op: "set".to_string(),
            service: Some(service.to_string()),
            account: Some(account.to_string()),
            secret_hex: Some((*secret_hex).clone()),
        };
        let resp = broker_roundtrip(&req)?;
        if !resp.ok {
            bail!(
                "{}",
                resp.error
                    .clone()
                    .unwrap_or_else(|| "macOS Aqua vault broker set failed".to_string())
            );
        }
        Ok(())
    }

    fn write_response(stream: &mut UnixStream, resp: &BrokerResponse) {
        let _ = stream.set_write_timeout(Some(SERVER_READ_DEADLINE));
        let _ = write_json_line_zeroizing(stream, resp);
    }

    fn err_response(msg: impl Into<String>) -> BrokerResponse {
        BrokerResponse {
            ok: false,
            session: None,
            pid: None,
            found: None,
            secret_hex: None,
            error: Some(msg.into()),
        }
    }

    fn handle_broker_client(mut stream: UnixStream, expected_token: &str, session: &str) {
        let raw = match read_line_zeroizing(
            &mut stream,
            MAX_BROKER_LINE_BYTES,
            Instant::now() + SERVER_READ_DEADLINE,
        ) {
            Ok(b) => b,
            Err(_) => {
                write_response(&mut stream, &err_response("invalid, oversized, or timed-out broker request"));
                return;
            }
        };

        let req: BrokerRequest = match serde_json::from_slice(&raw) {
            Ok(r) => r,
            Err(_) => {
                write_response(&mut stream, &err_response("malformed JSON broker request"));
                return;
            }
        };

        if !ct_eq(req.token.as_bytes(), expected_token.as_bytes()) {
            write_response(&mut stream, &err_response("unauthorized vault broker token"));
            return;
        }

        let resp = match req.op.as_str() {
            "ping" => BrokerResponse {
                ok: true,
                session: Some(session.to_string()),
                pid: Some(std::process::id()),
                found: None,
                secret_hex: None,
                error: None,
            },
            "get" => {
                let (Some(service), Some(account)) =
                    (req.service.as_deref(), req.account.as_deref())
                else {
                    write_response(&mut stream, &err_response("missing service or account"));
                    return;
                };
                if !is_broker_allowed_service(service) {
                    err_response(format!(
                        "service '{service}' is not permitted over the Aqua vault broker"
                    ))
                } else {
                    match direct_get_secret(service, account) {
                        Ok(Some(secret)) => BrokerResponse {
                            ok: true,
                            session: None,
                            pid: None,
                            found: Some(true),
                            secret_hex: Some(hex_encode(secret.as_ref())),
                            error: None,
                        },
                        Ok(None) => BrokerResponse {
                            ok: true,
                            session: None,
                            pid: None,
                            found: Some(false),
                            secret_hex: None,
                            error: None,
                        },
                        Err(err) => err_response(err.to_string()),
                    }
                }
            }
            "set" => {
                let (Some(service), Some(account), Some(secret_hex)) = (
                    req.service.as_deref(),
                    req.account.as_deref(),
                    req.secret_hex.as_deref(),
                ) else {
                    write_response(
                        &mut stream,
                        &err_response("missing service, account, or secret_hex"),
                    );
                    return;
                };
                if !is_broker_allowed_service(service) {
                    err_response(format!(
                        "service '{service}' is not permitted over the Aqua vault broker"
                    ))
                } else {
                    match hex_decode(secret_hex) {
                        Ok(raw_bytes) if raw_bytes.len() <= MAX_BROKER_SECRET_BYTES => {
                            let secret = Zeroizing::new(raw_bytes);
                            match direct_set_secret(service, account, secret.as_ref()) {
                                Ok(()) => BrokerResponse {
                                    ok: true,
                                    session: None,
                                    pid: None,
                                    found: None,
                                    secret_hex: None,
                                    error: None,
                                },
                                Err(err) => err_response(err.to_string()),
                            }
                        }
                        Ok(_) => err_response("secret exceeds broker byte limit"),
                        Err(_) => err_response("malformed secret_hex"),
                    }
                }
            }
            other => err_response(format!("unsupported broker op '{other}'")),
        };

        write_response(&mut stream, &resp);
    }

    pub fn cmd_agent_run() -> Result<()> {
        let session = current_launchctl_session().unwrap_or_else(|| "unknown".to_string());
        if session != "Aqua" {
            bail!(
                "refusing to run macOS Aqua vault broker outside an Aqua login session (current session: '{session}'; install with `hop vault agent install`)"
            );
        }

        let uid = current_uid()?;
        let vdir = vault_dir()?;
        ensure_not_symlink(&vdir)?;
        ensure_private_dir(&vdir)?;
        let rdir = agent_run_dir()?;
        ensure_not_symlink(&rdir)?;
        ensure_private_dir(&rdir)?;
        clear_macos_acl(&vdir);
        clear_macos_acl(&rdir);
        verify_private_run_tree(uid)?;

        let sock_path = agent_sock_path()?;

        let lock_path = agent_lock_path()?;
        ensure_not_symlink(&lock_path)?;
        let lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
            .with_context(|| format!("failed opening broker lock {}", lock_path.display()))?;
        lock_file
            .try_lock()
            .context("another hop vault agent instance is already running")?;

        let mut token_bytes = Zeroizing::new([0u8; 32]);
        SystemRandom::new()
            .fill(token_bytes.as_mut())
            .map_err(|_| anyhow::anyhow!("CSPRNG failure generating vault broker token"))?;
        let token_hex = Zeroizing::new(hex_encode(token_bytes.as_ref()));
        let token_path = agent_token_path()?;
        ensure_not_symlink(&token_path)?;
        write_atomic_vault_file(&token_path, format!("{}\n", token_hex.as_str()).as_bytes())?;
        clear_macos_acl(&token_path);

        if let Ok(meta) = fs::symlink_metadata(&sock_path) {
            if meta.file_type().is_socket() && !meta.file_type().is_symlink() {
                fs::remove_file(&sock_path).with_context(|| {
                    format!("failed removing stale broker socket {}", sock_path.display())
                })?;
            } else {
                bail!(
                    "refusing to overwrite non-socket file at {}",
                    sock_path.display()
                );
            }
        }

        let listener = UnixListener::bind(&sock_path)
            .with_context(|| format!("failed binding vault broker socket {}", sock_path.display()))?;
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).with_context(|| {
            format!("failed setting 0600 permissions on {}", sock_path.display())
        })?;
        clear_macos_acl(&sock_path);

        eprintln!(
            "[hop-vault-agent] listening on {} (session={session}, uid={uid}, pid={})",
            sock_path.display(),
            std::process::id()
        );

        for incoming in listener.incoming() {
            match incoming {
                Ok(stream) => handle_broker_client(stream, token_hex.as_str(), &session),
                Err(err) => {
                    eprintln!("[hop-vault-agent] accept error: {err}");
                }
            }
        }
        drop(lock_file);
        Ok(())
    }

    fn xml_escape(s: &str) -> Result<String> {
        if s.chars().any(|c| c.is_control()) {
            bail!("control characters not allowed in LaunchAgent plist path");
        }
        let mut out = String::with_capacity(s.len());
        for c in s.chars() {
            match c {
                '&' => out.push_str("&amp;"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '"' => out.push_str("&quot;"),
                '\'' => out.push_str("&apos;"),
                _ => out.push(c),
            }
        }
        Ok(out)
    }

    fn launchctl_job_pid(service_target: &str) -> Option<u32> {
        let out = Command::new("/bin/launchctl")
            .args(["print", service_target])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("pid = ")
                && let Ok(pid) = rest.trim().parse::<u32>()
            {
                return Some(pid);
            }
        }
        None
    }

    fn launchctl_job_loaded(service_target: &str) -> bool {
        Command::new("/bin/launchctl")
            .args(["print", service_target])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    pub fn probe_agent_status() -> VaultAgentStatus {
        let plist_path = agent_plist_path()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "~/Library/LaunchAgents/com.hop.vault.agent.plist".to_string());
        let socket_path = agent_sock_path()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "~/.config/hop/vault/run/agent.sock".to_string());
        let installed = agent_plist_path().is_ok_and(|p| p.is_file());
        match broker_ping() {
            Ok((session, pid)) => VaultAgentStatus {
                installed,
                running: true,
                session: Some(session.clone()),
                pid,
                label: AGENT_LABEL.to_string(),
                plist_path,
                socket_path,
                summary: format!("active ({session}, {AGENT_LABEL})"),
            },
            Err(_) => VaultAgentStatus {
                installed,
                running: false,
                session: None,
                pid: None,
                label: AGENT_LABEL.to_string(),
                plist_path,
                socket_path,
                summary: if installed {
                    format!("installed, not running ({AGENT_LABEL})")
                } else {
                    "not installed (run `hop vault agent install` for incoming SSH vault RPC)"
                        .to_string()
                },
            },
        }
    }

    pub fn cmd_agent_install() -> Result<()> {
        let uid = current_uid()?;
        let hop_bin =
            std::env::current_exe().context("could not locate current `hop` executable")?;
        let hop_bin = fs::canonicalize(&hop_bin).unwrap_or(hop_bin);
        let hop_bin_str = hop_bin
            .to_str()
            .context("non-UTF-8 `hop` executable path")?;

        // Validate Darwin Unix socket path length upfront before writing the plist.
        let sock_path = agent_sock_path()?;

        let vdir = vault_dir()?;
        ensure_not_symlink(&vdir)?;
        ensure_private_dir(&vdir)?;
        let log_path = agent_log_path()?;
        let log_str = log_path.to_str().context("non-UTF-8 agent log path")?;

        let plist_path = agent_plist_path()?;
        if let Some(parent) = plist_path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed creating {}", parent.display()))?;
        }

        let env_block = match std::env::var("HOP_CONFIG") {
            Ok(val) if !val.trim().is_empty() => format!(
                "\t<key>EnvironmentVariables</key>\n\t<dict>\n\t\t<key>HOP_CONFIG</key>\n\t\t<string>{}</string>\n\t</dict>\n",
                xml_escape(val.trim())?
            ),
            _ => String::new(),
        };

        let plist_body = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{AGENT_LABEL}</string>
	<key>ProgramArguments</key>
	<array>
		<string>{bin}</string>
		<string>vault</string>
		<string>agent</string>
		<string>run</string>
	</array>
{env}	<key>LimitLoadToSessionType</key>
	<array>
		<string>Aqua</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ProcessType</key>
	<string>Background</string>
	<key>StandardOutPath</key>
	<string>{log}</string>
	<key>StandardErrorPath</key>
	<string>{log}</string>
</dict>
</plist>
"#,
            bin = xml_escape(hop_bin_str)?,
            env = env_block,
            log = xml_escape(log_str)?,
        );

        let tmp_plist = plist_path.with_extension(format!("plist.tmp.{}", std::process::id()));
        let _ = fs::remove_file(&tmp_plist);
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o644)
                .open(&tmp_plist)
                .with_context(|| format!("failed creating {}", tmp_plist.display()))?;
            f.write_all(plist_body.as_bytes())
                .and_then(|_| f.sync_all())
                .with_context(|| format!("failed writing {}", tmp_plist.display()))?;
        }
        fs::rename(&tmp_plist, &plist_path)
            .with_context(|| format!("failed committing {}", plist_path.display()))?;

        let gui_domain = format!("gui/{uid}");
        let service_target = format!("{gui_domain}/{AGENT_LABEL}");

        let gui_active = Command::new("/bin/launchctl")
            .args(["print", &gui_domain])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());

        if !gui_active {
            println!(
                "Installed LaunchAgent plist at {} (no active Aqua GUI session for uid {uid} right now; it will start automatically on next macOS login).",
                plist_path.display()
            );
            return Ok(());
        }

        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &service_target])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        std::thread::sleep(Duration::from_millis(150));

        let mut bootstrapped = false;
        let mut last_err = String::new();
        for attempt in 0..2 {
            let out = Command::new("/bin/launchctl")
                .args(["bootstrap", &gui_domain])
                .arg(&plist_path)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
                .context("failed invoking /bin/launchctl bootstrap")?;
            if out.status.success() {
                bootstrapped = true;
                break;
            }
            last_err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if attempt == 0 {
                std::thread::sleep(Duration::from_millis(400));
            }
        }
        if !bootstrapped {
            bail!(
                "failed bootstrapping {} into {}: {}",
                plist_path.display(),
                gui_domain,
                last_err
            );
        }

        let _ = Command::new("/bin/launchctl")
            .args(["kickstart", "-k", &service_target])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();

        let deadline = Instant::now() + Duration::from_secs(4);
        let mut live: Option<(String, u32)> = None;
        while Instant::now() < deadline {
            if let Some(launchd_pid) = launchctl_job_pid(&service_target)
                && let Ok((sess, Some(ping_pid))) = broker_ping()
                && ping_pid == launchd_pid
            {
                live = Some((sess, ping_pid));
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }

        let Some((sess, pid)) = live else {
            bail!(
                "LaunchAgent {} bootstrapped into {}, but its launchd-managed broker PID did not respond within 4s (check for a competing foreground process or inspect {})",
                AGENT_LABEL,
                gui_domain,
                log_path.display()
            );
        };

        println!("hop vault agent install  {AGENT_LABEL}");
        println!("  binary:  {hop_bin_str}");
        println!("  plist:   {}", plist_path.display());
        println!("  socket:  {}", sock_path.display());
        println!("  status:  active (session={sess}, pid={pid}, domain={gui_domain})");
        Ok(())
    }

    pub fn cmd_agent_uninstall() -> Result<()> {
        let uid = current_uid()?;
        let service_target = format!("gui/{uid}/{AGENT_LABEL}");
        let bootout_out = Command::new("/bin/launchctl")
            .args(["bootout", &service_target])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .context("failed invoking /bin/launchctl bootout")?;
        std::thread::sleep(Duration::from_millis(150));

        if launchctl_job_loaded(&service_target) {
            let err = String::from_utf8_lossy(&bootout_out.stderr);
            bail!(
                "failed unloading LaunchAgent {service_target}: {}",
                err.trim()
            );
        }

        if let Ok(plist_path) = agent_plist_path()
            && let Ok(meta) = fs::symlink_metadata(&plist_path)
            && meta.is_file()
            && !meta.file_type().is_symlink()
        {
            fs::remove_file(&plist_path)
                .with_context(|| format!("failed removing {}", plist_path.display()))?;
        }
        if let Ok(sock) = agent_sock_path()
            && let Ok(meta) = fs::symlink_metadata(&sock)
            && meta.file_type().is_socket()
            && !meta.file_type().is_symlink()
        {
            let _ = fs::remove_file(&sock);
        }
        if let Ok(tok) = agent_token_path()
            && let Ok(meta) = fs::symlink_metadata(&tok)
            && meta.is_file()
            && !meta.file_type().is_symlink()
        {
            let _ = fs::remove_file(&tok);
        }
        println!("Uninstalled macOS Aqua vault broker ({AGENT_LABEL}).");
        Ok(())
    }

    pub fn cmd_agent_status(as_json: bool) -> Result<()> {
        let st = probe_agent_status();
        if as_json {
            println!("{}", serde_json::to_string_pretty(&st)?);
            return Ok(());
        }
        println!("hop vault agent status  {}", st.label);
        println!("  installed: {}", st.installed);
        println!("  running:   {}", st.running);
        if let Some(sess) = &st.session {
            println!("  session:   {sess}");
        }
        if let Some(pid) = st.pid {
            println!("  pid:       {pid}");
        }
        println!("  plist:     {}", st.plist_path);
        println!("  socket:    {}", st.socket_path);
        println!("  summary:   {}", st.summary);
        Ok(())
    }
}

#[cfg(target_os = "macos")]
pub use macos::{
    broker_get_secret, broker_set_secret, cmd_agent_install, cmd_agent_run, cmd_agent_status,
    cmd_agent_uninstall, current_launchctl_session, is_broker_allowed_service, probe_agent_status,
};

#[cfg(not(target_os = "macos"))]
pub fn cmd_agent_install() -> Result<()> {
    println!(
        "`hop vault agent` is only needed on macOS (Linux/Windows do not isolate SSH Keychain sessions)."
    );
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub fn cmd_agent_uninstall() -> Result<()> {
    println!("`hop vault agent` is only applicable on macOS.");
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub fn cmd_agent_status(as_json: bool) -> Result<()> {
    if as_json {
        println!(
            "{}",
            serde_json::json!({
                "applicable": false,
                "platform": std::env::consts::OS,
                "summary": "not needed on this OS"
            })
        );
    } else {
        println!(
            "hop vault agent status: not needed on {}",
            std::env::consts::OS
        );
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub fn cmd_agent_run() -> Result<()> {
    anyhow::bail!("`hop vault agent run` is only supported on macOS")
}
