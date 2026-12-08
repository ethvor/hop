use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer, Verifier};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::config::{HopConfig, VaultRole, cache_dir, hop_config_dir, lookup};
use crate::connect::{
    format_colon_mac, lan_broadcast_targets, rfc1918_slash24_prefix, send_magic_packet_targets,
    shares_lan_subnet, validate_mac_hex,
};
use crate::lsa::{Lsdb, load_local_signing_key, write_private_file};
use crate::vault_crypto::{hex_encode, sha256_bytes};

pub const WAKE_SCHEMA: &str = "hop.wake/v1";
pub const WAKE_ALG_MLDSA65: &str = "ml-dsa-65";
pub const WAKE_ALG_HMAC_DASHBOARD: &str = "hmac-sha512-dashboard";
pub const WAKE_SIGN_CTX: &[u8] = b"hop.wake.v1";
pub const WAKE_ACK_CTX: &[u8] = b"hop.wake.ack.v1";
pub const MAX_WAKE_TTL_SECS: u64 = 120;
pub const DEFAULT_WAKE_TTL_SECS: u64 = 90;
pub const MAX_WAKE_CLOCK_SKEW_SECS: u64 = 60;
pub const WAKE_GRACE_AFTER_EXPIRY_SECS: u64 = 15;
pub const PER_TARGET_COOLDOWN_SECS: u64 = 30;
pub const MAX_REPLAY_ENTRIES: usize = 1024;
pub const MAX_POLL_RESPONSE_BYTES: usize = 65_536;
pub const MAX_ENVELOPES_PER_POLL: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloudWakeOutcome {
    NotConfigured,
    DeliveredBy(String),
    QueuedUnacked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WakeEnvelope {
    pub schema: String,
    pub alg: String,
    pub fleet_id: String,
    pub issuer: String,
    pub key_epoch: u64,
    pub target_device: String,
    #[serde(default)]
    pub target_mac: String,
    pub nonce: String,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub signature_b64: String,
}

#[derive(Debug, Deserialize)]
struct PollResponseRaw {
    #[serde(default)]
    envelopes: Vec<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct WakeStatusResponse {
    #[serde(default)]
    status: String,
    #[serde(default)]
    acked_by: Option<String>,
    #[serde(default)]
    acked_unix: Option<u64>,
    #[serde(default)]
    ack_sig_b64: Option<String>,
}

#[derive(Debug, Clone)]
struct PendingAck {
    nonce: String,
    relay: String,
    sent_unix: u64,
    ack_sig_b64: Option<String>,
    attempts: u8,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct ReplayCache {
    /// nonce -> expires_at_unix
    seen: BTreeMap<String, u64>,
}

fn waked_state_dir() -> Result<PathBuf> {
    let dir = cache_dir()?.join("waked");
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    Ok(dir)
}

fn acquire_waked_lock() -> Result<File> {
    let lock_path = waked_state_dir()?.join("waked.lock");
    if lock_path.exists() && lock_path.symlink_metadata()?.file_type().is_symlink() {
        bail!("refusing symlinked lock file {}", lock_path.display());
    }
    let f = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .with_context(|| format!("failed opening waked lock {}", lock_path.display()))?;
    f.try_lock().map_err(|_| {
        anyhow::anyhow!(
            "another `hop waked` instance already holds {}",
            lock_path.display()
        )
    })?;
    Ok(f)
}

impl ReplayCache {
    fn path() -> Result<PathBuf> {
        Ok(waked_state_dir()?.join("waked-nonces.json"))
    }

    /// Fails closed if an existing replay cache is unreadable or corrupt so restarts never reopen replay windows.
    fn load_strict() -> Result<Self> {
        let p = Self::path()?;
        if !p.exists() {
            return Ok(Self::default());
        }
        if p.symlink_metadata()?.file_type().is_symlink() {
            bail!("refusing symlinked replay cache at {}", p.display());
        }
        let raw = fs::read_to_string(&p)
            .with_context(|| format!("failed reading replay cache {}", p.display()))?;
        let parsed: Self = serde_json::from_str(&raw).with_context(|| {
            format!(
                "corrupt replay cache at {} (failing closed to prevent replay; remove manually after inspecting)",
                p.display()
            )
        })?;
        Ok(parsed)
    }

    fn prune(&mut self, now: u64) {
        self.seen.retain(|_, exp| exp.saturating_add(120) >= now);
        while self.seen.len() > MAX_REPLAY_ENTRIES {
            let Some(oldest_key) = self
                .seen
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.seen.remove(&oldest_key);
        }
    }

    fn contains(&self, nonce: &str) -> bool {
        self.seen.contains_key(nonce)
    }

    fn record_and_save(&mut self, nonce: String, expires_at_unix: u64, now: u64) -> Result<()> {
        self.prune(now);
        self.seen.insert(nonce, expires_at_unix);
        self.prune(now);
        let p = Self::path()?;
        let bytes = serde_json::to_vec_pretty(self)?;
        write_private_file(&p, &bytes)
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn has_control_or_nul(s: &str) -> bool {
    s.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
}

/// Deterministic canonical signing payload shared across Rust (`hop`) and TypeScript (`ethvor.net`).
pub fn canonical_wake_bytes(env: &WakeEnvelope) -> Result<Vec<u8>> {
    for f in [
        &env.schema,
        &env.alg,
        &env.fleet_id,
        &env.issuer,
        &env.target_device,
        &env.target_mac,
        &env.nonce,
    ] {
        if has_control_or_nul(f) {
            bail!("wake envelope field contains forbidden control/NUL byte");
        }
    }
    let payload = format!(
        "hop.wake.v1\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}",
        env.alg,
        env.fleet_id,
        env.issuer,
        env.key_epoch,
        env.target_device,
        env.target_mac,
        env.nonce,
        env.issued_at_unix,
        env.expires_at_unix
    );
    Ok(payload.into_bytes())
}

fn canonical_ack_bytes(
    fleet_id: &str,
    nonce: &str,
    target_device: &str,
    relay: &str,
    sent_unix: u64,
) -> Vec<u8> {
    format!("hop.wake.ack.v1\0{fleet_id}\0{nonce}\0{target_device}\0{relay}\0{sent_unix}")
        .into_bytes()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn random_nonce_hex() -> Result<String> {
    let rng = SystemRandom::new();
    let mut buf = [0u8; 16];
    rng.fill(&mut buf)
        .map_err(|_| anyhow::anyhow!("CSPRNG failed generating wake nonce"))?;
    Ok(hex_encode(&buf))
}

/// Structurally validates URL scheme/host and returns the path+query component for request HMAC signing.
fn parse_and_validate_url(url: &str, allow_insecure_http: bool) -> Result<String> {
    let trimmed = url.trim();
    if trimmed.is_empty() || has_control_or_nul(trimmed) || trimmed.contains(char::is_whitespace) {
        bail!("invalid wake URL");
    }
    let (rest, is_http) = if let Some(r) = trimmed.strip_prefix("https://") {
        (r, false)
    } else if allow_insecure_http
        && let Some(r) = trimmed.strip_prefix("http://")
    {
        (r, true)
    } else {
        bail!("wake_url must use https:// (refusing insecure transport '{trimmed}')");
    };

    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        bail!("wake URL authority must not be empty or contain userinfo");
    }
    if is_http {
        let host_ok = authority == "127.0.0.1"
            || authority
                .strip_prefix("127.0.0.1:")
                .is_some_and(|p| p.parse::<u16>().is_ok());
        if !host_ok {
            bail!("insecure http:// wake_url is only allowed for literal 127.0.0.1:<port>");
        }
    }
    Ok(path_and_query.to_string())
}

/// Signs a fresh `hop.wake/v1` envelope with this root node's ML-DSA-65 private key.
pub fn sign_mldsa65_wake(cfg: &HopConfig, target_alias: &str) -> Result<WakeEnvelope> {
    let self_lbl = cfg.self_label();
    let self_dev = lookup(cfg, &self_lbl)?;
    if self_dev.vault_role != Some(VaultRole::Root) {
        bail!(
            "only vault_role = \"root\" workstations may sign ML-DSA-65 wake envelopes (local '{self_lbl}' is not root)"
        );
    }
    let fleet_id = cfg
        .routing
        .fleet_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("missing `[routing] fleet_id` in devices.toml")?
        .to_string();
    let target_dev = lookup(cfg, target_alias)?;
    let raw_mac = target_dev
        .wol_mac
        .as_deref()
        .context("target device has no `wol_mac` configured in devices.toml")?;
    let norm_mac = format_colon_mac(&validate_mac_hex(raw_mac)?);
    let key_epoch = cfg.routing.lsa_key_epoch;

    let (sk, _) = load_local_signing_key()?;
    let now = now_unix();
    let mut env = WakeEnvelope {
        schema: WAKE_SCHEMA.to_string(),
        alg: WAKE_ALG_MLDSA65.to_string(),
        fleet_id,
        issuer: self_lbl,
        key_epoch,
        target_device: target_alias.to_string(),
        target_mac: norm_mac,
        nonce: random_nonce_hex()?,
        issued_at_unix: now,
        expires_at_unix: now.saturating_add(DEFAULT_WAKE_TTL_SECS),
        signature_b64: String::new(),
    };
    let msg = canonical_wake_bytes(&env)?;
    let sig = sk
        .try_sign(&msg, WAKE_SIGN_CTX)
        .map_err(|e| anyhow::anyhow!("ML-DSA-65 wake signing failed: {e}"))?;
    env.signature_b64 = B64.encode(sig);
    Ok(env)
}

fn sign_ack_receipt(
    fleet_id: &str,
    nonce: &str,
    target_device: &str,
    relay: &str,
    sent_unix: u64,
) -> Option<String> {
    let (sk, _) = load_local_signing_key().ok()?;
    let msg = canonical_ack_bytes(fleet_id, nonce, target_device, relay, sent_unix);
    let sig = sk.try_sign(&msg, WAKE_ACK_CTX).ok()?;
    Some(B64.encode(sig))
}

fn verify_ack_receipt(
    cfg: &HopConfig,
    fleet_id: &str,
    nonce: &str,
    target_device: &str,
    relay: &str,
    sent_unix: u64,
    ack_sig_b64: &str,
) -> bool {
    let Some(relay_dev) = cfg.devices.get(relay) else {
        return false;
    };
    if !relay_dev.is_inner(relay == cfg.self_label()) {
        return false;
    }
    let Some(pk_b64) = relay_dev.lsa_pubkey.as_deref() else {
        return false;
    };
    let Ok(pk_raw) = B64.decode(pk_b64.trim()) else {
        return false;
    };
    let Ok(pk_arr): Result<[u8; ml_dsa_65::PK_LEN], _> = pk_raw.as_slice().try_into() else {
        return false;
    };
    let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else {
        return false;
    };
    let Ok(sig_raw) = B64.decode(ack_sig_b64.trim()) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; ml_dsa_65::SIG_LEN], _> = sig_raw.as_slice().try_into() else {
        return false;
    };
    let msg = canonical_ack_bytes(fleet_id, nonce, target_device, relay, sent_unix);
    pk.verify(&msg, &sig_arr, WAKE_ACK_CTX)
}

fn expand_tilde_local(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    PathBuf::from(raw)
}

fn load_dashboard_hmac_key(cfg: &HopConfig) -> Result<Zeroizing<Vec<u8>>> {
    let raw_path = cfg
        .hopnet
        .wake_hmac_key_file
        .as_deref()
        .context("missing `[hopnet] wake_hmac_key_file`")?;
    let p = expand_tilde_local(raw_path);
    let meta = fs::symlink_metadata(&p)
        .with_context(|| format!("missing wake HMAC key file {}", p.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing symlinked wake HMAC key file {}", p.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            bail!(
                "wake HMAC key file {} must be mode 0600 (currently {:o})",
                p.display(),
                meta.permissions().mode() & 0o777
            );
        }
    }
    let content = Zeroizing::new(fs::read_to_string(&p)?.trim().to_string());
    let decoded = if content.len() >= 64
        && content.len().is_multiple_of(2)
        && content.chars().all(|c| c.is_ascii_hexdigit())
    {
        let mut bytes = Vec::with_capacity(content.len() / 2);
        for i in (0..content.len()).step_by(2) {
            bytes.push(u8::from_str_radix(&content[i..i + 2], 16)?);
        }
        bytes
    } else {
        B64.decode(content.as_bytes())
            .context("wake HMAC key file must be 64+ hex chars or valid base64")?
    };
    if decoded.len() < 32 {
        bail!(
            "wake HMAC key must be at least 32 bytes (256-bit); got {} bytes",
            decoded.len()
        );
    }
    Ok(Zeroizing::new(decoded))
}

/// Strictly verifies a `hop.wake/v1` envelope against local `devices.toml` policy,
/// replay cache, ML-DSA-65 / HMAC-SHA-512 cryptography, LAN scope, and local MAC allowlist.
pub(crate) fn verify_wake_envelope(
    cfg: &HopConfig,
    env: &WakeEnvelope,
    replay: &ReplayCache,
    now: u64,
) -> Result<(String, String)> {
    if env.schema != WAKE_SCHEMA {
        bail!("unsupported wake schema '{}'", env.schema);
    }
    let expected_fleet = cfg
        .routing
        .fleet_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("local `[routing] fleet_id` is not configured")?;
    if !constant_time_eq(env.fleet_id.as_bytes(), expected_fleet.as_bytes()) {
        bail!("fleet_id mismatch");
    }
    if !(32..=64).contains(&env.nonce.len())
        || !env
            .nonce
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        bail!("invalid wake nonce format");
    }
    if replay.contains(&env.nonce) {
        bail!("replayed wake nonce");
    }
    if env.expires_at_unix <= env.issued_at_unix {
        bail!("invalid wake timestamps (expires_at <= issued_at)");
    }
    if env.expires_at_unix - env.issued_at_unix > MAX_WAKE_TTL_SECS {
        bail!("wake TTL exceeds max {MAX_WAKE_TTL_SECS}s");
    }
    if now.saturating_add(MAX_WAKE_CLOCK_SKEW_SECS) < env.issued_at_unix {
        bail!("wake envelope issued in the future beyond clock skew");
    }
    if now > env.expires_at_unix.saturating_add(WAKE_GRACE_AFTER_EXPIRY_SECS) {
        bail!("wake envelope expired");
    }
    let self_lbl = cfg.self_label();
    if env.target_device == self_lbl {
        bail!("ignoring wake envelope targeting self");
    }

    let target_dev = cfg
        .devices
        .get(&env.target_device)
        .with_context(|| format!("unknown target_device '{}'", env.target_device))?;
    // Ensure this relay shares a LAN segment with target when both declare LAN IPs,
    // so an off-LAN relay cannot claim and retire a wake meant for another site.
    if let Some(self_dev) = cfg.devices.get(&self_lbl) {
        let mesh_prefix = cfg
            .mesh
            .subnet
            .split('/')
            .next()
            .and_then(|s| s.trim().parse::<std::net::Ipv4Addr>().ok())
            .map(|ip| {
                let [a, b, c, _] = ip.octets();
                format!("{a}.{b}.{c}")
            });
        let target_has_lan = target_dev
            .hosts
            .iter()
            .any(|h| rfc1918_slash24_prefix(h, mesh_prefix.as_deref()).is_some());
        if target_has_lan && !shares_lan_subnet(cfg, self_dev, target_dev) {
            bail!(
                "local relay '{self_lbl}' is not on the same LAN subnet as '{}'",
                env.target_device
            );
        }
    }

    let local_mac_raw = target_dev
        .wol_mac
        .as_deref()
        .with_context(|| format!("target_device '{}' has no local wol_mac", env.target_device))?;
    let local_mac = format_colon_mac(&validate_mac_hex(local_mac_raw)?);

    let msg = canonical_wake_bytes(env)?;
    let sig_bytes = B64
        .decode(env.signature_b64.trim())
        .context("invalid base64 signature_b64")?;

    match env.alg.as_str() {
        WAKE_ALG_MLDSA65 => {
            if env.target_mac.is_empty() {
                bail!("ml-dsa-65 wake envelope must pin target_mac");
            }
            let env_mac = format_colon_mac(&validate_mac_hex(&env.target_mac)?);
            if !constant_time_eq(env_mac.as_bytes(), local_mac.as_bytes()) {
                bail!(
                    "target_mac mismatch for '{}' (envelope={env_mac}, local={local_mac})",
                    env.target_device
                );
            }
            let issuer_dev = cfg
                .devices
                .get(&env.issuer)
                .with_context(|| format!("unknown wake issuer '{}'", env.issuer))?;
            if !issuer_dev.is_inner(env.issuer == self_lbl) {
                bail!("wake issuer '{}' is not inner tier", env.issuer);
            }
            if issuer_dev.vault_role != Some(VaultRole::Root) {
                bail!(
                    "wake issuer '{}' does not have vault_role = \"root\"",
                    env.issuer
                );
            }
            let min_epoch = issuer_dev.lsa_key_epoch.unwrap_or(1);
            if env.key_epoch < min_epoch {
                bail!(
                    "wake issuer '{}' key_epoch {} < pinned {}",
                    env.issuer,
                    env.key_epoch,
                    min_epoch
                );
            }
            // Fail closed if LSDB quarantine state is unreadable/corrupt
            let lsdb = Lsdb::load()
                .context("LSDB quarantine state unreadable; suspending ML-DSA wake acceptance")?;
            if lsdb.quarantined_origins(cfg).contains(&env.issuer) {
                bail!("wake issuer '{}' is quarantined in LSDB", env.issuer);
            }
            let pk_b64 = issuer_dev
                .lsa_pubkey
                .as_deref()
                .with_context(|| format!("issuer '{}' has no pinned lsa_pubkey", env.issuer))?;
            let pk_raw = B64.decode(pk_b64.trim())?;
            let pk_arr: [u8; ml_dsa_65::PK_LEN] = pk_raw
                .as_slice()
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid pinned ML-DSA-65 pubkey length"))?;
            let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
                .map_err(|e| anyhow::anyhow!("invalid pinned ML-DSA-65 pubkey: {e}"))?;
            let sig_arr: [u8; ml_dsa_65::SIG_LEN] = sig_bytes
                .as_slice()
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid ML-DSA-65 signature length"))?;
            if !pk.verify(&msg, &sig_arr, WAKE_SIGN_CTX) {
                bail!("ML-DSA-65 signature verification failed");
            }
        }
        WAKE_ALG_HMAC_DASHBOARD => {
            if cfg.hopnet.wake_allow_dashboard != Some(true) {
                bail!(
                    "dashboard HMAC wakes are disabled (set `[hopnet] wake_allow_dashboard = true`)"
                );
            }
            if env.issuer != "ethvor.net" || env.key_epoch != 0 {
                bail!("invalid dashboard wake issuer/epoch");
            }
            if !env.target_mac.is_empty() {
                let env_mac = format_colon_mac(&validate_mac_hex(&env.target_mac)?);
                if !constant_time_eq(env_mac.as_bytes(), local_mac.as_bytes()) {
                    bail!("dashboard wake target_mac mismatch");
                }
            }
            let key_bytes = load_dashboard_hmac_key(cfg)?;
            let key = hmac::Key::new(hmac::HMAC_SHA512, &key_bytes);
            hmac::verify(&key, &msg, &sig_bytes)
                .map_err(|_| anyhow::anyhow!("HMAC-SHA-512 dashboard wake signature invalid"))?;
        }
        other => bail!("unsupported wake signature algorithm '{other}'"),
    }

    Ok((env.target_device.clone(), local_mac))
}

struct EphemeralCurlConfig {
    path: PathBuf,
}

impl Drop for EphemeralCurlConfig {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Computes a per-request HMAC-SHA-512 auth header (`v1.<ts>.<nonce>.<hmac_b64>`) so the raw
/// poll/push secret never crosses classical TLS on the wire.
fn build_request_hmac_header(
    secret: &str,
    method: &str,
    path_and_query: &str,
    body: &[u8],
) -> Result<String> {
    let ts = now_unix();
    let nonce = random_nonce_hex()?;
    let body_hash = hex_encode(&sha256_bytes(body));
    let canonical = format!("hop.wake.req.v1\0{method}\0{path_and_query}\0{body_hash}\0{ts}\0{nonce}");
    let key = hmac::Key::new(hmac::HMAC_SHA512, secret.as_bytes());
    let tag = hmac::sign(&key, canonical.as_bytes());
    let sig_b64 = B64.encode(tag.as_ref());
    Ok(format!("v1.{ts}.{nonce}.{sig_b64}"))
}

fn write_ephemeral_curl_header(header_name: &str, header_val: &str) -> Result<EphemeralCurlConfig> {
    if has_control_or_nul(header_val) || has_control_or_nul(header_name) {
        bail!("HTTP auth header contains control characters");
    }
    let dir = waked_state_dir()?.join("tmp");
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let path = dir.join(format!("waked-auth-{}-{nanos}.cfg", std::process::id()));
    let escaped = header_val.replace('\\', "\\\\").replace('"', "\\\"");
    let cfg_line = format!("header = \"{header_name}: {escaped}\"\n");
    write_private_file(&path, cfg_line.as_bytes())?;
    Ok(EphemeralCurlConfig { path })
}

fn curl_http_hmac(
    method: &str,
    url: &str,
    secret: &str,
    body: Option<&[u8]>,
    allow_insecure_http: bool,
) -> Result<(u16, Vec<u8>)> {
    let path_and_query = parse_and_validate_url(url, allow_insecure_http)?;
    let body_slice = body.unwrap_or(&[]);
    let hmac_hdr = build_request_hmac_header(secret, method, &path_and_query, body_slice)?;
    let auth_cfg = write_ephemeral_curl_header("X-Hop-Wake-Auth", &hmac_hdr)?;

    let mut cmd = Command::new("curl");
    // `-q` MUST be first so curl ignores ~/.curlrc; `-g` disables URL globbing.
    cmd.args([
        "-q",
        "-g",
        "-sS",
        "--max-time",
        "10",
        "--connect-timeout",
        "5",
        "--max-filesize",
        &MAX_POLL_RESPONSE_BYTES.to_string(),
        "--proto",
        if allow_insecure_http {
            "=https,http"
        } else {
            "=https"
        },
        "--tlsv1.2",
        "-X",
        method,
        "-K",
    ])
    .arg(&auth_cfg.path)
    .args(["-w", "\n%{http_code}"]);
    if body.is_some() {
        cmd.args(["-H", "Content-Type: application/json", "--data-binary", "@-"]);
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.arg(url)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().context("failed spawning curl")?;
    if let Some(bytes) = body
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin.write_all(bytes)?;
    }

    // Stream-bound stdout reading BEFORE wait so a hostile server cannot exhaust RAM even on older curl
    let cap = MAX_POLL_RESPONSE_BYTES + 64;
    let mut stdout_buf = Vec::new();
    let mut exceeded = false;
    if let Some(mut out_stream) = child.stdout.take() {
        let mut limited = (&mut out_stream).take((cap + 1) as u64);
        limited.read_to_end(&mut stdout_buf)?;
        if stdout_buf.len() > cap {
            exceeded = true;
            let _ = child.kill();
        }
    }
    let mut stderr_buf = Vec::new();
    if let Some(mut err_stream) = child.stderr.take() {
        let _ = (&mut err_stream).take(4096).read_to_end(&mut stderr_buf);
    }
    let exit_status = child.wait()?;
    if exceeded {
        bail!("response from {url} exceeded {MAX_POLL_RESPONSE_BYTES} byte limit");
    }
    if !exit_status.success() {
        let stderr = String::from_utf8_lossy(&stderr_buf).trim().to_string();
        bail!("curl to {url} failed ({exit_status}): {stderr}");
    }

    let (resp_body, code_str) = match stdout_buf.iter().rposition(|&b| b == b'\n') {
        Some(idx) => (
            stdout_buf[..idx].to_vec(),
            String::from_utf8_lossy(&stdout_buf[idx + 1..])
                .trim()
                .to_string(),
        ),
        None => (
            Vec::new(),
            String::from_utf8_lossy(&stdout_buf).trim().to_string(),
        ),
    };
    let status: u16 = code_str.parse().unwrap_or(0);
    if status == 0 {
        bail!("HTTP request to {url} returned invalid status");
    }
    Ok((status, resp_body))
}

/// Signs and enqueues a `hop.wake/v1` ML-DSA-65 wake order via `ethvor.net`, then waits briefly for a signed relay receipt.
pub fn enqueue_cloud_wake(cfg: &HopConfig, target_alias: &str) -> Result<CloudWakeOutcome> {
    let Some(base_url) = cfg.hopnet.effective_wake_url() else {
        return Ok(CloudWakeOutcome::NotConfigured);
    };
    let Some(token) = cfg.hopnet.resolve_push_token() else {
        return Ok(CloudWakeOutcome::NotConfigured);
    };
    let env = sign_mldsa65_wake(cfg, target_alias)?;
    let fleet_id = env.fleet_id.clone();
    let nonce = env.nonce.clone();
    let mac = env.target_mac.clone();
    let body = serde_json::to_vec(&env)?;

    let (status, resp) = curl_http_hmac("POST", &base_url, &token, Some(&body), false)?;
    if !(200..300).contains(&status) {
        let err_txt = String::from_utf8_lossy(&resp);
        bail!(
            "cloud wake enqueue failed (HTTP {status}): {}",
            err_txt.trim()
        );
    }

    println!(
        "Queued ML-DSA-65 signed Wake-on-LAN for {target_alias} ({mac}) via {base_url} (waiting for awake LAN relay...)"
    );

    let status_url = format!("{base_url}/status?nonce={nonce}");
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(15) {
        std::thread::sleep(Duration::from_millis(1200));
        if let Ok((200, bytes)) = curl_http_hmac("GET", &status_url, &token, None, false)
            && let Ok(st) = serde_json::from_slice::<WakeStatusResponse>(&bytes)
            && st.status == "sent"
        {
            let by = st.acked_by.unwrap_or_else(|| "lan-relay".to_string());
            let verified = st
                .ack_sig_b64
                .as_deref()
                .zip(st.acked_unix)
                .is_some_and(|(sig, ts)| {
                    verify_ack_receipt(cfg, &fleet_id, &nonce, target_alias, &by, ts, sig)
                });
            if verified {
                println!(
                    "  Verified ML-DSA-65 relay transmission by {by} in {:.1}s",
                    start.elapsed().as_secs_f64()
                );
                return Ok(CloudWakeOutcome::DeliveredBy(by));
            }
            println!(
                "  Unverified cloud status claimed transmission by {by} (ignoring unsigned receipt; waiting...)"
            );
        }
    }
    println!(
        "  Still pending in wake queue (expires in ~{}s); any LAN relay polling `hop waked` will execute it.",
        DEFAULT_WAKE_TTL_SECS
    );
    Ok(CloudWakeOutcome::QueuedUnacked)
}

/// Runs the strictly non-code-executing outbound wake poller (`hop waked run`).
pub fn cmd_waked_run(
    initial_cfg: &HopConfig,
    interval_secs: u64,
    once: bool,
    allow_insecure_http: bool,
) -> Result<()> {
    let _instance_lock = acquire_waked_lock()?;
    let base_url = initial_cfg
        .hopnet
        .effective_wake_url()
        .context("missing `[hopnet] wake_url` (or `push_url`) in devices.toml")?;
    let _ = parse_and_validate_url(&base_url, allow_insecure_http)?;

    // Fail closed: require dedicated least-privilege poll token (never fall back to HOP_PUSH_TOKEN!)
    let poll_token = initial_cfg
        .hopnet
        .resolve_wake_poll_token()
        .context(
            "missing dedicated `[hopnet] wake_poll_token_file` / `wake_poll_token_env` (refusing fallback to broader push_token)",
        )?;

    let self_lbl = initial_cfg.self_label();
    let poll_url = format!("{base_url}/poll?relay={self_lbl}");
    let ack_url = format!("{base_url}/ack");
    let sleep_dur = Duration::from_secs(interval_secs.clamp(2, 60));

    let mut replay = ReplayCache::load_strict()?;
    let mut cooldowns: HashMap<String, Instant> = HashMap::new();
    let mut pending_acks: Vec<PendingAck> = Vec::new();

    eprintln!(
        "[hop waked] starting non-exec signed Wake-on-LAN relay '{self_lbl}' -> {base_url} (interval={}s, dashboard_hmac={})",
        sleep_dur.as_secs(),
        initial_cfg.hopnet.wake_allow_dashboard == Some(true)
    );

    loop {
        // Retry any previously sent wakes whose ACK failed transiently (never retransmitting UDP)
        if !pending_acks.is_empty() {
            let mut remaining = Vec::new();
            for mut ack in pending_acks.drain(..) {
                let mut body = serde_json::json!({
                    "nonce": ack.nonce,
                    "relay": ack.relay,
                    "sent_unix": ack.sent_unix,
                    "status": "sent",
                });
                if let Some(sig) = &ack.ack_sig_b64 {
                    body["ack_sig_b64"] = serde_json::Value::String(sig.clone());
                }
                let ok = serde_json::to_vec(&body)
                    .ok()
                    .and_then(|raw| {
                        curl_http_hmac("POST", &ack_url, &poll_token, Some(&raw), allow_insecure_http)
                            .ok()
                    })
                    .is_some_and(|(code, _)| (200..300).contains(&code));
                if !ok && ack.attempts < 5 {
                    ack.attempts += 1;
                    remaining.push(ack);
                }
            }
            pending_acks = remaining;
        }

        match curl_http_hmac("GET", &poll_url, &poll_token, None, allow_insecure_http) {
            Ok((200, bytes)) => {
                if bytes.len() > MAX_POLL_RESPONSE_BYTES {
                    eprintln!(
                        "[hop waked] ignoring oversized poll response ({} bytes)",
                        bytes.len()
                    );
                } else if let Ok(poll) = serde_json::from_slice::<PollResponseRaw>(&bytes)
                    && !poll.envelopes.is_empty()
                {
                    // Reload policy from disk before authorizing any new wake so revocations take effect immediately
                    let live_cfg = match crate::config::load_config() {
                        Ok(c) => c,
                        Err(e) => {
                            eprintln!(
                                "[hop waked] failed reloading devices.toml (skipping batch): {e}"
                            );
                            if once {
                                return Ok(());
                            }
                            std::thread::sleep(sleep_dur);
                            continue;
                        }
                    };
                    let now = now_unix();
                    for raw_env in poll.envelopes.into_iter().take(MAX_ENVELOPES_PER_POLL) {
                        let env: WakeEnvelope = match serde_json::from_value(raw_env) {
                            Ok(e) => e,
                            Err(e) => {
                                eprintln!("[hop waked] skipping malformed wake envelope: {e}");
                                continue;
                            }
                        };
                        match verify_wake_envelope(&live_cfg, &env, &replay, now) {
                            Ok((target_alias, mac)) => {
                                if let Some(last) = cooldowns.get(&target_alias)
                                    && last.elapsed()
                                        < Duration::from_secs(PER_TARGET_COOLDOWN_SECS)
                                {
                                    eprintln!(
                                        "[hop waked] rate-limited wake for {target_alias} (cooldown {PER_TARGET_COOLDOWN_SECS}s)"
                                    );
                                    continue;
                                }
                                let target_dev = &live_cfg.devices[&target_alias];
                                let bcast = lan_broadcast_targets(&live_cfg, target_dev);
                                match send_magic_packet_targets(&mac, &bcast) {
                                    Ok(()) => {
                                        if let Err(e) = replay.record_and_save(
                                            env.nonce.clone(),
                                            env.expires_at_unix,
                                            now,
                                        ) {
                                            eprintln!(
                                                "[hop waked] warning: sent WoL but failed persisting nonce cache: {e}"
                                            );
                                        }
                                        cooldowns.insert(target_alias.clone(), Instant::now());
                                        let sent_unix = now_unix();
                                        let ack_sig = sign_ack_receipt(
                                            &env.fleet_id,
                                            &env.nonce,
                                            &target_alias,
                                            &self_lbl,
                                            sent_unix,
                                        );
                                        eprintln!(
                                            "[hop waked] SENT WoL to {target_alias} ({mac}) via {} (alg={}, issuer={}, signed_ack={})",
                                            bcast.join(","),
                                            env.alg,
                                            env.issuer,
                                            ack_sig.is_some()
                                        );
                                        let mut ack_body = serde_json::json!({
                                            "nonce": env.nonce,
                                            "relay": self_lbl,
                                            "sent_unix": sent_unix,
                                            "status": "sent",
                                        });
                                        if let Some(ref sig) = ack_sig {
                                            ack_body["ack_sig_b64"] =
                                                serde_json::Value::String(sig.clone());
                                        }
                                        let ack_ok = serde_json::to_vec(&ack_body)
                                            .ok()
                                            .and_then(|raw_ack| {
                                                curl_http_hmac(
                                                    "POST",
                                                    &ack_url,
                                                    &poll_token,
                                                    Some(&raw_ack),
                                                    allow_insecure_http,
                                                )
                                                .ok()
                                            })
                                            .is_some_and(|(code, _)| (200..300).contains(&code));
                                        if !ack_ok {
                                            pending_acks.push(PendingAck {
                                                nonce: env.nonce,
                                                relay: self_lbl.clone(),
                                                sent_unix,
                                                ack_sig_b64: ack_sig,
                                                attempts: 1,
                                            });
                                        }
                                    }
                                    Err(e) => {
                                        // Do not record nonce on total UDP failure so relay can retry on next poll
                                        eprintln!(
                                            "[hop waked] UDP magic packet failed for {target_alias}: {e}"
                                        );
                                    }
                                }
                            }
                            Err(e) => {
                                eprintln!(
                                    "[hop waked] REJECTED envelope nonce={} target={}: {e}",
                                    env.nonce, env.target_device
                                );
                            }
                        }
                    }
                }
            }
            Ok((code, _)) => {
                eprintln!("[hop waked] poll HTTP {code} (will retry)");
            }
            Err(e) => {
                eprintln!("[hop waked] poll error (will retry): {e}");
            }
        }

        if once {
            return Ok(());
        }
        std::thread::sleep(sleep_dur);
    }
}

pub fn cmd_waked_keygen_hmac(force: bool) -> Result<()> {
    let path = hop_config_dir()?.join("wake-hmac.key");
    if path.exists() && !force {
        bail!(
            "wake HMAC key already exists at {} (pass --force to rotate)",
            path.display()
        );
    }
    let rng = SystemRandom::new();
    let mut key = Zeroizing::new([0u8; 32]);
    rng.fill(&mut *key)
        .map_err(|_| anyhow::anyhow!("CSPRNG failed generating 256-bit wake HMAC key"))?;
    let hex = Zeroizing::new(hex_encode(&*key));
    write_private_file(&path, format!("{}\n", *hex).as_bytes())?;
    println!(
        "Generated 256-bit wake HMAC key at {} (mode 0600)",
        path.display()
    );
    println!("  Configure `[hopnet] wake_hmac_key_file = \"~/.config/hop/wake-hmac.key\"` and `wake_allow_dashboard = true` on LAN wake relays.");
    println!("  Set the exact same key as `HOP_WAKE_HMAC_KEY` on ethvor.net.");
    Ok(())
}

pub fn cmd_waked_service(cfg: &HopConfig, action: &str) -> Result<()> {
    let exe = std::env::current_exe().context("cannot resolve current hop executable path")?;
    let _ = cfg.hopnet.effective_wake_url();

    #[cfg(target_os = "linux")]
    {
        let home = dirs::home_dir().context("cannot determine home directory")?;
        let unit_dir = home.join(".config/systemd/user");
        let unit_path = unit_dir.join("hop-waked.service");
        let state_dir = waked_state_dir()?;
        let cfg_dir = hop_config_dir()?;
        let ssh_dir = home.join(".ssh");
        let ctrl_dir = cache_dir()?.join("c");
        match action {
            "install" => {
                fs::create_dir_all(&unit_dir)?;
                fs::create_dir_all(&state_dir)?;
                // Hardened unit: zero capabilities, no AF_UNIX, blocks ~/.ssh and SSH ControlMaster sockets,
                // read-only hop config, write access scoped strictly to ~/.cache/hop/waked.
                let unit = format!(
                    "[Unit]\n\
                     Description=Hop Signed Wake-on-LAN Outbound Poller (Non-Exec)\n\
                     After=network-online.target\n\
                     Wants=network-online.target\n\n\
                     [Service]\n\
                     Type=simple\n\
                     ExecStart={} waked run\n\
                     Restart=always\n\
                     RestartSec=5\n\
                     NoNewPrivileges=yes\n\
                     PrivateTmp=yes\n\
                     ProtectSystem=strict\n\
                     ReadOnlyPaths={}\n\
                     ReadWritePaths={}\n\
                     InaccessiblePaths=-{} -{}\n\
                     RestrictAddressFamilies=AF_INET AF_INET6\n\
                     LockPersonality=yes\n\n\
                     [Install]\n\
                     WantedBy=default.target\n",
                    exe.display(),
                    cfg_dir.display(),
                    state_dir.display(),
                    ssh_dir.display(),
                    ctrl_dir.display(),
                );
                fs::write(&unit_path, unit)?;
                let _ = Command::new("systemctl")
                    .args(["--user", "daemon-reload"])
                    .status();
                let st = Command::new("systemctl")
                    .args(["--user", "enable", "--now", "hop-waked.service"])
                    .status()?;
                if !st.success() {
                    bail!("systemctl --user enable --now hop-waked.service failed");
                }
                println!("Installed and started user service {}", unit_path.display());
                Ok(())
            }
            "uninstall" => {
                let _ = Command::new("systemctl")
                    .args(["--user", "disable", "--now", "hop-waked.service"])
                    .status();
                if unit_path.exists() {
                    let _ = fs::remove_file(&unit_path);
                }
                let _ = Command::new("systemctl")
                    .args(["--user", "daemon-reload"])
                    .status();
                println!("Uninstalled hop-waked.service");
                Ok(())
            }
            "status" => {
                let st = Command::new("systemctl")
                    .args(["--user", "status", "--no-pager", "hop-waked.service"])
                    .status()?;
                if !st.success() {
                    println!("hop-waked.service is not active");
                }
                Ok(())
            }
            other => bail!("unknown waked service action '{other}'"),
        }
    }

    #[cfg(target_os = "macos")]
    {
        let home = dirs::home_dir().context("cannot determine home directory")?;
        let agents = home.join("Library/LaunchAgents");
        let plist = agents.join("com.hop.waked.plist");
        let state_dir = waked_state_dir()?;
        let log_out = state_dir.join("waked.out.log");
        let log_err = state_dir.join("waked.err.log");
        match action {
            "install" => {
                fs::create_dir_all(&agents)?;
                let content = format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                     <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
                     <plist version=\"1.0\">\n\
                     <dict>\n\
                       <key>Label</key><string>com.hop.waked</string>\n\
                       <key>ProgramArguments</key>\n\
                       <array>\n\
                         <string>{}</string>\n\
                         <string>waked</string>\n\
                         <string>run</string>\n\
                       </array>\n\
                       <key>RunAtLoad</key><true/>\n\
                       <key>KeepAlive</key><true/>\n\
                       <key>StandardOutPath</key><string>{}</string>\n\
                       <key>StandardErrorPath</key><string>{}</string>\n\
                     </dict>\n\
                     </plist>\n",
                    exe.display(),
                    log_out.display(),
                    log_err.display()
                );
                fs::write(&plist, content)?;
                let _ = Command::new("launchctl")
                    .args(["unload"])
                    .arg(&plist)
                    .status();
                let st = Command::new("launchctl")
                    .args(["load", "-w"])
                    .arg(&plist)
                    .status()?;
                if !st.success() {
                    bail!("launchctl load failed for {}", plist.display());
                }
                println!("Installed and started {}", plist.display());
                Ok(())
            }
            "uninstall" => {
                let _ = Command::new("launchctl")
                    .args(["unload", "-w"])
                    .arg(&plist)
                    .status();
                if plist.exists() {
                    let _ = fs::remove_file(&plist);
                }
                println!("Uninstalled com.hop.waked");
                Ok(())
            }
            "status" => {
                let out = Command::new("launchctl")
                    .args(["list", "com.hop.waked"])
                    .output()?;
                if out.status.success() {
                    println!("{}", String::from_utf8_lossy(&out.stdout));
                } else {
                    println!("com.hop.waked is not loaded");
                }
                Ok(())
            }
            other => bail!("unknown waked service action '{other}'"),
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (exe, action);
        bail!("hop waked service install is supported on Linux and macOS (run `hop waked run` directly)");
    }
}

#[allow(dead_code)]
fn _path_unused(_: &Path) {}
