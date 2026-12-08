use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer, Verifier};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::config::{HopConfig, cache_dir, ensure_parent, hop_config_dir};
use crate::graph::{Edge, EdgeGraph, NodeInfo, compute_edge_weight_ms};
use crate::vault_crypto::{hex_encode, sha256_bytes};

pub const LSA_SCHEMA: &str = "hop.lsa/v1";
pub const LSA_SIG_ALG: &str = "ml-dsa-65";
pub const LSA_SIGN_CTX: &[u8] = b"hop.lsa.v1";
pub const MAX_LSA_BYTES: usize = 16_384;
pub const MAX_LSA_TTL_SECS: u64 = 300;
pub const MAX_CLOCK_SKEW_SECS: u64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LsaScope {
    Inner,
    Outer,
}

impl LsaScope {
    pub fn as_str(self) -> &'static str {
        match self {
            LsaScope::Inner => "inner",
            LsaScope::Outer => "outer",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LsaEdge {
    pub edge_id: String,
    pub to: String,
    pub host: String,
    pub transport: String,
    pub underlay: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_binding: Option<String>,
    pub observation_type: String,
    pub failure_class: String,
    pub state: String,
    pub weight_ms: u64,
    pub raw_rtt_ms: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rosenpass_rotation_age_ms: Option<u64>,
    pub measured_unix_ms: u64,
}

/// Whole-origin signed replacement record for one `(origin, scope)`.
/// Ordered strictly by `(origin, scope, key_epoch, seq)` with ML-DSA-65 authentication.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LsaRecord {
    pub schema: String,
    pub signature_alg: String,
    pub fleet_id: String,
    pub scope: LsaScope,
    pub origin: String,
    pub origin_key_id: String,
    pub key_epoch: u64,
    pub seq: u64,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub edges: Vec<LsaEdge>,
    pub payload_digest: String,
    pub signature_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LsaSummaryEntry {
    pub origin: String,
    pub scope: LsaScope,
    pub key_epoch: u64,
    pub seq: u64,
    pub digest: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct HighWaterState {
    /// `(origin, scope)` -> `(key_epoch, seq, payload_digest)`
    hwm: BTreeMap<String, (u64, u64, String)>,
    /// Quarantined origins -> `key_epoch` at which equivocation occurred
    quarantined: BTreeMap<String, u64>,
}

/// Verified in-memory Link-State Database with persisted high-water marks and equivocation quarantine.
#[derive(Debug, Clone)]
pub struct Lsdb {
    records: BTreeMap<(String, LsaScope), LsaRecord>,
    hwm_state: HighWaterState,
    hwm_path: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestOutcome {
    AcceptedNew,
    Duplicate,
    StaleIgnored,
    QuarantinedEquivocation,
}

/// Returns true if `host` parses as a private/LAN/loopback/link-local/CGNAT address
/// that must never be disclosed in `scope = "outer"` LSAs.
pub fn is_non_public_ip_host(host: &str) -> bool {
    let Ok(ip) = host.trim().parse::<std::net::IpAddr>() else {
        return false;
    };
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || (o[0] == 100 && (64..=127).contains(&o[1]))
        }
        std::net::IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || (seg0 & 0xfe00) == 0xfc00
                || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

pub fn lsa_privkey_path() -> Result<PathBuf> {
    Ok(hop_config_dir()?.join("lsa-mldsa65.key"))
}

pub fn lsa_pubkey_path() -> Result<PathBuf> {
    Ok(hop_config_dir()?.join("lsa-mldsa65.pub"))
}

fn lsa_seq_path() -> Result<PathBuf> {
    Ok(cache_dir()?.join("lsa-seq.json"))
}

fn lsdb_hwm_path() -> Result<PathBuf> {
    Ok(cache_dir()?.join("lsdb-hwm.json"))
}

fn lsdb_records_path() -> Result<PathBuf> {
    Ok(cache_dir()?.join("lsdb-records.json"))
}

/// Computes the canonical 32-byte hex fleet ID binding LSAs to this fleet.
/// Uses `routing.fleet_id` if configured, otherwise deterministically derives from `vault.vault_id`
/// or sorted inner `mesh_pubkey`s so zero hand-configuration is required.
pub fn derive_fleet_id(cfg: &HopConfig) -> String {
    if let Some(id) = cfg
        .routing
        .fleet_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return id.to_lowercase();
    }
    let mut material = String::from("hop.fleet.v1:");
    if let Some(vid) = cfg.vault.vault_id.as_deref().map(str::trim)
        && !vid.is_empty()
    {
        material.push_str(vid);
    } else {
        for (alias, dev) in &cfg.devices {
            if let Some(pk) = dev.mesh_pubkey.as_deref() {
                material.push_str(alias);
                material.push('=');
                material.push_str(pk.trim());
                material.push(';');
            }
        }
    }
    hex_encode(&sha256_bytes(material.as_bytes()))
}

/// Computes short 8-byte hex key ID from an ML-DSA-65 public key.
pub fn pubkey_id_hex(pk_bytes: &[u8]) -> String {
    let digest = sha256_bytes(pk_bytes);
    hex_encode(&digest[..8])
}

fn lsdb_lock_path() -> Result<PathBuf> {
    Ok(cache_dir()?.join("lsdb.lock"))
}

fn acquire_lsdb_lock() -> Result<fs::File> {
    let path = lsdb_lock_path()?;
    ensure_parent(&path)?;
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let f = opts
        .open(&path)
        .with_context(|| format!("failed opening LSDB lock {}", path.display()))?;
    f.lock()
        .with_context(|| format!("failed locking {}", path.display()))?;
    Ok(f)
}

/// Generates (or loads existing) ML-DSA-65 signing keypair for this node.
/// Stores private key with strict `0600` permissions in `~/.config/hop/lsa-mldsa65.key`.
pub fn ensure_local_lsa_keypair(force: bool) -> Result<(String, String)> {
    let priv_path = lsa_privkey_path()?;
    let pub_path = lsa_pubkey_path()?;
    let _lock = acquire_lsdb_lock()?;

    if !force && priv_path.is_file() && pub_path.is_file() {
        let pk_b64 = fs::read_to_string(&pub_path)?.trim().to_string();
        let pk_bytes = B64
            .decode(&pk_b64)
            .context("invalid base64 in lsa-mldsa65.pub")?;
        let _ = ml_dsa_65::PublicKey::try_from_bytes(
            pk_bytes
                .as_slice()
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid ML-DSA-65 public key length"))?,
        )
        .map_err(|e| anyhow::anyhow!("invalid ML-DSA-65 public key: {e}"))?;
        return Ok((pk_b64, pubkey_id_hex(&pk_bytes)));
    }

    // Only set 0700 if we create the directory ourselves; never mutate pre-existing shared dirs
    if let Some(parent) = priv_path.parent()
        && !parent.exists()
    {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }

    let (pk, sk) = ml_dsa_65::try_keygen()
        .map_err(|e| anyhow::anyhow!("ML-DSA-65 keygen failed: {e}"))?;
    let pk_bytes = pk.into_bytes();
    let sk_bytes = Zeroizing::new(sk.into_bytes());
    let pk_b64 = B64.encode(pk_bytes);
    let sk_b64 = Zeroizing::new(B64.encode(*sk_bytes));

    write_private_file(&priv_path, sk_b64.as_bytes())?;
    write_private_file(&pub_path, format!("{pk_b64}\n").as_bytes())?;
    Ok((pk_b64, pubkey_id_hex(&pk_bytes)))
}

pub fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().context("missing parent dir")?;
    fs::create_dir_all(parent)?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = parent.join(format!(".hop-tmp-{}-{nanos}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    let res = f.write_all(bytes).and_then(|_| f.sync_all());
    drop(f);
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

pub(crate) fn load_local_signing_key() -> Result<(ml_dsa_65::PrivateKey, String)> {
    let priv_path = lsa_privkey_path()?;
    let pub_path = lsa_pubkey_path()?;
    let sk_b64 = Zeroizing::new(
        fs::read_to_string(&priv_path)
            .with_context(|| format!("missing local ML-DSA-65 key {}", priv_path.display()))?
            .trim()
            .to_string(),
    );
    let pk_b64 = fs::read_to_string(&pub_path)
        .with_context(|| format!("missing local ML-DSA-65 pubkey {}", pub_path.display()))?
        .trim()
        .to_string();
    let sk_raw = Zeroizing::new(B64.decode(sk_b64.as_bytes())?);
    let pk_raw = B64.decode(pk_b64.as_bytes())?;
    let sk_arr: [u8; ml_dsa_65::SK_LEN] = sk_raw
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid ML-DSA-65 private key length"))?;
    let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr)
        .map_err(|e| anyhow::anyhow!("corrupt ML-DSA-65 private key: {e}"))?;
    Ok((sk, pubkey_id_hex(&pk_raw)))
}

fn next_monotonic_seq(scope: LsaScope) -> Result<u64> {
    let _lock = acquire_lsdb_lock()?;
    let path = lsa_seq_path()?;
    ensure_parent(&path)?;
    let mut map: BTreeMap<String, u64> = fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let entry = map.entry(scope.as_str().to_string()).or_insert(0);
    *entry = entry.saturating_add(1);
    let seq = *entry;
    write_private_file(&path, serde_json::to_string(&map)?.as_bytes())?;
    Ok(seq)
}

/// Deterministic canonical signing input per Rev 2:
/// `"hop.lsa.v1\0"` + algorithm + fleet_id + scope + origin + key_id + key_epoch + seq
/// + issued_at + expires_at + sorted canonical edges.
pub fn canonical_lsa_signing_bytes(rec: &LsaRecord) -> Result<Vec<u8>> {
    #[derive(Serialize)]
    struct CanonicalBody<'a> {
        schema: &'a str,
        signature_alg: &'a str,
        fleet_id: &'a str,
        scope: LsaScope,
        origin: &'a str,
        origin_key_id: &'a str,
        key_epoch: u64,
        seq: u64,
        issued_at_unix: u64,
        expires_at_unix: u64,
        edges: Vec<&'a LsaEdge>,
    }
    let mut edges: Vec<&LsaEdge> = rec.edges.iter().collect();
    edges.sort_by(|a, b| a.edge_id.cmp(&b.edge_id));
    let body = CanonicalBody {
        schema: &rec.schema,
        signature_alg: &rec.signature_alg,
        fleet_id: &rec.fleet_id,
        scope: rec.scope,
        origin: &rec.origin,
        origin_key_id: &rec.origin_key_id,
        key_epoch: rec.key_epoch,
        seq: rec.seq,
        issued_at_unix: rec.issued_at_unix,
        expires_at_unix: rec.expires_at_unix,
        edges,
    };
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(b"hop.lsa.v1\0");
    out.extend_from_slice(&serde_json::to_vec(&body)?);
    Ok(out)
}

/// Signs a complete whole-origin replacement LSA for `(self_node, scope)`.
/// If the edge set exceeds `MAX_LSA_BYTES`, prioritizes `wg-hop` and lowest-weight edges so
/// highly connected nodes degrade gracefully instead of dropping their entire advertisement.
pub fn sign_local_lsa(cfg: &HopConfig, scope: LsaScope, mut edges: Vec<LsaEdge>) -> Result<LsaRecord> {
    let (sk, origin_key_id) = load_local_signing_key()?;
    // Sort by priority (wg-hop first, then lowest weight) before potential budget truncation
    edges.sort_by(|a, b| {
        let a_wg = a.transport != "wg-hop";
        let b_wg = b.transport != "wg-hop";
        a_wg.cmp(&b_wg)
            .then_with(|| a.weight_ms.cmp(&b.weight_ms))
            .then_with(|| a.edge_id.cmp(&b.edge_id))
    });
    let now = now_unix();
    let ttl = cfg.routing.lsa_ttl_secs.clamp(30, MAX_LSA_TTL_SECS);
    let seq = next_monotonic_seq(scope)?;

    loop {
        let mut sorted_edges = edges.clone();
        sorted_edges.sort_by(|a, b| a.edge_id.cmp(&b.edge_id));
        let mut rec = LsaRecord {
            schema: LSA_SCHEMA.to_string(),
            signature_alg: LSA_SIG_ALG.to_string(),
            fleet_id: derive_fleet_id(cfg),
            scope,
            origin: cfg.self_label(),
            origin_key_id: origin_key_id.clone(),
            key_epoch: cfg.routing.lsa_key_epoch.max(1),
            seq,
            issued_at_unix: now,
            expires_at_unix: now.saturating_add(ttl),
            edges: sorted_edges,
            payload_digest: String::new(),
            signature_b64: String::new(),
        };

        let canonical = canonical_lsa_signing_bytes(&rec)?;
        rec.payload_digest = hex_encode(&sha256_bytes(&canonical));
        let sig = sk
            .try_sign(&canonical, LSA_SIGN_CTX)
            .map_err(|e| anyhow::anyhow!("ML-DSA-65 signing failed: {e}"))?;
        rec.signature_b64 = B64.encode(sig);

        let encoded_len = serde_json::to_vec(&rec)?.len();
        if encoded_len <= MAX_LSA_BYTES {
            return Ok(rec);
        }
        if edges.is_empty() {
            bail!("signed LSA ({encoded_len} bytes) exceeds {MAX_LSA_BYTES} byte budget");
        }
        edges.pop();
    }
}

impl Lsdb {
    pub fn load() -> Result<Self> {
        let hwm_path = lsdb_hwm_path()?;
        let hwm_state = fs::read_to_string(&hwm_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Ok(Self {
            records: BTreeMap::new(),
            hwm_state,
            hwm_path,
        })
    }

    /// Loads previously cached verified LSAs from disk, re-verifying signatures and TTLs.
    pub fn load_with_cached_records(cfg: &HopConfig) -> Result<Self> {
        let mut lsdb = Self::load()?;
        if let Ok(path) = lsdb_records_path()
            && let Ok(raw) = fs::read_to_string(&path)
            && let Ok(recs) = serde_json::from_str::<Vec<LsaRecord>>(&raw)
        {
            for r in recs {
                let allow_inner = r.scope == LsaScope::Inner;
                // Re-verify signature, fleet_id, TTL, and allowlist; ignore stale/duplicate
                if let Ok(IngestOutcome::AcceptedNew | IngestOutcome::Duplicate) =
                    lsdb.ingest_cached(cfg, r, allow_inner)
                {}
            }
        }
        Ok(lsdb)
    }

    /// Re-verifies and inserts a cached record (accepting exact-digest match at current HWM).
    fn ingest_cached(
        &mut self,
        cfg: &HopConfig,
        rec: LsaRecord,
        received_from_inner: bool,
    ) -> Result<IngestOutcome> {
        let origin = rec.origin.clone();
        let scope = rec.scope;
        let outcome = self.ingest(cfg, rec.clone(), received_from_inner)?;
        if outcome == IngestOutcome::Duplicate {
            self.records.insert((origin, scope), rec);
        }
        Ok(outcome)
    }

    /// Persists active verified LSAs atomically with 0600 permissions under the LSDB file lock.
    pub fn save_records(&self) {
        let Ok(_lock) = acquire_lsdb_lock() else {
            return;
        };
        let Ok(path) = lsdb_records_path() else {
            return;
        };
        let recs: Vec<&LsaRecord> = self.records_for_scope(true);
        if let Ok(raw) = serde_json::to_vec(&recs) {
            let _ = write_private_file(&path, &raw);
        }
    }

    /// Merges disk high-water marks & quarantines atomically under the LSDB file lock so concurrent
    /// `hop routed` and `peer-sync` writers never lose replay protection or quarantine flags.
    pub fn merge_and_save_hwm(&mut self) {
        let Ok(_lock) = acquire_lsdb_lock() else {
            return;
        };
        if let Ok(raw) = fs::read_to_string(&self.hwm_path)
            && let Ok(disk) = serde_json::from_str::<HighWaterState>(&raw)
        {
            for (k, (de, ds, dd)) in disk.hwm {
                match self.hwm_state.hwm.get(&k) {
                    Some((me, ms, _)) if (*me, *ms) >= (de, ds) => {}
                    _ => {
                        self.hwm_state.hwm.insert(k, (de, ds, dd));
                    }
                }
            }
            for (origin, q_epoch) in disk.quarantined {
                let entry = self.hwm_state.quarantined.entry(origin).or_insert(0);
                if q_epoch > *entry {
                    *entry = q_epoch;
                }
            }
        }
        if let Ok(raw) = serde_json::to_string_pretty(&self.hwm_state) {
            let _ = write_private_file(&self.hwm_path, raw.as_bytes());
        }
    }

    fn save_hwm(&mut self) {
        self.merge_and_save_hwm();
    }

    pub fn is_quarantined(&self, cfg: &HopConfig, origin: &str) -> bool {
        let Some(&q_epoch) = self.hwm_state.quarantined.get(origin) else {
            return false;
        };
        let min_cfg_epoch = cfg
            .devices
            .get(origin)
            .and_then(|d| d.lsa_key_epoch)
            .unwrap_or(1);
        // Recovery requires an explicit admin key_epoch bump above the quarantined epoch
        min_cfg_epoch <= q_epoch
    }

    pub fn quarantined_origins(&self, cfg: &HopConfig) -> BTreeSet<String> {
        self.hwm_state
            .quarantined
            .keys()
            .filter(|o| self.is_quarantined(cfg, o))
            .cloned()
            .collect()
    }

    /// Verifies and ingests a whole-origin signed LSA record.
    /// `received_from_inner`: must be `true` for any `scope == Inner` record (strict split-horizon).
    pub fn ingest(
        &mut self,
        cfg: &HopConfig,
        rec: LsaRecord,
        received_from_inner: bool,
    ) -> Result<IngestOutcome> {
        // 1. Structural & budget bounds
        let raw_len = serde_json::to_vec(&rec)?.len();
        if raw_len > MAX_LSA_BYTES {
            bail!("LSA from '{}' exceeds {MAX_LSA_BYTES} byte limit", rec.origin);
        }
        if rec.schema != LSA_SCHEMA || rec.signature_alg != LSA_SIG_ALG {
            bail!(
                "unsupported LSA schema '{}' or sig_alg '{}'",
                rec.schema,
                rec.signature_alg
            );
        }
        if rec.fleet_id != derive_fleet_id(cfg) {
            bail!("LSA from '{}' has wrong fleet_id", rec.origin);
        }
        if rec.scope == LsaScope::Inner && !received_from_inner {
            bail!(
                "refusing inner-scope LSA from '{}' received over outer session",
                rec.origin
            );
        }

        // 2. Clock skew & TTL checks
        let now = now_unix();
        if rec.issued_at_unix > now.saturating_add(MAX_CLOCK_SKEW_SECS) {
            bail!("LSA from '{}' exceeds +60s clock skew bound", rec.origin);
        }
        if rec.expires_at_unix <= now {
            bail!("LSA from '{}' is already expired", rec.origin);
        }
        if rec.expires_at_unix.saturating_sub(rec.issued_at_unix) > MAX_LSA_TTL_SECS {
            bail!("LSA from '{}' exceeds max TTL {MAX_LSA_TTL_SECS}s", rec.origin);
        }

        // 3. Enrolled origin & pinned ML-DSA-65 public key (zero TOFU; self_node allowed even if omitted from [devices])
        let self_lbl = cfg.self_label();
        let is_self = rec.origin == self_lbl;
        let dev_opt = cfg.devices.get(&rec.origin);
        if dev_opt.is_none() && !is_self {
            bail!("LSA origin '{}' is not enrolled in devices.toml", rec.origin);
        }
        let origin_is_inner = match dev_opt {
            Some(d) => d.is_inner(is_self),
            None => is_self,
        };
        if rec.scope == LsaScope::Inner && !origin_is_inner {
            bail!("outer device '{}' cannot publish inner-scope LSA", rec.origin);
        }
        let expected_epoch = dev_opt
            .and_then(|d| d.lsa_key_epoch)
            .unwrap_or_else(|| if is_self { cfg.routing.lsa_key_epoch.max(1) } else { 1 });
        // Exact epoch pinning prevents a compromised key from DoS-ing future rotation via u64::MAX
        if rec.key_epoch != expected_epoch {
            bail!(
                "LSA from '{}' key_epoch {} does not match pinned epoch {}",
                rec.origin,
                rec.key_epoch,
                expected_epoch
            );
        }
        if self.is_quarantined(cfg, &rec.origin) {
            bail!("origin '{}' is quarantined for equivocation", rec.origin);
        }

        let pk_b64 = if is_self {
            fs::read_to_string(lsa_pubkey_path()?)
                .ok()
                .map(|s| s.trim().to_string())
                .or_else(|| dev_opt.and_then(|d| d.lsa_pubkey.clone()))
        } else {
            dev_opt.and_then(|d| d.lsa_pubkey.clone())
        }
        .with_context(|| format!("no pinned lsa_pubkey configured for '{}'", rec.origin))?;

        let pk_bytes = B64
            .decode(pk_b64.trim())
            .with_context(|| format!("invalid base64 lsa_pubkey for '{}'", rec.origin))?;
        if pubkey_id_hex(&pk_bytes) != rec.origin_key_id {
            bail!("LSA origin_key_id mismatch for '{}'", rec.origin);
        }
        let pk_arr: [u8; ml_dsa_65::PK_LEN] = pk_bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid ML-DSA-65 pubkey length for '{}'", rec.origin))?;
        let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
            .map_err(|e| anyhow::anyhow!("corrupt ML-DSA-65 pubkey for '{}': {e}", rec.origin))?;

        // 4. Verify canonical digest & ML-DSA-65 signature
        let canonical = canonical_lsa_signing_bytes(&rec)?;
        let digest = hex_encode(&sha256_bytes(&canonical));
        if digest != rec.payload_digest {
            bail!("LSA payload_digest mismatch for '{}'", rec.origin);
        }
        let sig_bytes = B64
            .decode(rec.signature_b64.trim())
            .context("invalid base64 signature")?;
        let sig_arr: [u8; ml_dsa_65::SIG_LEN] = sig_bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid ML-DSA-65 signature length"))?;
        if !pk.verify(&canonical, &sig_arr, LSA_SIGN_CTX) {
            bail!("ML-DSA-65 signature verification failed for '{}'", rec.origin);
        }

        // 5. Enrolled-edge & host allowlist + strict outer-scope sanitization
        for edge in &rec.edges {
            let Some(target_dev) = cfg.devices.get(&edge.to) else {
                bail!(
                    "LSA from '{}' references unenrolled target '{}'",
                    rec.origin,
                    edge.to
                );
            };
            let target_is_self = edge.to == self_lbl;
            let allowed_hosts = target_dev.effective_hosts(cfg, target_is_self);
            if !allowed_hosts.iter().any(|h| h == &edge.host) {
                bail!(
                    "LSA from '{}' references unenrolled host '{}' for target '{}'",
                    rec.origin,
                    edge.host,
                    edge.to
                );
            }
            if rec.scope == LsaScope::Outer
                && (target_dev.is_inner(target_is_self)
                    || edge.transport == "wg-hop"
                    || is_non_public_ip_host(&edge.host))
            {
                bail!(
                    "outer-scope LSA from '{}' attempts to advertise inner/private edge to '{}'",
                    rec.origin,
                    edge.to
                );
            }
        }

        // 6. Strict monotonic ordering + equivocation detection on (origin, scope, key_id, key_epoch, seq).
        // Keying HWM by origin_key_id ensures key rotation cleanly starts a fresh sequence space.
        let hwm_key = format!("{}:{}:{}", rec.origin, rec.scope.as_str(), rec.origin_key_id);
        let mut rec = rec;
        rec.edges.sort_by(|a, b| a.edge_id.cmp(&b.edge_id));
        if let Some((prev_epoch, prev_seq, prev_digest)) = self.hwm_state.hwm.get(&hwm_key) {
            match (rec.key_epoch, rec.seq).cmp(&(*prev_epoch, *prev_seq)) {
                std::cmp::Ordering::Less => return Ok(IngestOutcome::StaleIgnored),
                std::cmp::Ordering::Equal => {
                    if *prev_digest == rec.payload_digest {
                        return Ok(IngestOutcome::Duplicate);
                    }
                    // Two valid signatures for identical (origin, scope, key_epoch, seq) with
                    // different payloads -> QUARANTINE origin immediately!
                    self.hwm_state
                        .quarantined
                        .insert(rec.origin.clone(), rec.key_epoch);
                    self.records.retain(|(o, _), _| o != &rec.origin);
                    self.save_hwm();
                    return Ok(IngestOutcome::QuarantinedEquivocation);
                }
                std::cmp::Ordering::Greater => {}
            }
        }

        self.hwm_state.hwm.insert(
            hwm_key,
            (rec.key_epoch, rec.seq, rec.payload_digest.clone()),
        );
        self.save_hwm();
        self.records.insert((rec.origin.clone(), rec.scope), rec);
        Ok(IngestOutcome::AcceptedNew)
    }

    pub fn prune_expired(&mut self) -> usize {
        let now = now_unix();
        let before = self.records.len();
        self.records.retain(|_, r| r.expires_at_unix > now);
        before - self.records.len()
    }

    pub fn records_for_scope(&self, allow_inner: bool) -> Vec<&LsaRecord> {
        let now = now_unix();
        self.records
            .values()
            .filter(|r| r.expires_at_unix > now && (allow_inner || r.scope == LsaScope::Outer))
            .collect()
    }

    pub fn summary(&self, allow_inner: bool) -> Vec<LsaSummaryEntry> {
        self.records_for_scope(allow_inner)
            .into_iter()
            .map(|r| LsaSummaryEntry {
                origin: r.origin.clone(),
                scope: r.scope,
                key_epoch: r.key_epoch,
                seq: r.seq,
                digest: r.payload_digest.clone(),
            })
            .collect()
    }

    pub fn get(&self, origin: &str, scope: LsaScope) -> Option<&LsaRecord> {
        let now = now_unix();
        self.records
            .get(&(origin.to_string(), scope))
            .filter(|r| r.expires_at_unix > now)
    }

    /// Projects verified non-expired LSAs into an `EdgeGraph` usable directly by Dijkstra & `hop ssh`.
    pub fn to_edge_graph(&self, cfg: &HopConfig) -> EdgeGraph {
        let now = now_unix();
        let self_node = cfg.self_label();
        let mut edges = Vec::new();
        for rec in self.records.values() {
            if rec.expires_at_unix <= now || self.is_quarantined(cfg, &rec.origin) {
                continue;
            }
            for e in &rec.edges {
                if e.state != "up" {
                    continue;
                }
                edges.push(Edge {
                    from: rec.origin.clone(),
                    to: e.to.clone(),
                    host: e.host.clone(),
                    rtt_ms: e.raw_rtt_ms,
                    edge_id: e.edge_id.clone(),
                    transport: e.transport.clone(),
                    egress_binding: e.egress_binding.clone(),
                    observation_type: e.observation_type.clone(),
                    weight_ms: Some(e.weight_ms.max(compute_edge_weight_ms(&e.transport, e.raw_rtt_ms))),
                });
            }
        }
        let nodes = cfg
            .devices
            .iter()
            .map(|(alias, dev)| NodeInfo {
                alias: alias.clone(),
                relay: dev.relay.unwrap_or(false),
                hosts: dev.effective_hosts(cfg, alias == &self_node),
                description: dev.description.clone(),
            })
            .collect();
        EdgeGraph {
            schema: "hop.graph/v1".to_string(),
            updated_unix: now,
            self_node,
            max_hops: cfg.effective_max_hops(),
            nodes,
            edges,
        }
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
