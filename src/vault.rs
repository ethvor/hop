use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::config::{
    Device, DeviceTier, HopConfig, VaultRole, expand_tilde_path, ip_in_cidr,
    local_ssh_mldsa44_algorithms, parse_cidr, vault_dir,
};
use crate::connect::select_route;
use crate::mesh::verify_inner_mesh_active;
use crate::vault_crypto::{
    FrameClass, HOPV_MAX_WIRE_B64_LEN, KeyFormat, OpenExpectations, ROOT_GROUP_RECIPIENT, SealMeta,
    compute_revision_id, decode_frame_stream, derive_checkpoint_mac_key, derive_leaf_grant_key,
    derive_local_root_store_key, derive_registry_mac_key, derive_revision_id_key,
    derive_root_journal_key, derive_user_subkey, encode_frame_stream, extract_hop_prk,
    hex_decode_fixed, hex_encode, hmac_sha512, open_hopv_frame, random_bytes, seal_hopv_frame,
    sha256_bytes, validate_derivation_ident, verify_hmac_sha512,
};
use crate::vault_store::{
    HOP_ANCHOR_SERVICE, HOP_LOCAL_KEY_SERVICE, HOP_PRK_SERVICE, PRINCIPIA_VMK_ACCOUNT,
    PRINCIPIA_VMK_SERVICE, VaultFileLock, backend_name, ensure_private_dir, get_secret_utf8,
    has_secret_metadata, rename_and_sync_vault_file, set_secret_utf8, write_atomic_user_file,
    write_atomic_vault_file,
};

const MAX_RPC_STDIN_BYTES: usize = 16 * 1024 * 1024;
const MAX_SECRET_STDIN_BYTES: usize = 512 * 1024;
const MAX_WIRE_FRAMES: usize = 2048;
const MAX_STORE_ITEMS: usize = 4096;
const STRICT_VAULT_PQ_KEX: &str =
    "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com";
const DEFAULT_KEY_ID: [u8; 16] = [0u8; 16];

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn validate_peer_alias(alias: &str) -> Result<&str> {
    let trimmed = alias.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        bail!("invalid vault peer alias '{alias}' (allowed: [a-zA-Z0-9._-], max 64 chars)");
    }
    Ok(trimmed)
}

fn read_stdin_bounded(max_bytes: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(Vec::new());
    let mut handle = io::stdin().take((max_bytes as u64).saturating_add(1));
    handle
        .read_to_end(&mut buf)
        .context("failed reading stdin")?;
    if buf.len() > max_bytes {
        bail!("stdin payload exceeded maximum allowed size ({max_bytes} bytes)");
    }
    Ok(buf)
}

fn decode_wire_frame_b64(b64: &str) -> Result<Vec<u8>> {
    if b64.len() > HOPV_MAX_WIRE_B64_LEN {
        bail!(
            "wire HOPV frame base64 length {} exceeds strict limit {}",
            b64.len(),
            HOPV_MAX_WIRE_B64_LEN
        );
    }
    B64_URL
        .decode(b64.as_bytes())
        .context("invalid base64url in wire HOPV frame")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultIdentity {
    pub schema: String,
    pub vault_id_hex: String,
    pub role: VaultRole,
    pub device_alias: String,
    pub installation_id_hex: String,
    pub policy_epoch: u64,
    pub created_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum RevisionOp {
    Set {
        value_b64: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    Derive {
        scope: String,
        target: String,
        #[serde(rename = "gen")]
        generation: u64,
        format: KeyFormat,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hint: Option<String>,
    },
    RotatePending {
        scope: String,
        target: String,
        active_gen: u64,
        pending_gen: u64,
        format: KeyFormat,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hint: Option<String>,
    },
    Delete,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevisionBody {
    pub item_id: String,
    pub writer_id: String,
    pub counter: u64,
    pub parents: Vec<String>,
    pub created_unix: u64,
    pub op: RevisionOp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Revision {
    pub rev_id: String,
    pub body: RevisionBody,
}

/// Authenticated pair of distinct revisions claiming the same `(writer_id, counter)` dot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EquivocationRecord {
    pub writer_id: String,
    pub counter: u64,
    pub rev_a: Revision,
    pub rev_b: Revision,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ItemJournal {
    pub item_id: String,
    pub revisions: BTreeMap<String, Revision>,
    /// Current maximal causal heads (`len > 1` => `Conflict`).
    pub heads: BTreeSet<String>,
    /// Dot map `(writer_id -> counter -> rev_id)` to detect equivocation (same dot, different rev_id).
    pub dots: BTreeMap<String, BTreeMap<u64, String>>,
    #[serde(default)]
    pub quarantined: bool,
    /// Replicated equivocation proofs (`"{writer_id}:{counter}" -> (rev_a, rev_b)`).
    #[serde(default)]
    pub equivocations: BTreeMap<String, EquivocationRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrolledLeafRecord {
    pub alias: String,
    pub incarnation_hex: String,
    pub grant_epoch: u64,
    pub granted_items: BTreeSet<String>,
    #[serde(default)]
    pub updated_unix: u64,
    #[serde(default)]
    pub conflicted: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RootVaultState {
    pub schema: String,
    pub vault_id_hex: String,
    pub policy_epoch: u64,
    #[serde(default)]
    pub commit_seq: u64,
    pub items: BTreeMap<String, ItemJournal>,
    #[serde(default)]
    pub enrolled_leaves: BTreeMap<String, EnrolledLeafRecord>,
}

/// Frame 0 of the multi-frame `HOPS` root local store container.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct RootStoreManifest {
    schema: String,
    vault_id_hex: String,
    policy_epoch: u64,
    commit_seq: u64,
    enrolled_leaves: BTreeMap<String, EnrolledLeafRecord>,
    /// Ordered `(item_id, sha256_hex_of_item_frame)` matching Frames 1..=N.
    item_frames: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CheckpointBody {
    schema: String,
    vault_id_hex: String,
    installation_id_hex: String,
    policy_epoch: u64,
    commit_seq: u64,
    state_digest_hex: String,
    updated_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CheckpointFile {
    body: CheckpointBody,
    mac_hex: String,
}

/// Externally stored anti-rollback anchor (in macOS Login Keychain / protected store outside vault dir).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct RollbackAnchor {
    schema: String,
    vault_id_hex: String,
    installation_id_hex: String,
    policy_epoch: u64,
    commit_seq: u64,
    state_digest_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LeafCheckpointBody {
    schema: String,
    vault_id_hex: String,
    installation_id_hex: String,
    grant_epoch: u64,
    cache_seq: u64,
    state_digest_hex: String,
    grants_digest_hex: String,
    updated_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LeafCheckpointFile {
    body: LeafCheckpointBody,
    mac_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LeafRollbackAnchor {
    schema: String,
    vault_id_hex: String,
    installation_id_hex: String,
    grant_epoch: u64,
    cache_seq: u64,
    state_digest_hex: String,
    grants_digest_hex: String,
}

/// Atomic leaf grant table stored sealed under the leaf's local Keychain key (`leaf-grants.hopv`).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct LeafGrantTable {
    schema: String,
    vault_id_hex: String,
    incarnation_hex: String,
    grant_epoch: u64,
    granted_items: BTreeSet<String>,
    /// `item_id -> 64-hex (32-byte) terminal leaf grant key`.
    grant_keys_hex: BTreeMap<String, String>,
}

impl Drop for LeafGrantTable {
    fn drop(&mut self) {
        for v in self.grant_keys_hex.values_mut() {
            v.zeroize();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum LeafItemStatus {
    Active {
        value_b64: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        format: Option<KeyFormat>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    Deleted,
    Conflict {
        conflicting_heads: Vec<String>,
    },
    Quarantined {
        summary: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeafProjectionPayload {
    pub item_id: String,
    pub grant_epoch: u64,
    pub root_heads: BTreeSet<String>,
    pub ancestors: BTreeSet<String>,
    pub status: LeafItemStatus,
    pub projected_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeafItemCache {
    pub item_id: String,
    pub grant_epoch: u64,
    pub heads: BTreeSet<String>,
    pub ancestors: BTreeSet<String>,
    pub status: LeafItemStatus,
    pub updated_unix: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LeafVaultState {
    pub schema: String,
    pub vault_id_hex: String,
    pub grant_epoch: u64,
    #[serde(default)]
    pub cache_seq: u64,
    pub items: BTreeMap<String, LeafItemCache>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct RootEnrollBundle {
    schema: String,
    vault_id_hex: String,
    policy_epoch: u64,
    /// 64-byte `hop PRK` (128 hex chars) — NEVER raw Principia VMK!
    hop_prk_hex: String,
    enrolled_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LeafEnrollBundle {
    schema: String,
    vault_id_hex: String,
    incarnation_hex: String,
    grant_epoch: u64,
    granted_items: BTreeSet<String>,
    /// Map of `item_id -> 64-hex (32-byte) terminal leaf grant key` strictly matching `granted_items`.
    grant_keys_hex: BTreeMap<String, String>,
    enrolled_by: String,
}

impl Drop for LeafEnrollBundle {
    fn drop(&mut self) {
        for v in self.grant_keys_hex.values_mut() {
            v.zeroize();
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct RootFrontier {
    vault_id_hex: String,
    policy_epoch: u64,
    /// `item_id -> set of known rev_ids`
    known_revs: BTreeMap<String, BTreeSet<String>>,
    /// `item_id -> set of known equivocation keys ("writer:counter")`
    known_equivocations: BTreeMap<String, BTreeSet<String>>,
    /// `leaf_alias -> (incarnation_hex, grant_epoch, conflicted)`
    enrolled_leaves: BTreeMap<String, (String, u64, bool)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RootSyncPayload {
    policy_epoch: u64,
    /// Individually sealed `HOPV` v1 `RootJournal` frames carrying `Revision` JSON.
    revision_frames_b64: Vec<String>,
    /// Individually sealed `HOPV` v1 `RootJournal` frames carrying `EquivocationWireItem` JSON.
    #[serde(default)]
    equivocation_frames_b64: Vec<String>,
    /// Individually sealed `HOPV` v1 `RootJournal` frames carrying `EnrolledLeafRecord` JSON.
    #[serde(default)]
    enrollment_frames_b64: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EquivocationWireItem {
    item_id: String,
    record: EquivocationRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LeafWireItem {
    item_id: String,
    frame_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
enum VaultRpcRequest {
    RootPull { frontier: RootFrontier },
    RootPush { payload: RootSyncPayload },
    PushLeaf { items: Vec<LeafWireItem> },
    PullLeaf,
    AcceptRoot { bundle: RootEnrollBundle },
    AcceptLeaf { bundle: LeafEnrollBundle },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RootReceiveReceipt {
    applied: usize,
    quarantined: usize,
    enrollments_merged: usize,
    missing_parents: Vec<String>,
    changed: bool,
    frontier: RootFrontier,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LeafPushReceipt {
    applied: usize,
    items_processed: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
enum VaultRpcResponse {
    RootPullData {
        payload: RootSyncPayload,
        frontier: RootFrontier,
    },
    RootPushAck {
        receipt: RootReceiveReceipt,
    },
    LeafPushAck {
        receipt: LeafPushReceipt,
    },
    LeafPullData {
        items: Vec<LeafWireItem>,
    },
    EnrollAck {
        installation_id_hex: String,
        already_initialized: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RegistryEntry {
    item_id: String,
    scope: String,
    target: String,
    active_gen: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_gen: Option<u64>,
    issued_gens: Vec<u64>,
    format: KeyFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultRegistryBody {
    schema: String,
    vault_id_hex: String,
    kdf: String,
    salt: String,
    info_template: String,
    exported_unix: u64,
    entries: Vec<RegistryEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    quarantined_items: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultRegistryFile {
    registry: VaultRegistryBody,
    mac_hex: String,
}

fn identity_path() -> Result<PathBuf> {
    Ok(vault_dir()?.join("identity.json"))
}

fn root_store_path() -> Result<PathBuf> {
    Ok(vault_dir()?.join("root.hopv"))
}

fn root_store_next_path() -> Result<PathBuf> {
    Ok(vault_dir()?.join("root.next.hopv"))
}

fn checkpoint_path() -> Result<PathBuf> {
    Ok(vault_dir()?.join("checkpoint.json"))
}

fn leaf_store_path() -> Result<PathBuf> {
    Ok(vault_dir()?.join("leaf-store.hopv"))
}

fn leaf_store_next_path() -> Result<PathBuf> {
    Ok(vault_dir()?.join("leaf-store.next.hopv"))
}

fn leaf_grants_path() -> Result<PathBuf> {
    Ok(vault_dir()?.join("leaf-grants.hopv"))
}

fn leaf_checkpoint_path() -> Result<PathBuf> {
    Ok(vault_dir()?.join("leaf-checkpoint.json"))
}

fn registry_default_path() -> Result<PathBuf> {
    Ok(vault_dir()?.join("vault-registry.toml"))
}

fn load_identity() -> Result<VaultIdentity> {
    let path = identity_path()?;
    let raw = fs::read_to_string(&path).with_context(|| {
        format!(
            "vault is not initialized on this device (missing {}); run `hop vault init` (root) or enroll from a root",
            path.display()
        )
    })?;
    serde_json::from_str(&raw).with_context(|| format!("invalid JSON in {}", path.display()))
}

fn save_identity(id: &VaultIdentity) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(id)?;
    write_atomic_vault_file(&identity_path()?, &bytes)
}

fn require_local_vault_role(cfg: &HopConfig) -> Result<(String, VaultRole)> {
    let self_lbl = cfg.self_label();
    validate_peer_alias(&self_lbl)?;
    let dev = cfg.devices.get(&self_lbl).with_context(|| {
        format!("local device '{self_lbl}' is not listed under `[devices.{self_lbl}]` in devices.toml")
    })?;
    let role = dev.explicit_vault_role();
    if role == VaultRole::None {
        bail!(
            "device '{self_lbl}' is not authorized for vault operations (requires explicit `tier = \"inner\"` AND `vault_role = \"root\" | \"leaf\"` in devices.toml)"
        );
    }
    Ok((self_lbl, role))
}

fn require_configured_identity(cfg: &HopConfig, expected_role: VaultRole) -> Result<VaultIdentity> {
    let (_self_lbl, cfg_role) = require_local_vault_role(cfg)?;
    if cfg_role != expected_role {
        bail!(
            "operation requires configured `vault_role = \"{}\"` (this host is configured as `{}`)",
            expected_role.as_str(),
            cfg_role.as_str()
        );
    }
    let id = load_identity()?;
    if id.role != expected_role {
        bail!(
            "local vault identity role ({}) mismatches configured role ({})",
            id.role.as_str(),
            expected_role.as_str()
        );
    }
    if let Some(ref cfg_vid) = cfg.vault.vault_id
        && cfg_vid.trim() != id.vault_id_hex
    {
        bail!(
            "configured `[vault].vault_id` ({}) does not match local vault identity ({})",
            cfg_vid.trim(),
            id.vault_id_hex
        );
    }
    Ok(id)
}

fn require_peer_role<'a>(
    cfg: &'a HopConfig,
    peer: &str,
    expected: VaultRole,
) -> Result<&'a Device> {
    validate_peer_alias(peer)?;
    let dev = cfg
        .devices
        .get(peer)
        .with_context(|| format!("unknown device '{peer}' in devices.toml"))?;
    if dev.tier != Some(DeviceTier::Inner) {
        bail!(
            "refusing vault operation with '{peer}': outer/implicit device is strictly excluded (requires explicit `tier = \"inner\"`)"
        );
    }
    let actual = dev.explicit_vault_role();
    if actual != expected {
        bail!(
            "refusing vault operation with '{peer}': expected `vault_role = \"{}\"`, found `\"{}\"`",
            expected.as_str(),
            actual.as_str()
        );
    }
    Ok(dev)
}

fn enforce_incoming_mesh_policy(cfg: &HopConfig) -> Result<()> {
    if !(cfg.vault.require_inner_mesh || cfg.security.require_inner_mesh) {
        return Ok(());
    }
    let Ok(ssh_conn) = std::env::var("SSH_CONNECTION") else {
        // Local invocation (not over sshd).
        return Ok(());
    };
    let parts: Vec<&str> = ssh_conn.split_whitespace().collect();
    if parts.len() < 4 {
        bail!("strict inner mesh mode: malformed SSH_CONNECTION environment variable");
    }
    let client_ip: IpAddr = parts[0]
        .parse()
        .context("strict inner mesh mode: invalid client IP in SSH_CONNECTION")?;
    let server_ip: IpAddr = parts[2]
        .parse()
        .context("strict inner mesh mode: invalid server IP in SSH_CONNECTION")?;
    let (net, prefix) = parse_cidr(&cfg.mesh.subnet)
        .with_context(|| format!("invalid `[mesh].subnet` '{}'", cfg.mesh.subnet))?;
    if !ip_in_cidr(client_ip, net, prefix) || !ip_in_cidr(server_ip, net, prefix) {
        bail!(
            "refusing vault RPC over non-mesh SSH connection ({client_ip} -> {server_ip}); `require_inner_mesh = true` requires inner subnet {}",
            cfg.mesh.subnet
        );
    }
    Ok(())
}

fn load_hop_prk(vault_id_hex: &str) -> Result<Zeroizing<[u8; 64]>> {
    let hex_str = get_secret_utf8(HOP_PRK_SERVICE, vault_id_hex)?
        .with_context(|| format!("hop PRK not found in {} for vault {vault_id_hex}", backend_name()))?;
    let bytes = hex_decode_fixed::<64>(&hex_str)?;
    Ok(Zeroizing::new(bytes))
}

fn save_hop_prk(vault_id_hex: &str, prk: &[u8; 64]) -> Result<()> {
    let hex_str = Zeroizing::new(hex_encode(prk));
    set_secret_utf8(HOP_PRK_SERVICE, vault_id_hex, &hex_str)
}

fn get_or_create_local_cache_key(vault_id_hex: &str) -> Result<Zeroizing<[u8; 32]>> {
    if let Some(existing) = get_secret_utf8(HOP_LOCAL_KEY_SERVICE, vault_id_hex)? {
        return Ok(Zeroizing::new(hex_decode_fixed::<32>(&existing)?));
    }
    let key = Zeroizing::new(random_bytes::<32>()?);
    let key_hex = Zeroizing::new(hex_encode(key.as_ref()));
    set_secret_utf8(HOP_LOCAL_KEY_SERVICE, vault_id_hex, &key_hex)?;
    Ok(key)
}

fn load_local_cache_key(vault_id_hex: &str) -> Result<Zeroizing<[u8; 32]>> {
    let existing = get_secret_utf8(HOP_LOCAL_KEY_SERVICE, vault_id_hex)?.with_context(|| {
        format!(
            "local cache key not found in {} for vault {vault_id_hex}",
            backend_name()
        )
    })?;
    Ok(Zeroizing::new(hex_decode_fixed::<32>(&existing)?))
}

fn anchor_account(vault_id_hex: &str, role: VaultRole) -> String {
    format!("{vault_id_hex}:{}", role.as_str())
}

fn load_root_anchor(vault_id_hex: &str) -> Result<Option<RollbackAnchor>> {
    let acct = anchor_account(vault_id_hex, VaultRole::Root);
    let Some(raw) = get_secret_utf8(HOP_ANCHOR_SERVICE, &acct)? else {
        return Ok(None);
    };
    let anchor: RollbackAnchor =
        serde_json::from_str(&raw).context("corrupted root rollback anchor in secret store")?;
    Ok(Some(anchor))
}

fn save_root_anchor(anchor: &RollbackAnchor) -> Result<()> {
    let acct = anchor_account(&anchor.vault_id_hex, VaultRole::Root);
    let raw = serde_json::to_string(anchor)?;
    set_secret_utf8(HOP_ANCHOR_SERVICE, &acct, &raw)
}

fn load_leaf_anchor(vault_id_hex: &str) -> Result<Option<LeafRollbackAnchor>> {
    let acct = anchor_account(vault_id_hex, VaultRole::Leaf);
    let Some(raw) = get_secret_utf8(HOP_ANCHOR_SERVICE, &acct)? else {
        return Ok(None);
    };
    let anchor: LeafRollbackAnchor =
        serde_json::from_str(&raw).context("corrupted leaf rollback anchor in secret store")?;
    Ok(Some(anchor))
}

fn save_leaf_anchor(anchor: &LeafRollbackAnchor) -> Result<()> {
    let acct = anchor_account(&anchor.vault_id_hex, VaultRole::Leaf);
    let raw = serde_json::to_string(anchor)?;
    set_secret_utf8(HOP_ANCHOR_SERVICE, &acct, &raw)
}

/// Computes the canonical SHA-256 digest authenticating EVERY field of `RootVaultState`
/// (all items, heads, revisions, quarantine flags, equivocations, `enrolled_leaves`, policy_epoch, commit_seq).
fn compute_root_state_digest(state: &RootVaultState) -> Result<String> {
    let bytes = Zeroizing::new(serde_json::to_vec(state)?);
    Ok(hex_encode(&sha256_bytes(&bytes)))
}

fn compute_leaf_state_digest(state: &LeafVaultState) -> Result<String> {
    let bytes = Zeroizing::new(serde_json::to_vec(state)?);
    Ok(hex_encode(&sha256_bytes(&bytes)))
}

fn compute_leaf_grants_digest(grants: &LeafGrantTable) -> Result<String> {
    let bytes = Zeroizing::new(serde_json::to_vec(grants)?);
    Ok(hex_encode(&sha256_bytes(&bytes)))
}

fn read_verified_root_checkpoint(
    id: &VaultIdentity,
    cp_key: &[u8; 32],
) -> Result<CheckpointBody> {
    let path = checkpoint_path()?;
    let raw = fs::read_to_string(&path).with_context(|| {
        format!(
            "ROLLBACK / TAMPER DETECTED: missing required root checkpoint {}",
            path.display()
        )
    })?;
    let cp: CheckpointFile =
        serde_json::from_str(&raw).context("corrupted vault checkpoint.json")?;
    let canonical = serde_json::to_vec(&cp.body)?;
    let expected_mac = hex_decode_fixed::<64>(&cp.mac_hex)?;
    verify_hmac_sha512(cp_key, &canonical, &expected_mac)
        .context("vault checkpoint HMAC-SHA-512 verification failed (possible tamper)")?;
    if cp.body.vault_id_hex != id.vault_id_hex {
        bail!("vault checkpoint vault_id mismatch");
    }
    if cp.body.installation_id_hex != id.installation_id_hex {
        bail!("vault checkpoint installation_id mismatch (possible cross-host snapshot swap)");
    }
    Ok(cp.body)
}

fn write_root_checkpoint(
    id: &VaultIdentity,
    state: &RootVaultState,
    state_digest_hex: &str,
    cp_key: &[u8; 32],
) -> Result<RollbackAnchor> {
    let body = CheckpointBody {
        schema: "hop.vault.checkpoint/v2".to_string(),
        vault_id_hex: id.vault_id_hex.clone(),
        installation_id_hex: id.installation_id_hex.clone(),
        policy_epoch: state.policy_epoch,
        commit_seq: state.commit_seq,
        state_digest_hex: state_digest_hex.to_string(),
        updated_unix: now_unix(),
    };
    let canonical = serde_json::to_vec(&body)?;
    let mac = hmac_sha512(cp_key, &canonical);
    let file = CheckpointFile {
        body: body.clone(),
        mac_hex: hex_encode(&mac),
    };
    write_atomic_vault_file(&checkpoint_path()?, &serde_json::to_vec_pretty(&file)?)?;
    Ok(RollbackAnchor {
        schema: "hop.vault.anchor/v1".to_string(),
        vault_id_hex: body.vault_id_hex,
        installation_id_hex: body.installation_id_hex,
        policy_epoch: body.policy_epoch,
        commit_seq: body.commit_seq,
        state_digest_hex: body.state_digest_hex,
    })
}

/// Encodes `RootVaultState` into a multi-frame `HOPS` stream where Frame 0 is the manifest and
/// Frames 1..=N are per-item `HOPV LocalStore` frames sealed under the per-installation local key.
fn encode_root_store_stream(
    id: &VaultIdentity,
    prk: &[u8; 64],
    state: &RootVaultState,
) -> Result<Vec<u8>> {
    let vault_id = hex_decode_fixed::<16>(&id.vault_id_hex)?;
    let inst_id = hex_decode_fixed::<16>(&id.installation_id_hex)?;
    let local_root_key = derive_local_root_store_key(prk, &vault_id, &inst_id)?;

    let mut item_frames_bytes: Vec<Vec<u8>> = Vec::with_capacity(state.items.len());
    let mut item_digests: Vec<(String, String)> = Vec::with_capacity(state.items.len());
    for (item_id, journal) in &state.items {
        let pt = Zeroizing::new(serde_json::to_vec(journal)?);
        let frame = seal_hopv_frame(
            &local_root_key,
            SealMeta {
                class: FrameClass::LocalStore,
                vault_id,
                sender_id: inst_id,
                recipient_id: inst_id,
                key_id: DEFAULT_KEY_ID,
                policy_epoch: state.policy_epoch,
            },
            &pt,
        )?;
        let dig = hex_encode(&sha256_bytes(&frame));
        item_digests.push((item_id.clone(), dig));
        item_frames_bytes.push(frame);
    }

    let manifest = RootStoreManifest {
        schema: "hop.vault.root-manifest/v1".to_string(),
        vault_id_hex: state.vault_id_hex.clone(),
        policy_epoch: state.policy_epoch,
        commit_seq: state.commit_seq,
        enrolled_leaves: state.enrolled_leaves.clone(),
        item_frames: item_digests,
    };
    let manifest_pt = Zeroizing::new(serde_json::to_vec(&manifest)?);
    let manifest_frame = seal_hopv_frame(
        &local_root_key,
        SealMeta {
            class: FrameClass::LocalStore,
            vault_id,
            sender_id: inst_id,
            recipient_id: inst_id,
            key_id: DEFAULT_KEY_ID,
            policy_epoch: state.policy_epoch,
        },
        &manifest_pt,
    )?;

    let mut all_frames = Vec::with_capacity(1 + item_frames_bytes.len());
    all_frames.push(manifest_frame);
    all_frames.extend(item_frames_bytes);
    encode_frame_stream(&all_frames)
}

fn decode_root_store_stream(
    id: &VaultIdentity,
    prk: &[u8; 64],
    min_policy_epoch: u64,
    raw: &[u8],
) -> Result<RootVaultState> {
    let vault_id = hex_decode_fixed::<16>(&id.vault_id_hex)?;
    let inst_id = hex_decode_fixed::<16>(&id.installation_id_hex)?;
    let local_root_key = derive_local_root_store_key(prk, &vault_id, &inst_id)?;

    let frames = decode_frame_stream(raw, MAX_STORE_ITEMS + 1)?;
    let (_mhdr, manifest_pt) = open_hopv_frame(
        &local_root_key,
        OpenExpectations {
            class: FrameClass::LocalStore,
            vault_id: &vault_id,
            expected_recipient: Some(&inst_id),
            expected_sender: Some(&inst_id),
            expected_key_id: DEFAULT_KEY_ID,
            min_policy_epoch,
        },
        frames[0],
    )?;
    let manifest: RootStoreManifest =
        serde_json::from_slice(&manifest_pt).context("corrupted root store manifest")?;
    if manifest.vault_id_hex != id.vault_id_hex {
        bail!("root manifest vault_id mismatch");
    }
    if frames.len() != 1 + manifest.item_frames.len() {
        bail!(
            "root store frame count {} mismatches manifest ({})",
            frames.len(),
            1 + manifest.item_frames.len()
        );
    }

    let mut items = BTreeMap::new();
    for (idx, (expected_item_id, expected_sha)) in manifest.item_frames.iter().enumerate() {
        let frame = frames[idx + 1];
        if hex_encode(&sha256_bytes(frame)) != *expected_sha {
            bail!("root store item frame '{expected_item_id}' digest mismatch");
        }
        let (_ihdr, item_pt) = open_hopv_frame(
            &local_root_key,
            OpenExpectations {
                class: FrameClass::LocalStore,
                vault_id: &vault_id,
                expected_recipient: Some(&inst_id),
                expected_sender: Some(&inst_id),
                expected_key_id: DEFAULT_KEY_ID,
                min_policy_epoch: manifest.policy_epoch,
            },
            frame,
        )?;
        let journal: ItemJournal = serde_json::from_slice(&item_pt)
            .with_context(|| format!("corrupted journal for '{expected_item_id}'"))?;
        if journal.item_id != *expected_item_id {
            bail!(
                "root store item_id mismatch: manifest='{expected_item_id}', payload='{}'",
                journal.item_id
            );
        }
        items.insert(expected_item_id.clone(), journal);
    }

    Ok(RootVaultState {
        schema: "hop.vault.root/v2".to_string(),
        vault_id_hex: manifest.vault_id_hex,
        policy_epoch: manifest.policy_epoch,
        commit_seq: manifest.commit_seq,
        items,
        enrolled_leaves: manifest.enrolled_leaves,
    })
}

/// Loads and strictly authenticates the local root store against both `checkpoint.json` AND the
/// external OS Keychain/store rollback anchor, recovering cleanly from an interrupted staged commit.
fn load_root_state(id: &VaultIdentity, prk: &[u8; 64]) -> Result<RootVaultState> {
    let vault_id = hex_decode_fixed::<16>(&id.vault_id_hex)?;
    let cp_key = derive_checkpoint_mac_key(prk, &vault_id)?;
    let cp = read_verified_root_checkpoint(id, &cp_key)?;
    let anchor = load_root_anchor(&id.vault_id_hex)?.with_context(|| {
        format!(
            "ROLLBACK / TAMPER DETECTED: missing external root rollback anchor in {} for vault {}",
            backend_name(),
            id.vault_id_hex
        )
    })?;
    if anchor.vault_id_hex != id.vault_id_hex || anchor.installation_id_hex != id.installation_id_hex
    {
        bail!("ROLLBACK / TAMPER DETECTED: external anchor identity mismatch");
    }
    if cp.commit_seq < anchor.commit_seq || cp.policy_epoch < anchor.policy_epoch {
        bail!(
            "ROLLBACK DETECTED: checkpoint (seq={}, epoch={}) is older than external anchor (seq={}, epoch={})",
            cp.commit_seq,
            cp.policy_epoch,
            anchor.commit_seq,
            anchor.policy_epoch
        );
    }
    if cp.commit_seq == anchor.commit_seq && cp.state_digest_hex != anchor.state_digest_hex {
        bail!("ROLLBACK / TAMPER DETECTED: checkpoint state digest diverges from external anchor");
    }

    let next_path = root_store_next_path()?;
    let main_path = root_store_path()?;

    // Crash recovery: if a staged `root.next.hopv` exists and matches the committed checkpoint, promote it.
    if next_path.is_file() {
        if let Ok(raw_next) = fs::read(&next_path)
            && let Ok(next_state) = decode_root_store_stream(id, prk, cp.policy_epoch, &raw_next)
            && let Ok(next_dig) = compute_root_state_digest(&next_state)
            && next_dig == cp.state_digest_hex
            && next_state.commit_seq == cp.commit_seq
        {
            rename_and_sync_vault_file(&next_path, &main_path)?;
            if anchor.commit_seq < cp.commit_seq {
                save_root_anchor(&RollbackAnchor {
                    schema: "hop.vault.anchor/v1".to_string(),
                    vault_id_hex: cp.vault_id_hex,
                    installation_id_hex: cp.installation_id_hex,
                    policy_epoch: cp.policy_epoch,
                    commit_seq: cp.commit_seq,
                    state_digest_hex: cp.state_digest_hex,
                })?;
            }
            return Ok(next_state);
        }
        // Stale unreferenced staged file left before checkpoint commit -> remove safely.
        let _ = fs::remove_file(&next_path);
    }

    let raw = fs::read(&main_path).with_context(|| {
        format!(
            "ROLLBACK / TAMPER DETECTED: missing root store {} while checkpoint seq={} exists",
            main_path.display(),
            cp.commit_seq
        )
    })?;
    let state = decode_root_store_stream(id, prk, cp.policy_epoch, &raw)?;
    let digest = compute_root_state_digest(&state)?;
    if state.commit_seq != cp.commit_seq
        || state.policy_epoch != cp.policy_epoch
        || digest != cp.state_digest_hex
    {
        bail!(
            "ROLLBACK / TAMPER DETECTED: root store state (seq={}, epoch={}, digest={}) does not match authenticated checkpoint (seq={}, epoch={}, digest={})",
            state.commit_seq,
            state.policy_epoch,
            &digest[..12],
            cp.commit_seq,
            cp.policy_epoch,
            &cp.state_digest_hex[..12]
        );
    }
    Ok(state)
}

/// Durable staged root commit:
/// 1. Advance `commit_seq`, encode `root.next.hopv` (`sync_all` + dir fsync)
/// 2. Write HMAC'd `checkpoint.json` (`sync_all` + dir fsync)
/// 3. Advance external OS Keychain/store rollback anchor
/// 4. Promote `root.next.hopv` -> `root.hopv` (dir fsync)
/// 5. Refresh default `vault-registry.toml`
fn commit_root_state(
    id: &VaultIdentity,
    prk: &[u8; 64],
    state: &mut RootVaultState,
) -> Result<()> {
    state.commit_seq = state
        .commit_seq
        .checked_add(1)
        .context("root vault commit_seq overflow")?;
    let vault_id = hex_decode_fixed::<16>(&id.vault_id_hex)?;
    let cp_key = derive_checkpoint_mac_key(prk, &vault_id)?;
    let digest = compute_root_state_digest(state)?;
    let stream = encode_root_store_stream(id, prk, state)?;

    let next_path = root_store_next_path()?;
    let main_path = root_store_path()?;
    write_atomic_vault_file(&next_path, &stream)?;
    let anchor = write_root_checkpoint(id, state, &digest, &cp_key)?;
    save_root_anchor(&anchor)?;
    rename_and_sync_vault_file(&next_path, &main_path)?;
    export_registry_internal(id, prk, state, &registry_default_path()?, true)?;
    Ok(())
}

fn save_leaf_grants(
    id: &VaultIdentity,
    local_key: &[u8; 32],
    grants: &LeafGrantTable,
) -> Result<()> {
    let vault_id = hex_decode_fixed::<16>(&id.vault_id_hex)?;
    let inst_id = hex_decode_fixed::<16>(&id.installation_id_hex)?;
    let pt = Zeroizing::new(serde_json::to_vec(grants)?);
    let frame = seal_hopv_frame(
        local_key,
        SealMeta {
            class: FrameClass::LocalStore,
            vault_id,
            sender_id: inst_id,
            recipient_id: inst_id,
            key_id: DEFAULT_KEY_ID,
            policy_epoch: grants.grant_epoch,
        },
        &pt,
    )?;
    write_atomic_vault_file(&leaf_grants_path()?, &frame)
}

fn load_leaf_grants(id: &VaultIdentity, local_key: &[u8; 32]) -> Result<LeafGrantTable> {
    let vault_id = hex_decode_fixed::<16>(&id.vault_id_hex)?;
    let inst_id = hex_decode_fixed::<16>(&id.installation_id_hex)?;
    let path = leaf_grants_path()?;
    let raw = fs::read(&path)
        .with_context(|| format!("missing leaf grant table {} (re-enroll leaf)", path.display()))?;
    let (_hdr, pt) = open_hopv_frame(
        local_key,
        OpenExpectations {
            class: FrameClass::LocalStore,
            vault_id: &vault_id,
            expected_recipient: Some(&inst_id),
            expected_sender: Some(&inst_id),
            expected_key_id: DEFAULT_KEY_ID,
            min_policy_epoch: 0,
        },
        &raw,
    )?;
    let grants: LeafGrantTable =
        serde_json::from_slice(&pt).context("corrupted leaf grant table")?;
    if grants.vault_id_hex != id.vault_id_hex || grants.incarnation_hex != id.installation_id_hex {
        bail!("leaf grant table identity mismatch");
    }
    Ok(grants)
}

fn read_verified_leaf_checkpoint(
    id: &VaultIdentity,
    local_key: &[u8; 32],
) -> Result<LeafCheckpointBody> {
    let path = leaf_checkpoint_path()?;
    let raw = fs::read_to_string(&path).with_context(|| {
        format!(
            "ROLLBACK / TAMPER DETECTED: missing required leaf checkpoint {}",
            path.display()
        )
    })?;
    let cp: LeafCheckpointFile =
        serde_json::from_str(&raw).context("corrupted leaf-checkpoint.json")?;
    let canonical = serde_json::to_vec(&cp.body)?;
    let mac = hex_decode_fixed::<64>(&cp.mac_hex)?;
    verify_hmac_sha512(local_key, &canonical, &mac)
        .context("leaf checkpoint HMAC-SHA-512 verification failed")?;
    if cp.body.vault_id_hex != id.vault_id_hex
        || cp.body.installation_id_hex != id.installation_id_hex
    {
        bail!("leaf checkpoint identity mismatch");
    }
    Ok(cp.body)
}

fn commit_leaf_state(
    id: &VaultIdentity,
    local_key: &[u8; 32],
    grants: &LeafGrantTable,
    state: &mut LeafVaultState,
) -> Result<()> {
    state.cache_seq = state
        .cache_seq
        .checked_add(1)
        .context("leaf cache_seq overflow")?;
    state.grant_epoch = grants.grant_epoch;
    let vault_id = hex_decode_fixed::<16>(&id.vault_id_hex)?;
    let inst_id = hex_decode_fixed::<16>(&id.installation_id_hex)?;

    save_leaf_grants(id, local_key, grants)?;
    let pt = Zeroizing::new(serde_json::to_vec(state)?);
    let frame = seal_hopv_frame(
        local_key,
        SealMeta {
            class: FrameClass::LocalStore,
            vault_id,
            sender_id: inst_id,
            recipient_id: inst_id,
            key_id: DEFAULT_KEY_ID,
            policy_epoch: grants.grant_epoch,
        },
        &pt,
    )?;

    let next_path = leaf_store_next_path()?;
    let main_path = leaf_store_path()?;
    write_atomic_vault_file(&next_path, &frame)?;

    let state_digest = compute_leaf_state_digest(state)?;
    let grants_digest = compute_leaf_grants_digest(grants)?;
    let body = LeafCheckpointBody {
        schema: "hop.vault.leaf-checkpoint/v1".to_string(),
        vault_id_hex: id.vault_id_hex.clone(),
        installation_id_hex: id.installation_id_hex.clone(),
        grant_epoch: grants.grant_epoch,
        cache_seq: state.cache_seq,
        state_digest_hex: state_digest.clone(),
        grants_digest_hex: grants_digest.clone(),
        updated_unix: now_unix(),
    };
    let canonical = serde_json::to_vec(&body)?;
    let mac = hmac_sha512(local_key, &canonical);
    let cp_file = LeafCheckpointFile {
        body,
        mac_hex: hex_encode(&mac),
    };
    write_atomic_vault_file(&leaf_checkpoint_path()?, &serde_json::to_vec_pretty(&cp_file)?)?;
    save_leaf_anchor(&LeafRollbackAnchor {
        schema: "hop.vault.leaf-anchor/v1".to_string(),
        vault_id_hex: id.vault_id_hex.clone(),
        installation_id_hex: id.installation_id_hex.clone(),
        grant_epoch: grants.grant_epoch,
        cache_seq: state.cache_seq,
        state_digest_hex: state_digest,
        grants_digest_hex: grants_digest,
    })?;
    rename_and_sync_vault_file(&next_path, &main_path)?;
    Ok(())
}

fn load_leaf_state_and_grants(id: &VaultIdentity) -> Result<(LeafVaultState, LeafGrantTable)> {
    let vault_id = hex_decode_fixed::<16>(&id.vault_id_hex)?;
    let inst_id = hex_decode_fixed::<16>(&id.installation_id_hex)?;
    let local_key = load_local_cache_key(&id.vault_id_hex)?;
    let cp = read_verified_leaf_checkpoint(id, &local_key)?;
    let anchor = load_leaf_anchor(&id.vault_id_hex)?.with_context(|| {
        format!(
            "ROLLBACK / TAMPER DETECTED: missing external leaf rollback anchor in {}",
            backend_name()
        )
    })?;
    if anchor.vault_id_hex != id.vault_id_hex
        || anchor.installation_id_hex != id.installation_id_hex
    {
        bail!("ROLLBACK / TAMPER DETECTED: leaf anchor identity mismatch");
    }
    if cp.grant_epoch < anchor.grant_epoch
        || (cp.grant_epoch == anchor.grant_epoch && cp.cache_seq < anchor.cache_seq)
    {
        bail!(
            "ROLLBACK DETECTED on leaf: checkpoint (epoch={}, seq={}) < external anchor (epoch={}, seq={})",
            cp.grant_epoch,
            cp.cache_seq,
            anchor.grant_epoch,
            anchor.cache_seq
        );
    }

    let grants = load_leaf_grants(id, &local_key)?;
    if grants.grant_epoch != cp.grant_epoch
        || compute_leaf_grants_digest(&grants)? != cp.grants_digest_hex
    {
        bail!("ROLLBACK / TAMPER DETECTED: leaf grant table does not match authenticated checkpoint");
    }

    let next_path = leaf_store_next_path()?;
    let main_path = leaf_store_path()?;
    if next_path.is_file() {
        if let Ok(raw_next) = fs::read(&next_path)
            && let Ok((_hdr, pt)) = open_hopv_frame(
                &local_key,
                OpenExpectations {
                    class: FrameClass::LocalStore,
                    vault_id: &vault_id,
                    expected_recipient: Some(&inst_id),
                    expected_sender: Some(&inst_id),
                    expected_key_id: DEFAULT_KEY_ID,
                    min_policy_epoch: cp.grant_epoch,
                },
                &raw_next,
            )
            && let Ok(next_state) = serde_json::from_slice::<LeafVaultState>(&pt)
            && let Ok(dig) = compute_leaf_state_digest(&next_state)
            && dig == cp.state_digest_hex
            && next_state.cache_seq == cp.cache_seq
        {
            rename_and_sync_vault_file(&next_path, &main_path)?;
            return Ok((next_state, grants));
        }
        let _ = fs::remove_file(&next_path);
    }

    let raw = fs::read(&main_path).with_context(|| {
        format!(
            "ROLLBACK / TAMPER DETECTED: missing leaf cache {} while checkpoint seq={} exists (re-enroll from an authenticated root to restore)",
            main_path.display(),
            cp.cache_seq
        )
    })?;
    let (_hdr, pt) = open_hopv_frame(
        &local_key,
        OpenExpectations {
            class: FrameClass::LocalStore,
            vault_id: &vault_id,
            expected_recipient: Some(&inst_id),
            expected_sender: Some(&inst_id),
            expected_key_id: DEFAULT_KEY_ID,
            min_policy_epoch: cp.grant_epoch,
        },
        &raw,
    )?;
    let state: LeafVaultState =
        serde_json::from_slice(&pt).context("corrupted leaf vault JSON inside HOPV frame")?;
    let digest = compute_leaf_state_digest(&state)?;
    if state.cache_seq != cp.cache_seq
        || state.grant_epoch != cp.grant_epoch
        || digest != cp.state_digest_hex
    {
        bail!(
            "ROLLBACK / TAMPER DETECTED: leaf cache (epoch={}, seq={}) does not match authenticated checkpoint (epoch={}, seq={})",
            state.grant_epoch,
            state.cache_seq,
            cp.grant_epoch,
            cp.cache_seq
        );
    }
    Ok((state, grants))
}

/// Collects the complete transitive ancestor set of `start_revs` inside `journal`.
fn collect_ancestors(journal: &ItemJournal, start_revs: &BTreeSet<String>) -> BTreeSet<String> {
    let mut visited = BTreeSet::new();
    let mut stack: Vec<String> = start_revs.iter().cloned().collect();
    while let Some(rid) = stack.pop() {
        if !visited.insert(rid.clone()) {
            continue;
        }
        if let Some(rev) = journal.revisions.get(&rid) {
            for p in &rev.body.parents {
                if !visited.contains(p) {
                    stack.push(p.clone());
                }
            }
        }
    }
    visited
}

fn verify_revision_authenticity(rev_id_key: &[u8; 32], rev: &Revision) -> Result<()> {
    let canonical = Zeroizing::new(serde_json::to_vec(&rev.body)?);
    let expected = compute_revision_id(rev_id_key, &canonical);
    if expected != rev.rev_id {
        bail!(
            "revision '{}' failed HMAC-SHA-512 content authentication (expected '{}')",
            rev.rev_id,
            expected
        );
    }
    if rev.body.counter == 0 {
        bail!("invalid revision counter 0 for '{}'", rev.body.item_id);
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub enum MergeOutcome {
    AlreadyPresent,
    Applied,
    MissingParent(Vec<String>),
    EquivocationQuarantined,
}

/// Merges one authenticated revision into a root `ItemJournal` using causal Dotted Version Vectors:
/// - verifies HMAC-SHA-512 revision ID (with zeroized canonical buffer)
/// - checks for writer equivocation (same `(writer_id, counter)` with different `rev_id`) -> records
///   full authenticated `(rev_a, rev_b)` evidence and quarantines item
/// - requires all declared parents AND (for `counter > 1`) the writer's `counter - 1` predecessor in causal ancestry
/// - updates maximal heads without silent LWW overwrite (concurrent branches stay as `Conflict`).
pub fn merge_revision_into_journal(
    rev_id_key: &[u8; 32],
    journal: &mut ItemJournal,
    rev: Revision,
) -> Result<MergeOutcome> {
    verify_revision_authenticity(rev_id_key, &rev)?;
    if journal.item_id.is_empty() {
        journal.item_id = rev.body.item_id.clone();
    } else if journal.item_id != rev.body.item_id {
        bail!(
            "revision item_id '{}' does not match journal '{}'",
            rev.body.item_id,
            journal.item_id
        );
    }

    // Check dot equivocation FIRST so cloned-writer evidence is captured even if parents are missing.
    if let Some(writer_dots) = journal.dots.get(&rev.body.writer_id)
        && let Some(existing_rev_id) = writer_dots.get(&rev.body.counter)
    {
        if existing_rev_id == &rev.rev_id {
            return Ok(MergeOutcome::AlreadyPresent);
        }
        if let Some(existing_rev) = journal.revisions.get(existing_rev_id).cloned() {
            let eq_key = format!("{}:{}", rev.body.writer_id, rev.body.counter);
            journal.equivocations.entry(eq_key).or_insert(EquivocationRecord {
                writer_id: rev.body.writer_id.clone(),
                counter: rev.body.counter,
                rev_a: existing_rev,
                rev_b: rev,
            });
        }
        journal.quarantined = true;
        return Ok(MergeOutcome::EquivocationQuarantined);
    }

    if journal.revisions.contains_key(&rev.rev_id) {
        return Ok(MergeOutcome::AlreadyPresent);
    }

    let missing: Vec<String> = rev
        .body
        .parents
        .iter()
        .filter(|p| !journal.revisions.contains_key(*p))
        .cloned()
        .collect();
    if !missing.is_empty() {
        return Ok(MergeOutcome::MissingParent(missing));
    }

    // Causal continuity per writer: for counter > 1, require (writer_id, counter - 1) in ancestry.
    if rev.body.counter > 1 {
        let prev_counter = rev.body.counter - 1;
        let prev_rev_id = journal
            .dots
            .get(&rev.body.writer_id)
            .and_then(|m| m.get(&prev_counter))
            .cloned();
        let Some(prev_id) = prev_rev_id else {
            return Ok(MergeOutcome::MissingParent(vec![format!(
                "dot:{}:{}",
                rev.body.writer_id, prev_counter
            )]));
        };
        let parent_set: BTreeSet<String> = rev.body.parents.iter().cloned().collect();
        let ancestors = collect_ancestors(journal, &parent_set);
        if !ancestors.contains(&prev_id) {
            // Same writer jumped counter without including its own predecessor -> fork/equivocation.
            if let Some(prev_rev) = journal.revisions.get(&prev_id).cloned() {
                let eq_key = format!("{}:{}", rev.body.writer_id, rev.body.counter);
                journal.equivocations.entry(eq_key).or_insert(EquivocationRecord {
                    writer_id: rev.body.writer_id.clone(),
                    counter: rev.body.counter,
                    rev_a: prev_rev,
                    rev_b: rev,
                });
            }
            journal.quarantined = true;
            return Ok(MergeOutcome::EquivocationQuarantined);
        }
    }

    let rid = rev.rev_id.clone();
    let writer = rev.body.writer_id.clone();
    let counter = rev.body.counter;
    let parents = rev.body.parents.clone();

    journal.revisions.insert(rid.clone(), rev);
    journal
        .dots
        .entry(writer)
        .or_default()
        .insert(counter, rid.clone());

    for p in &parents {
        journal.heads.remove(p);
    }
    let is_superseded = journal.revisions.values().any(|r| r.body.parents.contains(&rid));
    if !is_superseded {
        journal.heads.insert(rid);
    }
    Ok(MergeOutcome::Applied)
}

/// Verifies and records a replicated equivocation proof `(rev_a, rev_b)` from another root.
fn merge_equivocation_record(
    rev_id_key: &[u8; 32],
    journal: &mut ItemJournal,
    item_id: &str,
    rec: EquivocationRecord,
) -> Result<bool> {
    verify_revision_authenticity(rev_id_key, &rec.rev_a)?;
    verify_revision_authenticity(rev_id_key, &rec.rev_b)?;
    if rec.rev_a.body.item_id != item_id || rec.rev_b.body.item_id != item_id {
        bail!("equivocation proof item_id mismatch");
    }
    if rec.rev_a.body.writer_id != rec.writer_id || rec.rev_b.body.writer_id != rec.writer_id {
        bail!("equivocation proof writer_id mismatch");
    }
    let valid_same_dot = rec.rev_a.body.counter == rec.counter
        && rec.rev_b.body.counter == rec.counter
        && rec.rev_a.rev_id != rec.rev_b.rev_id;
    let valid_noncausal_jump = rec.rev_b.body.counter == rec.counter
        && rec.rev_a.body.counter + 1 == rec.counter
        && !rec.rev_b.body.parents.contains(&rec.rev_a.rev_id);
    if !valid_same_dot && !valid_noncausal_jump {
        bail!("invalid equivocation proof for '{item_id}'");
    }
    if journal.item_id.is_empty() {
        journal.item_id = item_id.to_string();
    }
    let key = format!("{}:{}", rec.writer_id, rec.counter);
    let inserted = !journal.equivocations.contains_key(&key);
    journal.equivocations.insert(key, rec);
    let newly_quarantined = !journal.quarantined;
    journal.quarantined = true;
    Ok(inserted || newly_quarantined)
}

/// Monotonically merges a replicated `EnrolledLeafRecord` from another root.
fn merge_enrolled_leaf_record(
    state: &mut RootVaultState,
    incoming: EnrolledLeafRecord,
) -> bool {
    match state.enrolled_leaves.get_mut(&incoming.alias) {
        None => {
            state
                .enrolled_leaves
                .insert(incoming.alias.clone(), incoming);
            true
        }
        Some(existing) => {
            if incoming.grant_epoch > existing.grant_epoch {
                *existing = incoming;
                true
            } else if incoming.grant_epoch == existing.grant_epoch {
                if existing.incarnation_hex != incoming.incarnation_hex
                    || existing.granted_items != incoming.granted_items
                {
                    if !existing.conflicted {
                        existing.conflicted = true;
                        return true;
                    }
                    false
                } else if incoming.conflicted && !existing.conflicted {
                    existing.conflicted = true;
                    true
                } else {
                    false
                }
            } else {
                false
            }
        }
    }
}

/// Merges a received `LeafProjectionPayload` into the leaf's local causal cache:
/// - enforces monotonic `grant_epoch`
/// - `Quarantined` applies BEFORE head deduplication and dominates ordinary descendants until a higher `grant_epoch`
/// - strictly newer causal descendant replaces older state
/// - stale ancestor is ignored (anti-rollback)
/// - incomparable concurrent root deliveries merge into `Conflict` with strictly dominated heads pruned!
pub fn merge_leaf_projection(
    state: &mut LeafVaultState,
    incoming: LeafProjectionPayload,
) -> Result<()> {
    let entry = state.items.get_mut(&incoming.item_id);
    match entry {
        None => {
            state.items.insert(
                incoming.item_id.clone(),
                LeafItemCache {
                    item_id: incoming.item_id,
                    grant_epoch: incoming.grant_epoch,
                    heads: incoming.root_heads,
                    ancestors: incoming.ancestors,
                    status: incoming.status,
                    updated_unix: incoming.projected_unix,
                },
            );
            Ok(())
        }
        Some(existing) => {
            if incoming.grant_epoch < existing.grant_epoch {
                bail!(
                    "leaf anti-rollback: rejected projection for '{}' with grant_epoch {} < {}",
                    incoming.item_id,
                    incoming.grant_epoch,
                    existing.grant_epoch
                );
            }

            // Strictly higher grant_epoch represents an explicit authorized re-enrollment / recovery.
            if incoming.grant_epoch > existing.grant_epoch {
                existing.grant_epoch = incoming.grant_epoch;
                existing.heads = incoming.root_heads;
                existing.ancestors = incoming.ancestors;
                existing.status = incoming.status;
                existing.updated_unix = incoming.projected_unix;
                return Ok(());
            }

            // At equal grant_epoch, Quarantined ALWAYS wins (before head dedup!) and dominates descendants.
            if matches!(incoming.status, LeafItemStatus::Quarantined { .. }) {
                existing.heads.extend(incoming.root_heads);
                existing.ancestors.extend(incoming.ancestors);
                existing.status = incoming.status;
                existing.updated_unix = incoming.projected_unix;
                return Ok(());
            }
            if matches!(existing.status, LeafItemStatus::Quarantined { .. }) {
                existing.ancestors.extend(incoming.ancestors);
                return Ok(());
            }

            if existing.heads == incoming.root_heads {
                // Same heads & epoch: propagate Conflict if incoming noticed a conflict we hadn't.
                if matches!(incoming.status, LeafItemStatus::Conflict { .. })
                    && !matches!(existing.status, LeafItemStatus::Conflict { .. })
                {
                    existing.status = incoming.status;
                    existing.updated_unix = incoming.projected_unix;
                }
                return Ok(());
            }

            let incoming_descends_existing =
                !existing.heads.is_empty() && existing.heads.is_subset(&incoming.ancestors);
            let existing_descends_incoming =
                !incoming.root_heads.is_empty() && incoming.root_heads.is_subset(&existing.ancestors);

            if incoming_descends_existing && !existing_descends_incoming {
                existing.heads = incoming.root_heads;
                existing.ancestors = incoming.ancestors;
                existing.status = incoming.status;
                existing.updated_unix = incoming.projected_unix;
            } else if existing_descends_incoming && !incoming_descends_existing {
                // Stale older projection from a lagging root — ignore!
            } else {
                // Concurrent incomparable deliveries from two roots -> prune dominated heads, mark Conflict!
                let mut merged_ancestors = existing.ancestors.clone();
                merged_ancestors.extend(incoming.ancestors.iter().cloned());

                let mut merged_heads: BTreeSet<String> = BTreeSet::new();
                for h in &existing.heads {
                    // Drop existing head if strictly dominated by incoming ancestry (in incoming.ancestors but not a head).
                    if !(incoming.ancestors.contains(h) && !incoming.root_heads.contains(h)) {
                        merged_heads.insert(h.clone());
                    }
                }
                for h in &incoming.root_heads {
                    if !(existing.ancestors.contains(h) && !existing.heads.contains(h)) {
                        merged_heads.insert(h.clone());
                    }
                }

                existing.heads = merged_heads.clone();
                existing.ancestors = merged_ancestors;
                existing.status = LeafItemStatus::Conflict {
                    conflicting_heads: merged_heads.into_iter().collect(),
                };
                existing.updated_unix = incoming.projected_unix;
            }
            Ok(())
        }
    }
}

fn append_local_root_revision(
    id: &VaultIdentity,
    prk: &[u8; 64],
    state: &mut RootVaultState,
    item_id: &str,
    explicit_parents: Option<Vec<String>>,
    op: RevisionOp,
) -> Result<Revision> {
    let vault_id = hex_decode_fixed::<16>(&id.vault_id_hex)?;
    let rev_id_key = derive_revision_id_key(prk, &vault_id)?;
    let journal = state
        .items
        .entry(item_id.to_string())
        .or_insert_with(|| ItemJournal {
            item_id: item_id.to_string(),
            ..Default::default()
        });

    if journal.quarantined {
        bail!(
            "item '{item_id}' is QUARANTINED due to writer equivocation; refusing automatic write until explicit incident recovery"
        );
    }

    let parents = match explicit_parents {
        Some(p) => p,
        None => {
            if journal.heads.len() > 1 {
                bail!(
                    "item '{item_id}' has {} conflicting heads — refusing silent overwrite; run `hop vault resolve {item_id} --keep <prefix>` first",
                    journal.heads.len()
                );
            }
            journal.heads.iter().cloned().collect()
        }
    };

    let next_counter = journal
        .dots
        .get(&id.installation_id_hex)
        .and_then(|m| m.keys().next_back().copied())
        .unwrap_or(0)
        .checked_add(1)
        .context("writer revision counter overflow")?;

    let body = RevisionBody {
        item_id: item_id.to_string(),
        writer_id: id.installation_id_hex.clone(),
        counter: next_counter,
        parents,
        created_unix: now_unix(),
        op,
    };
    let canonical = Zeroizing::new(serde_json::to_vec(&body)?);
    let rev_id = compute_revision_id(&rev_id_key, &canonical);
    let rev = Revision { rev_id, body };
    let outcome = merge_revision_into_journal(&rev_id_key, journal, rev.clone())?;
    if outcome != MergeOutcome::Applied {
        bail!("failed applying local revision for '{item_id}': {outcome:?}");
    }
    Ok(rev)
}

fn materialize_root_value(
    prk: &[u8; 64],
    rev: &Revision,
) -> Result<(Zeroizing<String>, Option<KeyFormat>, Option<String>)> {
    match &rev.body.op {
        RevisionOp::Delete => bail!("item is deleted (tombstone)"),
        RevisionOp::Set { value_b64, note } => {
            let raw = Zeroizing::new(
                B64_URL
                    .decode(value_b64.as_bytes())
                    .context("corrupted base64url secret in vault")?,
            );
            let s = Zeroizing::new(
                String::from_utf8(raw.to_vec()).context("non-UTF-8 secret in vault")?,
            );
            Ok((s, None, note.clone()))
        }
        RevisionOp::Derive {
            scope,
            target,
            generation,
            format,
            hint,
        } => {
            let bytes = derive_user_subkey(prk, scope, target, *generation)?;
            Ok((format.format_key(&bytes), Some(*format), hint.clone()))
        }
        RevisionOp::RotatePending {
            scope,
            target,
            active_gen,
            format,
            hint,
            ..
        } => {
            let bytes = derive_user_subkey(prk, scope, target, *active_gen)?;
            Ok((format.format_key(&bytes), Some(*format), hint.clone()))
        }
    }
}

fn build_leaf_projection(
    prk: &[u8; 64],
    journal: &ItemJournal,
    grant_epoch: u64,
) -> Result<LeafProjectionPayload> {
    let ancestors = collect_ancestors(journal, &journal.heads);
    let status = if journal.quarantined {
        LeafItemStatus::Quarantined {
            summary: format!(
                "writer equivocation quarantined ({} proof(s))",
                journal.equivocations.len()
            ),
        }
    } else if journal.heads.len() > 1 {
        LeafItemStatus::Conflict {
            conflicting_heads: journal.heads.iter().cloned().collect(),
        }
    } else if let Some(head_id) = journal.heads.iter().next() {
        let rev = journal
            .revisions
            .get(head_id)
            .context("missing head revision in journal")?;
        if matches!(rev.body.op, RevisionOp::Delete) {
            LeafItemStatus::Deleted
        } else {
            let (val, fmt, note) = materialize_root_value(prk, rev)?;
            LeafItemStatus::Active {
                value_b64: B64_URL.encode(val.as_bytes()),
                format: fmt,
                note,
            }
        }
    } else {
        LeafItemStatus::Deleted
    };

    Ok(LeafProjectionPayload {
        item_id: journal.item_id.clone(),
        grant_epoch,
        root_heads: journal.heads.clone(),
        ancestors,
        status,
        projected_unix: now_unix(),
    })
}

/// Calls a peer's fixed `hop vault rpc --peer <self_alias> --role <self_role>` over a fresh,
/// non-multiplexed, strictly host-key-pinned, PQ-KEX SSH session with JSON on stdin (zero shell quoting!).
fn call_peer_vault_rpc(
    cfg: &HopConfig,
    peer_alias: &str,
    self_role: VaultRole,
    req: &VaultRpcRequest,
) -> Result<VaultRpcResponse> {
    let self_lbl = cfg.self_label();
    validate_peer_alias(&self_lbl)?;
    validate_peer_alias(peer_alias)?;

    let dev = cfg
        .devices
        .get(peer_alias)
        .with_context(|| format!("unknown peer '{peer_alias}'"))?;
    if dev.tier != Some(DeviceTier::Inner) {
        bail!("refusing vault SSH RPC to non-inner peer '{peer_alias}'");
    }
    let host = if cfg.vault.require_inner_mesh || cfg.security.require_inner_mesh {
        verify_inner_mesh_active(cfg, peer_alias)?;
        dev.clean_mesh_ip()
            .map(str::to_string)
            .with_context(|| format!("inner peer '{peer_alias}' missing `mesh_ip`"))?
    } else {
        let route = select_route(cfg, peer_alias, true)?;
        route
            .steps
            .last()
            .map(|s| s.host.clone())
            .with_context(|| format!("no reachable direct host for inner peer '{peer_alias}'"))?
    };
    let mut cmd = Command::new("ssh");
    // Hardcoded strict vault transport policy — NEVER downgradeable by per-device settings!
    cmd.args([
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=6",
        "-o",
        "ForwardAgent=no",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ControlMaster=no",
        "-o",
        "ControlPath=none",
        "-o",
        "ControlPersist=no",
        "-o",
        &format!("KexAlgorithms={STRICT_VAULT_PQ_KEX}"),
    ]);
    let mldsa = local_ssh_mldsa44_algorithms();
    if !mldsa.is_empty() {
        let joined = mldsa.join(",");
        cmd.args([
            "-o",
            &format!("PubkeyAcceptedAlgorithms=+{joined}"),
            "-o",
            &format!("HostKeyAlgorithms=+{joined}"),
        ]);
    }
    // Honor optional forced-command vault SSH key first, then device identity_file.
    if let Some(key) = dev
        .vault_ssh_key
        .as_deref()
        .or(dev.identity_file.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        cmd.arg("-i").arg(expand_tilde_path(key));
        cmd.args(["-o", "IdentitiesOnly=yes"]);
    }
    if let Some(port) = dev.port {
        cmd.arg("-p").arg(port.to_string());
    }
    let target = match dev.user.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(u) => format!("{u}@{host}"),
        None => host,
    };
    cmd.arg(&target);
    // Fixed cross-platform RPC argv (no sh -lc, no shell interpolation — works on macOS, Linux, Windows).
    cmd.args([
        "hop",
        "vault",
        "rpc",
        "--peer",
        &self_lbl,
        "--role",
        self_role.as_str(),
    ]);

    let payload = Zeroizing::new(serde_json::to_vec(req)?);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed spawning vault SSH RPC to '{peer_alias}'"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(&payload)
            .with_context(|| format!("failed piping vault RPC request to '{peer_alias}'"))?;
    }
    let out = child
        .wait_with_output()
        .with_context(|| format!("failed waiting for vault SSH RPC on '{peer_alias}'"))?;
    if !out.status.success() || out.stdout.is_empty() {
        let err = String::from_utf8_lossy(&out.stderr);
        let detail = err.trim();
        if detail.is_empty() {
            bail!(
                "vault RPC on '{peer_alias}' returned empty output ({})",
                out.status
            );
        }
        bail!(
            "vault RPC on '{peer_alias}' failed ({}): {detail}",
            out.status
        );
    }
    let resp: VaultRpcResponse = serde_json::from_slice(&out.stdout).with_context(|| {
        let err = String::from_utf8_lossy(&out.stderr);
        if err.trim().is_empty() {
            format!("invalid JSON vault RPC response from '{peer_alias}'")
        } else {
            format!(
                "invalid JSON vault RPC response from '{peer_alias}' (stderr: {})",
                err.trim()
            )
        }
    })?;
    Ok(resp)
}

fn build_root_frontier(state: &RootVaultState) -> RootFrontier {
    let mut known_revs = BTreeMap::new();
    let mut known_equivocations = BTreeMap::new();
    for (item_id, j) in &state.items {
        known_revs.insert(item_id.clone(), j.revisions.keys().cloned().collect());
        if !j.equivocations.is_empty() {
            known_equivocations.insert(item_id.clone(), j.equivocations.keys().cloned().collect());
        }
    }
    let mut enrolled_leaves = BTreeMap::new();
    for (alias, rec) in &state.enrolled_leaves {
        enrolled_leaves.insert(
            alias.clone(),
            (rec.incarnation_hex.clone(), rec.grant_epoch, rec.conflicted),
        );
    }
    RootFrontier {
        vault_id_hex: state.vault_id_hex.clone(),
        policy_epoch: state.policy_epoch,
        known_revs,
        known_equivocations,
        enrolled_leaves,
    }
}

fn seal_root_delta_for_frontier(
    id: &VaultIdentity,
    prk: &[u8; 64],
    state: &RootVaultState,
    remote_frontier: &RootFrontier,
    item_filter: Option<&str>,
) -> Result<RootSyncPayload> {
    let vault_id = hex_decode_fixed::<16>(&id.vault_id_hex)?;
    let sender_id = hex_decode_fixed::<16>(&id.installation_id_hex)?;
    let journal_key = derive_root_journal_key(prk, &vault_id)?;

    let mut revision_frames_b64 = Vec::new();
    let mut equivocation_frames_b64 = Vec::new();
    let mut enrollment_frames_b64 = Vec::new();

    for (item_id, journal) in &state.items {
        if let Some(only) = item_filter
            && item_id != only
        {
            continue;
        }
        let remote_revs = remote_frontier.known_revs.get(item_id);
        for (rid, rev) in &journal.revisions {
            if remote_revs.is_some_and(|s| s.contains(rid)) {
                continue;
            }
            let pt = Zeroizing::new(serde_json::to_vec(rev)?);
            let frame = seal_hopv_frame(
                &journal_key,
                SealMeta {
                    class: FrameClass::RootJournal,
                    vault_id,
                    sender_id,
                    recipient_id: ROOT_GROUP_RECIPIENT,
                    key_id: DEFAULT_KEY_ID,
                    policy_epoch: state.policy_epoch,
                },
                &pt,
            )?;
            revision_frames_b64.push(B64_URL.encode(&frame));
        }
        let remote_eqs = remote_frontier.known_equivocations.get(item_id);
        for (eq_key, rec) in &journal.equivocations {
            if remote_eqs.is_some_and(|s| s.contains(eq_key)) {
                continue;
            }
            let wire = EquivocationWireItem {
                item_id: item_id.clone(),
                record: rec.clone(),
            };
            let pt = Zeroizing::new(serde_json::to_vec(&wire)?);
            let frame = seal_hopv_frame(
                &journal_key,
                SealMeta {
                    class: FrameClass::RootJournal,
                    vault_id,
                    sender_id,
                    recipient_id: ROOT_GROUP_RECIPIENT,
                    key_id: DEFAULT_KEY_ID,
                    policy_epoch: state.policy_epoch,
                },
                &pt,
            )?;
            equivocation_frames_b64.push(B64_URL.encode(&frame));
        }
    }

    for (alias, rec) in &state.enrolled_leaves {
        let dominated = remote_frontier
            .enrolled_leaves
            .get(alias)
            .is_some_and(|(r_inc, r_ep, r_conf)| {
                *r_ep > rec.grant_epoch
                    || (*r_ep == rec.grant_epoch
                        && r_inc == &rec.incarnation_hex
                        && (*r_conf || !rec.conflicted))
            });
        if dominated {
            continue;
        }
        let pt = Zeroizing::new(serde_json::to_vec(rec)?);
        let frame = seal_hopv_frame(
            &journal_key,
            SealMeta {
                class: FrameClass::RootJournal,
                vault_id,
                sender_id,
                recipient_id: ROOT_GROUP_RECIPIENT,
                key_id: DEFAULT_KEY_ID,
                policy_epoch: state.policy_epoch,
            },
            &pt,
        )?;
        enrollment_frames_b64.push(B64_URL.encode(&frame));
    }

    Ok(RootSyncPayload {
        policy_epoch: state.policy_epoch,
        revision_frames_b64,
        equivocation_frames_b64,
        enrollment_frames_b64,
    })
}

struct ApplySyncSummary {
    applied: usize,
    quarantined: usize,
    enrollments_merged: usize,
    missing_parents: Vec<String>,
    touched_items: BTreeSet<String>,
}

/// Applies an incoming `RootSyncPayload` into `state` without ever discarding equivocation proofs
/// when unrelated revisions have missing parents.
fn apply_root_sync_payload(
    id: &VaultIdentity,
    prk: &[u8; 64],
    state: &mut RootVaultState,
    payload: &RootSyncPayload,
) -> Result<ApplySyncSummary> {
    let total_frames = payload.revision_frames_b64.len()
        + payload.equivocation_frames_b64.len()
        + payload.enrollment_frames_b64.len();
    if total_frames > MAX_WIRE_FRAMES {
        bail!("root sync payload frame count {total_frames} exceeds limit {MAX_WIRE_FRAMES}");
    }

    let vault_id = hex_decode_fixed::<16>(&id.vault_id_hex)?;
    let journal_key = derive_root_journal_key(prk, &vault_id)?;
    let rev_id_key = derive_revision_id_key(prk, &vault_id)?;
    let exp = OpenExpectations {
        class: FrameClass::RootJournal,
        vault_id: &vault_id,
        expected_recipient: Some(&ROOT_GROUP_RECIPIENT),
        expected_sender: None,
        expected_key_id: DEFAULT_KEY_ID,
        min_policy_epoch: state.policy_epoch,
    };

    let mut pending_revs = Vec::with_capacity(payload.revision_frames_b64.len());
    for f_b64 in &payload.revision_frames_b64 {
        let frame = decode_wire_frame_b64(f_b64)?;
        let (_hdr, pt) = open_hopv_frame(&journal_key, exp, &frame)?;
        let rev: Revision =
            serde_json::from_slice(&pt).context("corrupted Revision inside RootJournal frame")?;
        pending_revs.push(rev);
    }

    let mut incoming_equivs = Vec::with_capacity(payload.equivocation_frames_b64.len());
    for f_b64 in &payload.equivocation_frames_b64 {
        let frame = decode_wire_frame_b64(f_b64)?;
        let (_hdr, pt) = open_hopv_frame(&journal_key, exp, &frame)?;
        let eq: EquivocationWireItem =
            serde_json::from_slice(&pt).context("corrupted EquivocationWireItem")?;
        incoming_equivs.push(eq);
    }

    let mut incoming_enrolls = Vec::with_capacity(payload.enrollment_frames_b64.len());
    for f_b64 in &payload.enrollment_frames_b64 {
        let frame = decode_wire_frame_b64(f_b64)?;
        let (_hdr, pt) = open_hopv_frame(&journal_key, exp, &frame)?;
        let enr: EnrolledLeafRecord =
            serde_json::from_slice(&pt).context("corrupted EnrolledLeafRecord")?;
        incoming_enrolls.push(enr);
    }

    let mut applied = 0usize;
    let mut quarantined = 0usize;
    let mut touched_items: BTreeSet<String> = BTreeSet::new();

    // First apply replicated equivocation proofs unconditionally.
    for eq in incoming_equivs {
        let journal = state
            .items
            .entry(eq.item_id.clone())
            .or_insert_with(|| ItemJournal {
                item_id: eq.item_id.clone(),
                ..Default::default()
            });
        if merge_equivocation_record(&rev_id_key, journal, &eq.item_id, eq.record)? {
            quarantined += 1;
            touched_items.insert(eq.item_id);
        }
    }

    // Apply replicated leaf enrollment authority records.
    let mut enrollments_merged = 0usize;
    for enr in incoming_enrolls {
        if merge_enrolled_leaf_record(state, enr) {
            enrollments_merged += 1;
        }
    }

    // Topologically settle revisions across multiple passes.
    let mut missing_parents: BTreeSet<String> = BTreeSet::new();
    let mut progress = true;
    while progress && !pending_revs.is_empty() {
        progress = false;
        missing_parents.clear();
        let mut next = Vec::new();
        for rev in pending_revs {
            let item_id = rev.body.item_id.clone();
            let journal = state
                .items
                .entry(item_id.clone())
                .or_insert_with(|| ItemJournal {
                    item_id: item_id.clone(),
                    ..Default::default()
                });
            match merge_revision_into_journal(&rev_id_key, journal, rev.clone())? {
                MergeOutcome::Applied => {
                    applied += 1;
                    touched_items.insert(item_id);
                    progress = true;
                }
                MergeOutcome::AlreadyPresent => {}
                MergeOutcome::EquivocationQuarantined => {
                    quarantined += 1;
                    touched_items.insert(item_id);
                    progress = true;
                }
                MergeOutcome::MissingParent(miss) => {
                    for m in miss {
                        missing_parents.insert(m);
                    }
                    next.push(rev);
                }
            }
        }
        pending_revs = next;
    }

    Ok(ApplySyncSummary {
        applied,
        quarantined,
        enrollments_merged,
        missing_parents: missing_parents.into_iter().collect(),
        touched_items,
    })
}

/// Builds encrypted `LeafProjection` frames for a specific enrolled leaf, strictly intersecting
/// the replicated `enrolled_leaves` grants with the local `devices.toml` `vault_grants`.
fn build_leaf_wire_items_for_peer(
    cfg: &HopConfig,
    id: &VaultIdentity,
    prk: &[u8; 64],
    state: &RootVaultState,
    leaf_alias: &str,
    item_filter: Option<&BTreeSet<String>>,
) -> Result<Vec<LeafWireItem>> {
    let dev = require_peer_role(cfg, leaf_alias, VaultRole::Leaf)?;
    let enr = state.enrolled_leaves.get(leaf_alias).with_context(|| {
        format!(
            "leaf '{leaf_alias}' has no replicated enrollment record (run `hop vault enroll-leaf {leaf_alias}`)"
        )
    })?;
    if enr.conflicted {
        bail!(
            "leaf '{leaf_alias}' enrollment record is conflicted across roots; re-run `hop vault enroll-leaf {leaf_alias}` to advance grant_epoch"
        );
    }

    let local_grants: BTreeSet<String> = dev.vault_grants.iter().cloned().collect();
    let effective_grants: BTreeSet<String> = enr
        .granted_items
        .intersection(&local_grants)
        .cloned()
        .collect();

    let vault_id = hex_decode_fixed::<16>(&id.vault_id_hex)?;
    let sender_id = hex_decode_fixed::<16>(&id.installation_id_hex)?;
    let leaf_inc = hex_decode_fixed::<16>(&enr.incarnation_hex)?;

    let mut out = Vec::new();
    for item_id in effective_grants {
        if let Some(filter) = item_filter
            && !filter.contains(&item_id)
        {
            continue;
        }
        let Some(journal) = state.items.get(&item_id) else {
            continue;
        };
        let leaf_key =
            derive_leaf_grant_key(prk, &vault_id, &leaf_inc, &item_id, enr.grant_epoch)?;
        let proj = build_leaf_projection(prk, journal, enr.grant_epoch)?;
        let pt = Zeroizing::new(serde_json::to_vec(&proj)?);
        let frame = seal_hopv_frame(
            &leaf_key,
            SealMeta {
                class: FrameClass::LeafProjection,
                vault_id,
                sender_id,
                recipient_id: leaf_inc,
                key_id: DEFAULT_KEY_ID,
                policy_epoch: state.policy_epoch,
            },
            &pt,
        )?;
        out.push(LeafWireItem {
            item_id,
            frame_b64: B64_URL.encode(&frame),
        });
    }
    Ok(out)
}

/// Explicit peer-specific leaf projection sender returning a checked receipt (works even when `sync_on_write = false`).
fn push_leaf_projections_to_peer(
    cfg: &HopConfig,
    id: &VaultIdentity,
    prk: &[u8; 64],
    state: &RootVaultState,
    leaf_alias: &str,
    item_filter: Option<&BTreeSet<String>>,
) -> Result<LeafPushReceipt> {
    let items = build_leaf_wire_items_for_peer(cfg, id, prk, state, leaf_alias, item_filter)?;
    if items.is_empty() {
        return Ok(LeafPushReceipt {
            applied: 0,
            items_processed: 0,
        });
    }
    match call_peer_vault_rpc(cfg, leaf_alias, VaultRole::Root, &VaultRpcRequest::PushLeaf { items })? {
        VaultRpcResponse::LeafPushAck { receipt } => Ok(receipt),
        other => bail!("unexpected RPC response from leaf '{leaf_alias}': {other:?}"),
    }
}

/// Event-driven push-on-write fan-out to all awake inner roots & eligible leaves (called AFTER releasing vault lock!).
fn fanout_after_write(
    cfg: &HopConfig,
    id: &VaultIdentity,
    prk: &[u8; 64],
    state: &RootVaultState,
    changed_items: &BTreeSet<String>,
) {
    if !cfg.vault.sync_on_write || changed_items.is_empty() {
        return;
    }
    let self_lbl = cfg.self_label();
    let empty_frontier = RootFrontier::default();

    // Build delta containing all revisions of changed items + enrollments.
    let root_payload_opt = if changed_items.len() == 1
        && let Some(only) = changed_items.iter().next()
    {
        seal_root_delta_for_frontier(id, prk, state, &empty_frontier, Some(only)).ok()
    } else {
        seal_root_delta_for_frontier(id, prk, state, &empty_frontier, None).ok()
    };

    let mut handles = Vec::new();
    for (alias, dev) in &cfg.devices {
        if alias == &self_lbl {
            continue;
        }
        match dev.explicit_vault_role() {
            VaultRole::Root => {
                if let Some(ref payload) = root_payload_opt {
                    let cfg_c = cfg.clone();
                    let peer = alias.clone();
                    let req = VaultRpcRequest::RootPush {
                        payload: payload.clone(),
                    };
                    handles.push(thread::spawn(move || {
                        let res = call_peer_vault_rpc(&cfg_c, &peer, VaultRole::Root, &req).map(|_| ());
                        (peer, "root", res)
                    }));
                }
            }
            VaultRole::Leaf => {
                if let Ok(items) =
                    build_leaf_wire_items_for_peer(cfg, id, prk, state, alias, Some(changed_items))
                    && !items.is_empty()
                {
                    let cfg_c = cfg.clone();
                    let peer = alias.clone();
                    let req = VaultRpcRequest::PushLeaf { items };
                    handles.push(thread::spawn(move || {
                        let res = call_peer_vault_rpc(&cfg_c, &peer, VaultRole::Root, &req).map(|_| ());
                        (peer, "leaf", res)
                    }));
                }
            }
            VaultRole::None => {}
        }
    }

    for h in handles {
        if let Ok((peer, role, res)) = h.join() {
            match res {
                Ok(()) => eprintln!("[hop vault] synced -> {peer} ({role})"),
                Err(err) => eprintln!(
                    "[hop vault] deferred sync -> {peer} ({role}): {err} (peer will catch up on wake via `hop vault pull`)"
                ),
            }
        }
    }
}

/// Propagates changed projections to all enrolled awake leaves after a root receives updates.
fn fanout_leaves_only(
    cfg: &HopConfig,
    id: &VaultIdentity,
    prk: &[u8; 64],
    state: &RootVaultState,
    changed_items: &BTreeSet<String>,
) {
    if !cfg.vault.sync_on_write || changed_items.is_empty() {
        return;
    }
    let self_lbl = cfg.self_label();
    let mut handles = Vec::new();
    for (alias, dev) in &cfg.devices {
        if alias == &self_lbl || dev.explicit_vault_role() != VaultRole::Leaf {
            continue;
        }
        if let Ok(items) =
            build_leaf_wire_items_for_peer(cfg, id, prk, state, alias, Some(changed_items))
            && !items.is_empty()
        {
            let cfg_c = cfg.clone();
            let peer = alias.clone();
            let req = VaultRpcRequest::PushLeaf { items };
            handles.push(thread::spawn(move || {
                let res = call_peer_vault_rpc(&cfg_c, &peer, VaultRole::Root, &req).map(|_| ());
                (peer, res)
            }));
        }
    }
    for h in handles {
        if let Ok((peer, Err(err))) = h.join() {
            eprintln!("[hop vault] deferred leaf push -> {peer}: {err}");
        }
    }
}

fn parse_vmk_32(raw_str: &str) -> Result<Zeroizing<[u8; 32]>> {
    let s = raw_str.trim();
    if s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()) {
        return Ok(Zeroizing::new(hex_decode_fixed::<32>(s)?));
    }
    let decoded = Zeroizing::new(
        B64_URL
            .decode(s.as_bytes())
            .or_else(|_| base64::engine::general_purpose::STANDARD.decode(s.as_bytes()))
            .context("invalid Principia VMK encoding (expected 32-byte base64url, base64, or 64-char hex)")?,
    );
    if decoded.len() != 32 {
        bail!("expected 32-byte VMK, got {} bytes", decoded.len());
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&decoded);
    Ok(out)
}

pub fn cmd_vault_init(
    cfg: &HopConfig,
    from_principia: bool,
    vmk_stdin: bool,
    new_incarnation: bool,
) -> Result<()> {
    let (self_lbl, role) = require_local_vault_role(cfg)?;
    if role != VaultRole::Root {
        bail!("`hop vault init` requires `vault_role = \"root\"` on '{self_lbl}'");
    }

    // Read stdin VMK BEFORE acquiring vault lock.
    let stdin_vmk = if vmk_stdin {
        let raw_bytes = read_stdin_bounded(4096)?;
        let raw_str = Zeroizing::new(
            String::from_utf8(raw_bytes.to_vec()).context("non-UTF-8 VMK on stdin")?,
        );
        Some(parse_vmk_32(&raw_str)?)
    } else {
        None
    };

    let _lock = VaultFileLock::acquire()?;
    ensure_private_dir(&vault_dir()?)?;

    if new_incarnation {
        // Open and verify existing vault under OLD identity + PRK first; preserve vault_id & full history!
        let old_id = load_identity().context(
            "`--new-incarnation` requires an existing initialized root vault on this machine",
        )?;
        if old_id.role != VaultRole::Root {
            bail!("`--new-incarnation` is only supported on root vaults");
        }
        let prk = load_hop_prk(&old_id.vault_id_hex)?;
        let mut state = load_root_state(&old_id, &prk)?;

        let new_inst_hex = hex_encode(&random_bytes::<16>()?);
        let new_id = VaultIdentity {
            schema: "hop.vault.identity/v1".to_string(),
            vault_id_hex: old_id.vault_id_hex.clone(),
            role: VaultRole::Root,
            device_alias: self_lbl,
            installation_id_hex: new_inst_hex.clone(),
            policy_epoch: old_id.policy_epoch,
            created_unix: now_unix(),
        };
        save_identity(&new_id)?;
        commit_root_state(&new_id, &prk, &mut state)?;
        println!(
            "Rotated writer incarnation cleanly (vault_id={}, new installation={}, preserved {} item(s)).",
            new_id.vault_id_hex,
            new_inst_hex,
            state.items.len()
        );
        return Ok(());
    }

    // Verify ALL artifacts before reporting already initialized!
    if identity_path()?.is_file() {
        let existing_id = load_identity()?;
        if existing_id.role != VaultRole::Root {
            bail!(
                "existing vault identity has role '{}', cannot init as root",
                existing_id.role.as_str()
            );
        }
        let prk = load_hop_prk(&existing_id.vault_id_hex)?;
        let state = load_root_state(&existing_id, &prk)?;
        println!(
            "Vault already initialized and verified on '{}' (vault_id={}, installation={}, items={}, backend={}).",
            existing_id.device_alias,
            existing_id.vault_id_hex,
            existing_id.installation_id_hex,
            state.items.len(),
            backend_name()
        );
        return Ok(());
    }

    let vmk_32 = if from_principia {
        let raw = get_secret_utf8(PRINCIPIA_VMK_SERVICE, PRINCIPIA_VMK_ACCOUNT)?
            .with_context(|| {
                format!(
                    "Principia VMK (`{PRINCIPIA_VMK_SERVICE}/{PRINCIPIA_VMK_ACCOUNT}`) not found in {}",
                    backend_name()
                )
            })?;
        parse_vmk_32(&raw)?
    } else if let Some(v) = stdin_vmk {
        v
    } else {
        bail!("specify `--from-principia` (read VMK from local Login Keychain) or `--vmk-stdin`");
    };

    let vault_id_hex = match cfg.vault.vault_id.as_deref().map(str::trim) {
        Some(v) if !v.is_empty() => {
            let _ = hex_decode_fixed::<16>(v)?;
            v.to_string()
        }
        _ => hex_encode(&random_bytes::<16>()?),
    };

    let hop_prk = extract_hop_prk(&vmk_32);
    save_hop_prk(&vault_id_hex, &hop_prk)?;

    let inst_hex = hex_encode(&random_bytes::<16>()?);
    let id = VaultIdentity {
        schema: "hop.vault.identity/v1".to_string(),
        vault_id_hex: vault_id_hex.clone(),
        role: VaultRole::Root,
        device_alias: self_lbl,
        installation_id_hex: inst_hex.clone(),
        policy_epoch: 1,
        created_unix: now_unix(),
    };
    save_identity(&id)?;

    let mut state = RootVaultState {
        schema: "hop.vault.root/v2".to_string(),
        vault_id_hex: vault_id_hex.clone(),
        policy_epoch: 1,
        commit_seq: 0,
        items: BTreeMap::new(),
        enrolled_leaves: BTreeMap::new(),
    };
    commit_root_state(&id, &hop_prk, &mut state)?;

    println!("Initialized hop inner root vault (derived 64-byte hop PRK only — raw Principia VMK stays isolated).");
    println!("  vault_id:     {vault_id_hex}");
    println!("  installation: {inst_hex}");
    println!("  backend:      {}", backend_name());
    println!("Add to `[vault]` in devices.toml on all inner devices:");
    println!("  vault_id = \"{vault_id_hex}\"");
    Ok(())
}

/// Idempotently applies a root enrollment bundle under lock without ever wiping an existing matching journal.
fn apply_root_enrollment_locked(
    cfg: &HopConfig,
    bundle: &RootEnrollBundle,
) -> Result<(VaultIdentity, bool)> {
    let (self_lbl, role) = require_local_vault_role(cfg)?;
    if role != VaultRole::Root {
        bail!("cannot accept root vault bundle on non-root device '{self_lbl}'");
    }
    if bundle.schema != "hop.vault.root-enroll/v1" {
        bail!("unsupported root enrollment bundle schema '{}'", bundle.schema);
    }
    if let Some(ref cfg_vid) = cfg.vault.vault_id
        && cfg_vid.trim() != bundle.vault_id_hex
    {
        bail!(
            "refusing root enrollment: bundle vault_id ({}) != configured `[vault].vault_id` ({})",
            bundle.vault_id_hex,
            cfg_vid.trim()
        );
    }
    let _ = hex_decode_fixed::<16>(&bundle.vault_id_hex)?;
    let incoming_prk = Zeroizing::new(hex_decode_fixed::<64>(&bundle.hop_prk_hex)?);

    ensure_private_dir(&vault_dir()?)?;

    if identity_path()?.is_file() {
        let existing_id = load_identity()?;
        if existing_id.role != VaultRole::Root {
            bail!(
                "refusing root enrollment: existing identity has role '{}'",
                existing_id.role.as_str()
            );
        }
        if existing_id.vault_id_hex != bundle.vault_id_hex {
            bail!(
                "refusing root enrollment: existing vault_id ({}) != incoming ({})",
                existing_id.vault_id_hex,
                bundle.vault_id_hex
            );
        }
        let existing_prk = load_hop_prk(&existing_id.vault_id_hex)?;
        if existing_prk.as_ref() != incoming_prk.as_ref() {
            bail!("refusing root enrollment: incoming hop PRK does not match existing vault PRK");
        }
        // Verify existing store integrity — NEVER wipe!
        let _state = load_root_state(&existing_id, &existing_prk)?;
        return Ok((existing_id, true));
    }

    save_hop_prk(&bundle.vault_id_hex, &incoming_prk)?;
    let inst_hex = hex_encode(&random_bytes::<16>()?);
    let id = VaultIdentity {
        schema: "hop.vault.identity/v1".to_string(),
        vault_id_hex: bundle.vault_id_hex.clone(),
        role: VaultRole::Root,
        device_alias: self_lbl,
        installation_id_hex: inst_hex,
        policy_epoch: bundle.policy_epoch.max(1),
        created_unix: now_unix(),
    };
    save_identity(&id)?;
    let mut state = RootVaultState {
        schema: "hop.vault.root/v2".to_string(),
        vault_id_hex: bundle.vault_id_hex.clone(),
        policy_epoch: id.policy_epoch,
        commit_seq: 0,
        items: BTreeMap::new(),
        enrolled_leaves: BTreeMap::new(),
    };
    commit_root_state(&id, &incoming_prk, &mut state)?;
    Ok((id, false))
}

pub fn cmd_vault_enroll_root(cfg: &HopConfig, peer: &str) -> Result<()> {
    let (self_lbl, _) = require_local_vault_role(cfg)?;
    let _ = require_peer_role(cfg, peer, VaultRole::Root)?;

    let (id, prk, state) = {
        let _lock = VaultFileLock::acquire()?;
        let id = require_configured_identity(cfg, VaultRole::Root)?;
        let prk = load_hop_prk(&id.vault_id_hex)?;
        let state = load_root_state(&id, &prk)?;
        (id, prk, state)
    };

    let bundle = RootEnrollBundle {
        schema: "hop.vault.root-enroll/v1".to_string(),
        vault_id_hex: id.vault_id_hex.clone(),
        policy_epoch: state.policy_epoch,
        hop_prk_hex: hex_encode(prk.as_ref()),
        enrolled_by: self_lbl,
    };

    let (remote_inst, already_init) = match call_peer_vault_rpc(
        cfg,
        peer,
        VaultRole::Root,
        &VaultRpcRequest::AcceptRoot { bundle },
    )? {
        VaultRpcResponse::EnrollAck {
            installation_id_hex,
            already_initialized,
        } => (installation_id_hex, already_initialized),
        other => bail!("unexpected enroll-root response from '{peer}': {other:?}"),
    };

    // Perform full non-recursive bilateral exchange so newly enrolled root gets all revisions + leaf enrollments!
    let (pulled, pushed) = sync_root_peer_once(cfg, peer)?;
    println!(
        "Enrolled root workstation '{peer}' (installation={remote_inst}, already_initialized={already_init}, pulled={pulled}, pushed={pushed})."
    );
    Ok(())
}

pub fn cmd_vault_accept_root_local(cfg: &HopConfig, local_bootstrap: bool) -> Result<()> {
    if !local_bootstrap {
        bail!("direct `accept-root` requires `--local-bootstrap` (remote root enrollment uses authenticated `hop vault rpc`)");
    }
    let raw = read_stdin_bounded(MAX_RPC_STDIN_BYTES)?;
    let bundle: RootEnrollBundle =
        serde_json::from_slice(&raw).context("invalid RootEnrollBundle JSON on stdin")?;
    let _lock = VaultFileLock::acquire()?;
    let (id, already) = apply_root_enrollment_locked(cfg, &bundle)?;
    println!(
        "Accepted local root bootstrap (vault_id={}, installation={}, already_initialized={already}).",
        id.vault_id_hex, id.installation_id_hex
    );
    Ok(())
}

/// Atomically replaces the leaf's complete grant set (including empty set for full revocation!),
/// purges omitted cached items, and advances the external rollback anchor.
fn apply_leaf_enrollment_locked(
    cfg: &HopConfig,
    bundle: &LeafEnrollBundle,
) -> Result<(VaultIdentity, bool)> {
    let (self_lbl, role) = require_local_vault_role(cfg)?;
    if role != VaultRole::Leaf {
        bail!("cannot accept leaf enrollment bundle on non-leaf device '{self_lbl}'");
    }
    if bundle.schema != "hop.vault.leaf-enroll/v1" {
        bail!("unsupported leaf enrollment bundle schema '{}'", bundle.schema);
    }
    if let Some(ref cfg_vid) = cfg.vault.vault_id
        && cfg_vid.trim() != bundle.vault_id_hex
    {
        bail!(
            "refusing leaf enrollment: bundle vault_id ({}) != configured `[vault].vault_id` ({})",
            bundle.vault_id_hex,
            cfg_vid.trim()
        );
    }
    let _ = hex_decode_fixed::<16>(&bundle.vault_id_hex)?;
    let _ = hex_decode_fixed::<16>(&bundle.incarnation_hex)?;
    if bundle.grant_epoch == 0 {
        bail!("invalid leaf grant_epoch 0");
    }
    // Validate grant_keys_hex exactly matches granted_items before mutating anything!
    let key_items: BTreeSet<String> = bundle.grant_keys_hex.keys().cloned().collect();
    if key_items != bundle.granted_items {
        bail!("leaf enrollment bundle grant_keys_hex does not match granted_items");
    }
    for (item_id, key_hex) in &bundle.grant_keys_hex {
        let _ = hex_decode_fixed::<32>(key_hex)
            .with_context(|| format!("invalid 32-byte grant key for '{item_id}'"))?;
    }

    ensure_private_dir(&vault_dir()?)?;
    let local_key = get_or_create_local_cache_key(&bundle.vault_id_hex)?;

    let mut existing_state: Option<LeafVaultState> = None;
    let mut already_init = false;
    if identity_path()?.is_file() {
        let old_id = load_identity()?;
        if old_id.role != VaultRole::Leaf {
            bail!("existing identity on '{self_lbl}' is not a leaf");
        }
        if old_id.vault_id_hex != bundle.vault_id_hex {
            bail!(
                "refusing leaf re-enrollment for mismatched vault_id ({} != {})",
                old_id.vault_id_hex,
                bundle.vault_id_hex
            );
        }
        if let Some(anchor) = load_leaf_anchor(&old_id.vault_id_hex)?
            && bundle.grant_epoch < anchor.grant_epoch
        {
            bail!(
                "refusing leaf enrollment rollback: incoming grant_epoch {} < floor {}",
                bundle.grant_epoch,
                anchor.grant_epoch
            );
        }
        if let Ok((st, _old_grants)) = load_leaf_state_and_grants(&old_id) {
            existing_state = Some(st);
            already_init = true;
        }
    }

    let id = VaultIdentity {
        schema: "hop.vault.identity/v1".to_string(),
        vault_id_hex: bundle.vault_id_hex.clone(),
        role: VaultRole::Leaf,
        device_alias: self_lbl,
        installation_id_hex: bundle.incarnation_hex.clone(),
        policy_epoch: bundle.grant_epoch,
        created_unix: now_unix(),
    };

    let grants = LeafGrantTable {
        schema: "hop.vault.leaf-grants/v1".to_string(),
        vault_id_hex: bundle.vault_id_hex.clone(),
        incarnation_hex: bundle.incarnation_hex.clone(),
        grant_epoch: bundle.grant_epoch,
        granted_items: bundle.granted_items.clone(),
        grant_keys_hex: bundle.grant_keys_hex.clone(),
    };

    // Preserve still-granted cached items (so anti-rollback / conflicts survive); PURGE revoked items!
    let mut state = existing_state.unwrap_or(LeafVaultState {
        schema: "hop.vault.leaf/v2".to_string(),
        vault_id_hex: bundle.vault_id_hex.clone(),
        grant_epoch: bundle.grant_epoch,
        cache_seq: 0,
        items: BTreeMap::new(),
    });
    state
        .items
        .retain(|item_id, _| bundle.granted_items.contains(item_id));
    state.grant_epoch = bundle.grant_epoch;

    save_identity(&id)?;
    commit_leaf_state(&id, &local_key, &grants, &mut state)?;
    Ok((id, already_init))
}

pub fn cmd_vault_enroll_leaf(cfg: &HopConfig, peer: &str) -> Result<()> {
    let (self_lbl, _) = require_local_vault_role(cfg)?;
    let leaf_dev = require_peer_role(cfg, peer, VaultRole::Leaf)?;
    let granted_items: BTreeSet<String> = leaf_dev.vault_grants.iter().cloned().collect();

    // Stage enrollment record durably on root FIRST (preserving existing incarnation on re-enroll!).
    let (id, prk, state, bundle, inc_hex, next_epoch) = {
        let _lock = VaultFileLock::acquire()?;
        let id = require_configured_identity(cfg, VaultRole::Root)?;
        let prk = load_hop_prk(&id.vault_id_hex)?;
        let mut state = load_root_state(&id, &prk)?;
        let vault_id = hex_decode_fixed::<16>(&id.vault_id_hex)?;

        let (inc_hex, next_epoch) = match state.enrolled_leaves.get(peer) {
            Some(prev) => (prev.incarnation_hex.clone(), prev.grant_epoch + 1),
            None => (hex_encode(&random_bytes::<16>()?), 1),
        };
        let leaf_inc = hex_decode_fixed::<16>(&inc_hex)?;

        let mut grant_keys_hex = BTreeMap::new();
        for item_id in &granted_items {
            let key = derive_leaf_grant_key(&prk, &vault_id, &leaf_inc, item_id, next_epoch)?;
            grant_keys_hex.insert(item_id.clone(), hex_encode(key.as_ref()));
        }

        state.enrolled_leaves.insert(
            peer.to_string(),
            EnrolledLeafRecord {
                alias: peer.to_string(),
                incarnation_hex: inc_hex.clone(),
                grant_epoch: next_epoch,
                granted_items: granted_items.clone(),
                updated_unix: now_unix(),
                conflicted: false,
            },
        );
        commit_root_state(&id, &prk, &mut state)?;

        let bundle = LeafEnrollBundle {
            schema: "hop.vault.leaf-enroll/v1".to_string(),
            vault_id_hex: id.vault_id_hex.clone(),
            incarnation_hex: inc_hex.clone(),
            grant_epoch: next_epoch,
            granted_items: granted_items.clone(),
            grant_keys_hex,
            enrolled_by: self_lbl,
        };
        (id, prk, state, bundle, inc_hex, next_epoch)
    };

    match call_peer_vault_rpc(
        cfg,
        peer,
        VaultRole::Root,
        &VaultRpcRequest::AcceptLeaf { bundle },
    )? {
        VaultRpcResponse::EnrollAck { .. } => {}
        other => bail!("unexpected enroll-leaf response from '{peer}': {other:?}"),
    }

    // Deliver current projections for all granted items immediately (even if sync_on_write=false).
    let leaf_receipt = push_leaf_projections_to_peer(cfg, &id, &prk, &state, peer, None)?;

    // Immediately replicate updated leaf enrollment authority to all other awake roots!
    let empty_frontier = RootFrontier::default();
    if let Ok(enr_payload) = seal_root_delta_for_frontier(
        &id,
        &prk,
        &state,
        &RootFrontier {
            known_revs: state
                .items
                .iter()
                .map(|(k, j)| (k.clone(), j.revisions.keys().cloned().collect()))
                .collect(),
            known_equivocations: state
                .items
                .iter()
                .map(|(k, j)| (k.clone(), j.equivocations.keys().cloned().collect()))
                .collect(),
            ..empty_frontier
        },
        None,
    ) {
        let self_alias = cfg.self_label();
        for (alias, dev) in &cfg.devices {
            if alias != &self_alias && dev.explicit_vault_role() == VaultRole::Root {
                let _ = call_peer_vault_rpc(
                    cfg,
                    alias,
                    VaultRole::Root,
                    &VaultRpcRequest::RootPush {
                        payload: enr_payload.clone(),
                    },
                );
            }
        }
    }

    println!(
        "Enrolled read-only leaf '{peer}' (incarnation={inc_hex}, grant_epoch={next_epoch}, grants={}, pushed_projections={}).",
        granted_items.len(),
        leaf_receipt.applied
    );
    println!(
        "Recommended forced-command entry in root `~/.ssh/authorized_keys` for leaf pull-only key:"
    );
    println!(
        "  command=\"hop vault rpc --peer {peer} --role leaf\",restrict <leaf-vault-ssh-pubkey>"
    );
    Ok(())
}

pub fn cmd_vault_accept_leaf_local(cfg: &HopConfig, local_bootstrap: bool) -> Result<()> {
    if !local_bootstrap {
        bail!("direct `accept-leaf` requires `--local-bootstrap` (remote leaf enrollment uses authenticated `hop vault rpc`)");
    }
    let raw = read_stdin_bounded(MAX_RPC_STDIN_BYTES)?;
    let bundle: LeafEnrollBundle =
        serde_json::from_slice(&raw).context("invalid LeafEnrollBundle JSON on stdin")?;
    let _lock = VaultFileLock::acquire()?;
    let (id, already) = apply_leaf_enrollment_locked(cfg, &bundle)?;
    println!(
        "Accepted local leaf bootstrap (vault_id={}, incarnation={}, grant_epoch={}, already_initialized={already}).",
        id.vault_id_hex, id.installation_id_hex, id.policy_epoch
    );
    Ok(())
}

pub struct DeriveArgs<'a> {
    pub scope: &'a str,
    pub target: &'a str,
    pub generation: u64,
    pub format_str: &'a str,
    pub hint: Option<&'a str>,
    pub save_keychain: bool,
    pub print_secret: bool,
}

pub fn cmd_vault_derive(cfg: &HopConfig, args: DeriveArgs<'_>) -> Result<()> {
    let DeriveArgs {
        scope,
        target,
        generation,
        format_str,
        hint,
        save_keychain,
        print_secret,
    } = args;

    let scope = validate_derivation_ident(scope, "scope")?;
    let target = validate_derivation_ident(target, "target")?;
    let format = KeyFormat::parse(format_str)?;
    let item_id = format!("{scope}:{target}");

    let (id, prk, state, formatted, mutated) = {
        let _lock = VaultFileLock::acquire()?;
        let id = require_configured_identity(cfg, VaultRole::Root)?;
        let prk = load_hop_prk(&id.vault_id_hex)?;
        let mut state = load_root_state(&id, &prk)?;

        // Check quarantine & existing state BEFORE deriving, printing, or writing Keychain!
        let mut need_register = true;
        if let Some(j) = state.items.get(&item_id) {
            if j.quarantined {
                bail!("item '{item_id}' is QUARANTINED due to writer equivocation; refusing derive/print");
            }
            if j.heads.len() > 1 {
                bail!(
                    "item '{item_id}' has {} conflicting heads; run `hop vault resolve {item_id} --keep <prefix>` first",
                    j.heads.len()
                );
            }
            if let Some(h) = j.heads.iter().next()
                && let Some(r) = j.revisions.get(h)
            {
                match &r.body.op {
                    RevisionOp::Derive {
                        scope: s,
                        target: t,
                        generation: g,
                        format: f,
                        ..
                    } => {
                        if s == scope && t == target && *g == generation && *f == format {
                            need_register = false;
                        } else {
                            bail!(
                                "derived item '{item_id}' is already active at gen={g} (format={}); refusing to silently overwrite/downgrade with gen={generation} (use `hop vault rotate {scope} {target}` for staged rotation)",
                                f.as_str()
                            );
                        }
                    }
                    RevisionOp::RotatePending {
                        active_gen,
                        pending_gen,
                        ..
                    } => {
                        bail!(
                            "derived item '{item_id}' has a pending staged rotation (active=gen-{active_gen} -> pending=gen-{pending_gen}); finish with `hop vault rotate {scope} {target} --confirm`"
                        );
                    }
                    RevisionOp::Set { .. } => {
                        bail!(
                            "item '{item_id}' is already registered as a raw secret (not a derived key)"
                        );
                    }
                    RevisionOp::Delete => {
                        // Tombstoned item may be re-derived cleanly.
                    }
                }
            }
        }

        let derived_bytes = derive_user_subkey(&prk, scope, target, generation)?;
        let formatted = format.format_key(&derived_bytes);

        if need_register {
            append_local_root_revision(
                &id,
                &prk,
                &mut state,
                &item_id,
                None,
                RevisionOp::Derive {
                    scope: scope.to_string(),
                    target: target.to_string(),
                    generation,
                    format,
                    hint: hint.map(str::to_string),
                },
            )?;
            commit_root_state(&id, &prk, &mut state)?;
        } else if !registry_default_path()?.is_file() {
            // Repair missing default registry on idempotent read.
            export_registry_internal(&id, &prk, &state, &registry_default_path()?, true)?;
        }

        if save_keychain {
            let kc_service = format!("hop-derived:{item_id}");
            set_secret_utf8(&kc_service, &format!("gen-{generation}"), &formatted)?;
            eprintln!(
                "[hop vault] saved derived credential to {} ({kc_service}/gen-{generation})",
                backend_name()
            );
        }

        (id, prk, state, formatted, need_register)
    };

    if mutated {
        let mut changed = BTreeSet::new();
        changed.insert(item_id.clone());
        fanout_after_write(cfg, &id, &prk, &state, &changed);
    }

    if print_secret {
        println!("{}", formatted.as_str());
    } else {
        println!(
            "Derived '{item_id}' (gen={generation}, format={}) — registered in causal vault & authenticated registry (pass `--print` to emit secret).",
            format.as_str()
        );
    }
    Ok(())
}

pub fn cmd_vault_rotate(
    cfg: &HopConfig,
    scope: &str,
    target: &str,
    confirm: bool,
    print_secret: bool,
) -> Result<()> {
    let scope = validate_derivation_ident(scope, "scope")?;
    let target = validate_derivation_ident(target, "target")?;
    let item_id = format!("{scope}:{target}");

    let (id, prk, state, output_msg, printed_secret, mutated) = {
        let _lock = VaultFileLock::acquire()?;
        let id = require_configured_identity(cfg, VaultRole::Root)?;
        let prk = load_hop_prk(&id.vault_id_hex)?;
        let mut state = load_root_state(&id, &prk)?;
        let journal = state
            .items
            .get(&item_id)
            .with_context(|| format!("derived item '{item_id}' not found in vault"))?;
        if journal.quarantined {
            bail!("item '{item_id}' is QUARANTINED due to writer equivocation; refusing rotate/print");
        }
        if journal.heads.len() != 1 {
            bail!("cannot rotate '{item_id}' while in conflict or empty state");
        }
        let head = journal
            .revisions
            .get(journal.heads.iter().next().unwrap())
            .context("missing head")?
            .clone();

        if confirm {
            let RevisionOp::RotatePending {
                pending_gen,
                format,
                hint,
                ..
            } = head.body.op
            else {
                bail!(
                    "item '{item_id}' has no pending rotation to confirm (run `hop vault rotate {scope} {target}` first)"
                );
            };
            append_local_root_revision(
                &id,
                &prk,
                &mut state,
                &item_id,
                None,
                RevisionOp::Derive {
                    scope: scope.to_string(),
                    target: target.to_string(),
                    generation: pending_gen,
                    format,
                    hint,
                },
            )?;
            commit_root_state(&id, &prk, &mut state)?;
            (
                id,
                prk,
                state,
                format!("Activated generation gen={pending_gen} for '{item_id}'."),
                None,
                true,
            )
        } else {
            match head.body.op {
                RevisionOp::Derive {
                    generation,
                    format,
                    hint,
                    ..
                } => {
                    let pending_gen = generation
                        .checked_add(1)
                        .context("generation counter overflow")?;
                    let bytes = derive_user_subkey(&prk, scope, target, pending_gen)?;
                    let formatted = format.format_key(&bytes);
                    append_local_root_revision(
                        &id,
                        &prk,
                        &mut state,
                        &item_id,
                        None,
                        RevisionOp::RotatePending {
                            scope: scope.to_string(),
                            target: target.to_string(),
                            active_gen: generation,
                            pending_gen,
                            format,
                            hint,
                        },
                    )?;
                    commit_root_state(&id, &prk, &mut state)?;
                    let msg = format!(
                        "[hop vault] staged rotation for '{item_id}': active=gen-{generation} -> pending=gen-{pending_gen}. Install on disk/ZFS, verify unlock, then run `hop vault rotate {scope} {target} --confirm`."
                    );
                    (id, prk, state, msg, Some(formatted), true)
                }
                RevisionOp::RotatePending {
                    active_gen,
                    pending_gen,
                    format,
                    ..
                } => {
                    let bytes = derive_user_subkey(&prk, scope, target, pending_gen)?;
                    let formatted = format.format_key(&bytes);
                    let msg = format!(
                        "[hop vault] rotation already pending for '{item_id}': active=gen-{active_gen}, pending=gen-{pending_gen} (run with `--confirm` after installing & verifying consumer unlock)"
                    );
                    (id, prk, state, msg, Some(formatted), false)
                }
                _ => bail!("item '{item_id}' is not a derived key"),
            }
        }
    };

    if mutated {
        let mut changed = BTreeSet::new();
        changed.insert(item_id);
        fanout_after_write(cfg, &id, &prk, &state, &changed);
    }

    if let Some(secret) = printed_secret {
        eprintln!("{output_msg}");
        if print_secret {
            println!("{}", secret.as_str());
        }
    } else {
        println!("{output_msg}");
    }
    Ok(())
}

pub fn cmd_vault_set(cfg: &HopConfig, item_id: &str, note: Option<&str>) -> Result<()> {
    let item_id = item_id.trim();
    if item_id.is_empty() || item_id.len() > 128 {
        bail!("invalid vault item name '{item_id}'");
    }

    // Read stdin secret into a Zeroizing buffer BEFORE acquiring vault lock.
    let mut raw = read_stdin_bounded(MAX_SECRET_STDIN_BYTES)?;
    while matches!(raw.last(), Some(b'\n' | b'\r')) {
        raw.pop();
    }
    if raw.is_empty() {
        bail!("refusing to store empty secret (pipe the secret value on stdin)");
    }
    let value_b64 = Zeroizing::new(B64_URL.encode(&*raw));

    let (id, prk, state, rev_id) = {
        let _lock = VaultFileLock::acquire()?;
        let id = require_configured_identity(cfg, VaultRole::Root)?;
        let prk = load_hop_prk(&id.vault_id_hex)?;
        let mut state = load_root_state(&id, &prk)?;
        let rev = append_local_root_revision(
            &id,
            &prk,
            &mut state,
            item_id,
            None,
            RevisionOp::Set {
                value_b64: value_b64.to_string(),
                note: note.map(str::to_string),
            },
        )?;
        commit_root_state(&id, &prk, &mut state)?;
        (id, prk, state, rev.rev_id)
    };

    let mut changed = BTreeSet::new();
    changed.insert(item_id.to_string());
    fanout_after_write(cfg, &id, &prk, &state, &changed);
    println!("Stored '{item_id}' (rev={}).", &rev_id[..12]);
    Ok(())
}

pub fn cmd_vault_rm(cfg: &HopConfig, item_id: &str) -> Result<()> {
    let item_id = item_id.trim();
    let (id, prk, state, rev_id) = {
        let _lock = VaultFileLock::acquire()?;
        let id = require_configured_identity(cfg, VaultRole::Root)?;
        let prk = load_hop_prk(&id.vault_id_hex)?;
        let mut state = load_root_state(&id, &prk)?;
        if !state.items.contains_key(item_id) {
            bail!("vault item '{item_id}' not found");
        }
        let rev = append_local_root_revision(
            &id,
            &prk,
            &mut state,
            item_id,
            None,
            RevisionOp::Delete,
        )?;
        commit_root_state(&id, &prk, &mut state)?;
        (id, prk, state, rev.rev_id)
    };

    let mut changed = BTreeSet::new();
    changed.insert(item_id.to_string());
    fanout_after_write(cfg, &id, &prk, &state, &changed);
    println!("Tombstoned '{item_id}' (rev={}).", &rev_id[..12]);
    Ok(())
}

pub fn cmd_vault_resolve(cfg: &HopConfig, item_id: &str, keep_prefix: &str) -> Result<()> {
    let (id, prk, state, rev_id) = {
        let _lock = VaultFileLock::acquire()?;
        let id = require_configured_identity(cfg, VaultRole::Root)?;
        let prk = load_hop_prk(&id.vault_id_hex)?;
        let mut state = load_root_state(&id, &prk)?;
        let journal = state
            .items
            .get(item_id)
            .with_context(|| format!("vault item '{item_id}' not found"))?;
        if journal.quarantined {
            bail!("item '{item_id}' is QUARANTINED due to writer equivocation; refusing resolve");
        }
        if journal.heads.len() <= 1 {
            bail!("vault item '{item_id}' is not in conflict");
        }

        let matches: Vec<String> = journal
            .heads
            .iter()
            .filter(|h| h.starts_with(keep_prefix))
            .cloned()
            .collect();
        if matches.len() != 1 {
            let list = journal
                .heads
                .iter()
                .map(|h| &h[..12])
                .collect::<Vec<_>>()
                .join(", ");
            bail!(
                "ambiguous or unknown head prefix '{keep_prefix}' for '{item_id}' (conflicting heads: {list})"
            );
        }
        let chosen_id = &matches[0];
        let chosen_op = journal
            .revisions
            .get(chosen_id)
            .context("missing chosen head")?
            .body
            .op
            .clone();
        let all_heads: Vec<String> = journal.heads.iter().cloned().collect();
        let rev = append_local_root_revision(
            &id,
            &prk,
            &mut state,
            item_id,
            Some(all_heads),
            chosen_op,
        )?;
        commit_root_state(&id, &prk, &mut state)?;
        (id, prk, state, rev.rev_id)
    };

    let mut changed = BTreeSet::new();
    changed.insert(item_id.to_string());
    fanout_after_write(cfg, &id, &prk, &state, &changed);
    println!("Resolved conflict on '{item_id}' -> new causal head {}.", &rev_id[..12]);
    Ok(())
}

pub fn cmd_vault_get(cfg: &HopConfig, item_id: &str) -> Result<()> {
    let (_self_lbl, role) = require_local_vault_role(cfg)?;
    let _lock = VaultFileLock::acquire()?;
    let id = require_configured_identity(cfg, role)?;

    match role {
        VaultRole::Root => {
            let prk = load_hop_prk(&id.vault_id_hex)?;
            let state = load_root_state(&id, &prk)?;
            let journal = state
                .items
                .get(item_id)
                .with_context(|| format!("vault item '{item_id}' not found"))?;
            if journal.quarantined {
                bail!("REFUSED: item '{item_id}' is QUARANTINED (writer equivocation detected)");
            }
            if journal.heads.len() > 1 {
                let heads = journal
                    .heads
                    .iter()
                    .map(|h| &h[..12])
                    .collect::<Vec<_>>()
                    .join(", ");
                bail!(
                    "CONFLICT on '{item_id}' ({} concurrent heads: {heads}); run `hop vault resolve {item_id} --keep <prefix>`",
                    journal.heads.len()
                );
            }
            let head_id = journal
                .heads
                .iter()
                .next()
                .with_context(|| format!("vault item '{item_id}' has no active revision"))?;
            let rev = journal.revisions.get(head_id).context("missing head")?;
            let (val, _, _) = materialize_root_value(&prk, rev)?;
            println!("{}", val.as_str());
            Ok(())
        }
        VaultRole::Leaf => {
            let (state, grants) = load_leaf_state_and_grants(&id)?;
            if !grants.granted_items.contains(item_id) {
                bail!(
                    "REFUSED: item '{item_id}' is not currently granted to this leaf (grant_epoch={})",
                    grants.grant_epoch
                );
            }
            let entry = state
                .items
                .get(item_id)
                .with_context(|| format!("item '{item_id}' has not been delivered to this leaf yet"))?;
            if entry.grant_epoch < grants.grant_epoch {
                bail!(
                    "REFUSED: cached projection for '{item_id}' is from obsolete grant_epoch {} < {}",
                    entry.grant_epoch,
                    grants.grant_epoch
                );
            }
            match &entry.status {
                LeafItemStatus::Active { value_b64, .. } => {
                    let raw = Zeroizing::new(
                        B64_URL
                            .decode(value_b64.as_bytes())
                            .context("corrupted leaf secret")?,
                    );
                    let s = Zeroizing::new(
                        String::from_utf8(raw.to_vec()).context("non-UTF-8 leaf secret")?,
                    );
                    println!("{}", s.as_str());
                    Ok(())
                }
                LeafItemStatus::Deleted => bail!("item '{item_id}' is deleted (tombstone)"),
                LeafItemStatus::Conflict { conflicting_heads } => {
                    let short = conflicting_heads
                        .iter()
                        .map(|h| &h[..12.min(h.len())])
                        .collect::<Vec<_>>()
                        .join(", ");
                    bail!(
                        "CONFLICT on leaf item '{item_id}' (concurrent heads: {short}); resolve on a root workstation (`hop vault resolve`)"
                    );
                }
                LeafItemStatus::Quarantined { summary } => {
                    bail!("REFUSED: leaf item '{item_id}' is QUARANTINED ({summary})");
                }
            }
        }
        VaultRole::None => bail!("vault disabled on this host"),
    }
}

/// Applies incoming leaf wire items inside a locked leaf transaction, enforcing active grant table.
fn apply_leaf_wire_items_locked(
    cfg: &HopConfig,
    items: &[LeafWireItem],
) -> Result<LeafPushReceipt> {
    if items.len() > MAX_WIRE_FRAMES {
        bail!("leaf push batch size {} exceeds limit {MAX_WIRE_FRAMES}", items.len());
    }
    let id = require_configured_identity(cfg, VaultRole::Leaf)?;
    let vault_id = hex_decode_fixed::<16>(&id.vault_id_hex)?;
    let leaf_inc = hex_decode_fixed::<16>(&id.installation_id_hex)?;
    let local_key = load_local_cache_key(&id.vault_id_hex)?;
    let (mut state, grants) = load_leaf_state_and_grants(&id)?;

    let mut applied = 0usize;
    for wire in items {
        if !grants.granted_items.contains(&wire.item_id) {
            bail!(
                "refusing ungranted item '{}' on leaf (grant_epoch={})",
                wire.item_id,
                grants.grant_epoch
            );
        }
        let key_hex = grants
            .grant_keys_hex
            .get(&wire.item_id)
            .with_context(|| format!("missing grant key for '{}'", wire.item_id))?;
        let leaf_key = Zeroizing::new(hex_decode_fixed::<32>(key_hex)?);
        let frame = decode_wire_frame_b64(&wire.frame_b64)?;
        let (_hdr, pt) = open_hopv_frame(
            &leaf_key,
            OpenExpectations {
                class: FrameClass::LeafProjection,
                vault_id: &vault_id,
                expected_recipient: Some(&leaf_inc),
                expected_sender: None,
                expected_key_id: DEFAULT_KEY_ID,
                min_policy_epoch: 1,
            },
            &frame,
        )?;
        let proj: LeafProjectionPayload =
            serde_json::from_slice(&pt).context("corrupted LeafProjectionPayload")?;
        if proj.item_id != wire.item_id {
            bail!(
                "leaf projection item_id mismatch: header='{}', payload='{}'",
                wire.item_id,
                proj.item_id
            );
        }
        if proj.grant_epoch < grants.grant_epoch {
            bail!(
                "leaf anti-rollback: projection grant_epoch {} < active floor {}",
                proj.grant_epoch,
                grants.grant_epoch
            );
        }
        merge_leaf_projection(&mut state, proj)?;
        applied += 1;
    }

    if applied > 0 {
        commit_leaf_state(&id, &local_key, &grants, &mut state)?;
    }
    Ok(LeafPushReceipt {
        applied,
        items_processed: items.len(),
    })
}

/// Fixed authenticated RPC entrypoint (`hop vault rpc --peer <alias> --role <root|leaf>`).
/// Designed for OpenSSH forced-command keys (`command="hop vault rpc --peer mini --role leaf",restrict`).
pub fn cmd_vault_rpc(cfg: &HopConfig, caller_peer: &str, caller_role_str: &str) -> Result<()> {
    enforce_incoming_mesh_policy(cfg)?;
    let caller_peer = validate_peer_alias(caller_peer)?;
    let caller_role = match caller_role_str.trim().to_ascii_lowercase().as_str() {
        "root" => VaultRole::Root,
        "leaf" => VaultRole::Leaf,
        other => bail!("invalid RPC caller role '{other}' (expected 'root' or 'leaf')"),
    };
    let _ = require_peer_role(cfg, caller_peer, caller_role)?;

    // Read full bounded RPC JSON BEFORE acquiring any vault lock!
    let raw = read_stdin_bounded(MAX_RPC_STDIN_BYTES)?;
    let req: VaultRpcRequest =
        serde_json::from_slice(&raw).context("invalid VaultRpcRequest JSON on stdin")?;

    // Strict least-privilege dispatch: a Leaf credential can ONLY pull its own enrolled projections!
    if caller_role == VaultRole::Leaf {
        return match req {
            VaultRpcRequest::PullLeaf => {
                let items = {
                    let _lock = VaultFileLock::acquire()?;
                    let id = require_configured_identity(cfg, VaultRole::Root)?;
                    let prk = load_hop_prk(&id.vault_id_hex)?;
                    let state = load_root_state(&id, &prk)?;
                    build_leaf_wire_items_for_peer(cfg, &id, &prk, &state, caller_peer, None)?
                };
                let resp = VaultRpcResponse::LeafPullData { items };
                println!("{}", serde_json::to_string(&resp)?);
                Ok(())
            }
            _ => bail!(
                "PRIVILEGE DENIED: leaf peer '{caller_peer}' is strictly restricted to `pull-leaf` projections"
            ),
        };
    }

    // Authenticated Root caller operations:
    match req {
        VaultRpcRequest::RootPull { frontier } => {
            let (payload, local_frontier) = {
                let _lock = VaultFileLock::acquire()?;
                let id = require_configured_identity(cfg, VaultRole::Root)?;
                let prk = load_hop_prk(&id.vault_id_hex)?;
                let state = load_root_state(&id, &prk)?;
                if !frontier.vault_id_hex.is_empty() && frontier.vault_id_hex != id.vault_id_hex {
                    bail!("vault_id mismatch during root-pull");
                }
                let delta = seal_root_delta_for_frontier(&id, &prk, &state, &frontier, None)?;
                let lf = build_root_frontier(&state);
                (delta, lf)
            };
            let resp = VaultRpcResponse::RootPullData {
                payload,
                frontier: local_frontier,
            };
            println!("{}", serde_json::to_string(&resp)?);
            Ok(())
        }
        VaultRpcRequest::RootPush { payload } => {
            let (receipt, post_leaf_fanout) = {
                let _lock = VaultFileLock::acquire()?;
                let id = require_configured_identity(cfg, VaultRole::Root)?;
                let prk = load_hop_prk(&id.vault_id_hex)?;
                let mut state = load_root_state(&id, &prk)?;
                let summary = apply_root_sync_payload(&id, &prk, &mut state, &payload)?;
                let changed = summary.applied > 0
                    || summary.quarantined > 0
                    || summary.enrollments_merged > 0;
                if changed {
                    commit_root_state(&id, &prk, &mut state)?;
                }
                let receipt = RootReceiveReceipt {
                    applied: summary.applied,
                    quarantined: summary.quarantined,
                    enrollments_merged: summary.enrollments_merged,
                    missing_parents: summary.missing_parents,
                    changed,
                    frontier: build_root_frontier(&state),
                };
                let fanout =
                    (!summary.touched_items.is_empty()).then_some((id, prk, state, summary.touched_items));
                (receipt, fanout)
            };
            // Propagate merged root updates to enrolled awake leaves AFTER releasing lock!
            if let Some((id, prk, state, touched)) = post_leaf_fanout {
                fanout_leaves_only(cfg, &id, &prk, &state, &touched);
            }
            let resp = VaultRpcResponse::RootPushAck { receipt };
            println!("{}", serde_json::to_string(&resp)?);
            Ok(())
        }
        VaultRpcRequest::PushLeaf { items } => {
            let receipt = {
                let _lock = VaultFileLock::acquire()?;
                apply_leaf_wire_items_locked(cfg, &items)?
            };
            let resp = VaultRpcResponse::LeafPushAck { receipt };
            println!("{}", serde_json::to_string(&resp)?);
            Ok(())
        }
        VaultRpcRequest::AcceptRoot { bundle } => {
            let (id, already) = {
                let _lock = VaultFileLock::acquire()?;
                apply_root_enrollment_locked(cfg, &bundle)?
            };
            let resp = VaultRpcResponse::EnrollAck {
                installation_id_hex: id.installation_id_hex,
                already_initialized: already,
            };
            println!("{}", serde_json::to_string(&resp)?);
            Ok(())
        }
        VaultRpcRequest::AcceptLeaf { bundle } => {
            let (id, already) = {
                let _lock = VaultFileLock::acquire()?;
                apply_leaf_enrollment_locked(cfg, &bundle)?
            };
            let resp = VaultRpcResponse::EnrollAck {
                installation_id_hex: id.installation_id_hex,
                already_initialized: already,
            };
            println!("{}", serde_json::to_string(&resp)?);
            Ok(())
        }
        VaultRpcRequest::PullLeaf => {
            bail!("root caller '{caller_peer}' cannot invoke `pull-leaf`; use `root-pull`");
        }
    }
}

/// Non-recursive, caller-driven bilateral root exchange (Pull -> Merge -> Push, bounded to 1 round).
/// Returns `(pulled_changes, pushed_changes)` and fails cleanly if unresolved parents make zero progress.
fn sync_root_peer_once(cfg: &HopConfig, peer: &str) -> Result<(usize, usize)> {
    let _ = require_peer_role(cfg, peer, VaultRole::Root)?;

    // Step 1: Snapshot local frontier under lock, then pull missing delta from peer.
    let local_frontier = {
        let _lock = VaultFileLock::acquire()?;
        let id = require_configured_identity(cfg, VaultRole::Root)?;
        let prk = load_hop_prk(&id.vault_id_hex)?;
        let state = load_root_state(&id, &prk)?;
        build_root_frontier(&state)
    };

    let (pull_payload, remote_frontier) = match call_peer_vault_rpc(
        cfg,
        peer,
        VaultRole::Root,
        &VaultRpcRequest::RootPull {
            frontier: local_frontier,
        },
    )? {
        VaultRpcResponse::RootPullData { payload, frontier } => (payload, frontier),
        other => bail!("unexpected root-pull response from '{peer}': {other:?}"),
    };

    // Step 2: Merge pulled payload locally under lock, and build push delta for remote_frontier.
    let (pulled_changes, pull_missing, push_payload, post_leaf_fanout) = {
        let _lock = VaultFileLock::acquire()?;
        let id = require_configured_identity(cfg, VaultRole::Root)?;
        let prk = load_hop_prk(&id.vault_id_hex)?;
        let mut state = load_root_state(&id, &prk)?;
        let summary = apply_root_sync_payload(&id, &prk, &mut state, &pull_payload)?;
        let total = summary.applied + summary.quarantined + summary.enrollments_merged;
        if total > 0 {
            commit_root_state(&id, &prk, &mut state)?;
        }
        let push_delta = seal_root_delta_for_frontier(&id, &prk, &state, &remote_frontier, None)?;
        let fanout =
            (!summary.touched_items.is_empty()).then_some((id, prk, state, summary.touched_items));
        (total, summary.missing_parents, push_delta, fanout)
    };

    if let Some((id, prk, state, touched)) = post_leaf_fanout {
        fanout_leaves_only(cfg, &id, &prk, &state, &touched);
    }

    if !pull_missing.is_empty() && pulled_changes == 0 {
        bail!(
            "root sync with '{peer}' stalled with unresolved missing parents: {}",
            pull_missing.join(", ")
        );
    }

    // Step 3: Push our missing delta to remote (single direction, zero recursion!).
    let mut pushed_changes = 0usize;
    let has_push = !push_payload.revision_frames_b64.is_empty()
        || !push_payload.equivocation_frames_b64.is_empty()
        || !push_payload.enrollment_frames_b64.is_empty();
    if has_push {
        match call_peer_vault_rpc(
            cfg,
            peer,
            VaultRole::Root,
            &VaultRpcRequest::RootPush {
                payload: push_payload,
            },
        )? {
            VaultRpcResponse::RootPushAck { receipt } => {
                pushed_changes = receipt.applied + receipt.quarantined + receipt.enrollments_merged;
                if !receipt.missing_parents.is_empty() && !receipt.changed {
                    bail!(
                        "remote root '{peer}' reported stalled missing parents: {}",
                        receipt.missing_parents.join(", ")
                    );
                }
            }
            other => bail!("unexpected root-push response from '{peer}': {other:?}"),
        }
    }

    Ok((pulled_changes, pushed_changes))
}

pub fn cmd_vault_sync(cfg: &HopConfig, peer_filter: Option<&str>) -> Result<()> {
    let (self_lbl, role) = require_local_vault_role(cfg)?;
    if role == VaultRole::Leaf {
        return cmd_vault_pull(cfg, peer_filter);
    }
    let _ = require_configured_identity(cfg, VaultRole::Root)?;

    let targets: Vec<(String, VaultRole)> = if let Some(p) = peer_filter {
        let dev = cfg
            .devices
            .get(p)
            .with_context(|| format!("unknown device '{p}'"))?;
        let r = dev.explicit_vault_role();
        if r == VaultRole::None {
            bail!("refusing vault sync with outer/excluded device '{p}'");
        }
        vec![(p.to_string(), r)]
    } else {
        cfg.devices
            .iter()
            .filter(|(a, d)| *a != &self_lbl && d.explicit_vault_role() != VaultRole::None)
            .map(|(a, d)| (a.clone(), d.explicit_vault_role()))
            .collect()
    };

    if targets.is_empty() {
        println!("No eligible inner vault peers configured.");
        return Ok(());
    }

    let mut had_error = false;
    for (peer, peer_role) in targets {
        match peer_role {
            VaultRole::Root => match sync_root_peer_once(cfg, &peer) {
                Ok((pulled, pushed)) => {
                    println!("Synced root '{peer}': pulled {pulled}, pushed {pushed}.");
                }
                Err(err) => {
                    had_error = true;
                    eprintln!("[hop vault] sync root '{peer}' failed: {err}");
                }
            },
            VaultRole::Leaf => {
                let snap = {
                    let _lock = VaultFileLock::acquire()?;
                    let id = require_configured_identity(cfg, VaultRole::Root)?;
                    let prk = load_hop_prk(&id.vault_id_hex)?;
                    let state = load_root_state(&id, &prk)?;
                    (id, prk, state)
                };
                match push_leaf_projections_to_peer(cfg, &snap.0, &snap.1, &snap.2, &peer, None) {
                    Ok(receipt) => {
                        println!(
                            "Synced leaf '{peer}': delivered {} projection(s).",
                            receipt.applied
                        );
                    }
                    Err(err) => {
                        had_error = true;
                        eprintln!("[hop vault] sync leaf '{peer}' failed: {err}");
                    }
                }
            }
            VaultRole::None => {}
        }
    }

    if had_error && peer_filter.is_some() {
        bail!("targeted vault sync failed");
    }
    Ok(())
}

pub fn cmd_vault_pull(cfg: &HopConfig, from_root: Option<&str>) -> Result<()> {
    let (self_lbl, role) = require_local_vault_role(cfg)?;
    let _ = require_configured_identity(cfg, role)?;

    let roots: Vec<String> = if let Some(r) = from_root {
        let _ = require_peer_role(cfg, r, VaultRole::Root)?;
        vec![r.to_string()]
    } else {
        cfg.devices
            .iter()
            .filter(|(a, d)| *a != &self_lbl && d.explicit_vault_role() == VaultRole::Root)
            .map(|(a, _)| a.clone())
            .collect()
    };

    if roots.is_empty() {
        bail!("no other `vault_role = \"root\"` devices configured in devices.toml");
    }

    // Reconcile ALL reachable selected roots so concurrent divergent heads across roots are detected!
    let mut succeeded = 0usize;
    let mut last_err = None;
    for r in &roots {
        match role {
            VaultRole::Root => match sync_root_peer_once(cfg, r) {
                Ok((pulled, pushed)) => {
                    succeeded += 1;
                    println!("Pulled from root '{r}': pulled {pulled}, pushed {pushed}.");
                }
                Err(err) => {
                    eprintln!("[hop vault] pull from root '{r}' failed: {err}");
                    last_err = Some(err);
                }
            },
            VaultRole::Leaf => {
                match call_peer_vault_rpc(cfg, r, VaultRole::Leaf, &VaultRpcRequest::PullLeaf) {
                    Ok(VaultRpcResponse::LeafPullData { items }) => {
                        let receipt = {
                            let _lock = VaultFileLock::acquire()?;
                            apply_leaf_wire_items_locked(cfg, &items)?
                        };
                        succeeded += 1;
                        println!(
                            "Pulled leaf projections from root '{r}': applied {}/{}.",
                            receipt.applied, receipt.items_processed
                        );
                    }
                    Ok(other) => {
                        let e = anyhow::anyhow!("unexpected pull-leaf response from '{r}': {other:?}");
                        eprintln!("[hop vault] {e}");
                        last_err = Some(e);
                    }
                    Err(err) => {
                        eprintln!("[hop vault] pull from root '{r}' failed: {err}");
                        last_err = Some(err);
                    }
                }
            }
            VaultRole::None => bail!("vault disabled"),
        }
    }

    if succeeded == 0 {
        return Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no reachable root peer")));
    }
    if from_root.is_some()
        && let Some(err) = last_err
    {
        return Err(err);
    }
    Ok(())
}

fn build_registry_body(id: &VaultIdentity, state: &RootVaultState) -> VaultRegistryBody {
    let mut entries = Vec::new();
    let mut quarantined_items = Vec::new();
    for (item_id, journal) in &state.items {
        if journal.quarantined {
            quarantined_items.push(item_id.clone());
            continue;
        }
        let mut issued: BTreeSet<u64> = BTreeSet::new();
        for rev in journal.revisions.values() {
            match &rev.body.op {
                RevisionOp::Derive { generation, .. } => {
                    issued.insert(*generation);
                }
                RevisionOp::RotatePending {
                    active_gen,
                    pending_gen,
                    ..
                } => {
                    issued.insert(*active_gen);
                    issued.insert(*pending_gen);
                }
                _ => {}
            }
        }
        if let Some(hid) = journal.heads.iter().next()
            && journal.heads.len() == 1
            && let Some(rev) = journal.revisions.get(hid)
        {
            match &rev.body.op {
                RevisionOp::Derive {
                    scope,
                    target,
                    generation,
                    format,
                    hint,
                } => {
                    entries.push(RegistryEntry {
                        item_id: item_id.clone(),
                        scope: scope.clone(),
                        target: target.clone(),
                        active_gen: *generation,
                        pending_gen: None,
                        issued_gens: issued.into_iter().collect(),
                        format: *format,
                        hint: hint.clone(),
                    });
                }
                RevisionOp::RotatePending {
                    scope,
                    target,
                    active_gen,
                    pending_gen,
                    format,
                    hint,
                } => {
                    entries.push(RegistryEntry {
                        item_id: item_id.clone(),
                        scope: scope.clone(),
                        target: target.clone(),
                        active_gen: *active_gen,
                        pending_gen: Some(*pending_gen),
                        issued_gens: issued.into_iter().collect(),
                        format: *format,
                        hint: hint.clone(),
                    });
                }
                _ => {}
            }
        }
    }
    VaultRegistryBody {
        schema: "hop.vault.registry/v1".to_string(),
        vault_id_hex: id.vault_id_hex.clone(),
        kdf: "HKDF-SHA-512".to_string(),
        salt: "ethvor-root-hkdf-v1".to_string(),
        info_template: "ethvor-key:v1:{scope}:{target}:gen={gen}".to_string(),
        exported_unix: now_unix(),
        entries,
        quarantined_items,
    }
}

fn export_registry_internal(
    id: &VaultIdentity,
    prk: &[u8; 64],
    state: &RootVaultState,
    out_path: &Path,
    vault_owned: bool,
) -> Result<()> {
    let vault_id = hex_decode_fixed::<16>(&id.vault_id_hex)?;
    let mac_key = derive_registry_mac_key(prk, &vault_id)?;
    let body = build_registry_body(id, state);
    let canonical = serde_json::to_vec(&body)?;
    let mac = hmac_sha512(&mac_key[..], &canonical);
    let file = VaultRegistryFile {
        registry: body,
        mac_hex: hex_encode(&mac),
    };
    let toml_text = toml::to_string_pretty(&file)?;
    if vault_owned {
        write_atomic_vault_file(out_path, toml_text.as_bytes())
    } else {
        write_atomic_user_file(out_path, toml_text.as_bytes())
    }
}

pub fn cmd_vault_export_registry(cfg: &HopConfig, out: Option<&str>) -> Result<()> {
    let _lock = VaultFileLock::acquire()?;
    let id = require_configured_identity(cfg, VaultRole::Root)?;
    let prk = load_hop_prk(&id.vault_id_hex)?;
    let state = load_root_state(&id, &prk)?;
    let (path, vault_owned) = match out {
        Some(p) => (PathBuf::from(p), false),
        None => (registry_default_path()?, true),
    };
    export_registry_internal(&id, &prk, &state, &path, vault_owned)?;
    println!(
        "Exported HMAC-authenticated non-secret registry -> {}",
        path.display()
    );
    Ok(())
}

pub fn cmd_vault_verify_registry(cfg: &HopConfig, path: Option<&str>) -> Result<()> {
    let _lock = VaultFileLock::acquire()?;
    let id = require_configured_identity(cfg, VaultRole::Root)?;
    let prk = load_hop_prk(&id.vault_id_hex)?;
    let vault_id = hex_decode_fixed::<16>(&id.vault_id_hex)?;
    let mac_key = derive_registry_mac_key(&prk, &vault_id)?;
    let p = match path {
        Some(raw) => PathBuf::from(raw),
        None => registry_default_path()?,
    };
    let raw = fs::read_to_string(&p).with_context(|| format!("failed reading {}", p.display()))?;
    let reg: VaultRegistryFile = toml::from_str(&raw).context("invalid registry TOML")?;
    let canonical = serde_json::to_vec(&reg.registry)?;
    let mac = hex_decode_fixed::<64>(&reg.mac_hex)?;
    verify_hmac_sha512(&mac_key[..], &canonical, &mac)
        .context("vault-registry.toml HMAC verification FAILED (tampered or wrong vault root)")?;
    println!(
        "Verified {} ({} active derived target(s), {} quarantined, vault_id={}, HMAC-SHA-512 OK).",
        p.display(),
        reg.registry.entries.len(),
        reg.registry.quarantined_items.len(),
        reg.registry.vault_id_hex
    );
    Ok(())
}

pub fn cmd_vault_status(cfg: &HopConfig, as_json: bool) -> Result<()> {
    let self_lbl = cfg.self_label();
    let self_role = cfg
        .devices
        .get(&self_lbl)
        .map(|d| d.explicit_vault_role())
        .unwrap_or(VaultRole::None);

    let mut roots = Vec::new();
    let mut leaves = Vec::new();
    let mut excluded = Vec::new();
    for (alias, dev) in &cfg.devices {
        match dev.explicit_vault_role() {
            VaultRole::Root => roots.push(alias.clone()),
            VaultRole::Leaf => leaves.push(format!("{alias} ({} grants)", dev.vault_grants.len())),
            VaultRole::None => excluded.push(alias.clone()),
        }
    }

    // Gate storage opening STRICTLY on the currently configured explicit role & propagate integrity errors!
    let mut id_opt: Option<VaultIdentity> = None;
    let mut item_rows: Vec<(String, String, String, String)> = Vec::new();

    if self_role != VaultRole::None {
        let _lock = VaultFileLock::acquire()?;
        if identity_path()?.is_file() {
            let id = load_identity()?;
            if id.role != self_role {
                bail!(
                    "INTEGRITY ERROR: local vault identity role ({}) does not match configured role ({})",
                    id.role.as_str(),
                    self_role.as_str()
                );
            }
            if let Some(ref cfg_vid) = cfg.vault.vault_id
                && cfg_vid.trim() != id.vault_id_hex
            {
                bail!(
                    "INTEGRITY ERROR: configured vault_id ({}) does not match local identity ({})",
                    cfg_vid.trim(),
                    id.vault_id_hex
                );
            }
            match self_role {
                VaultRole::Root => {
                    let prk = load_hop_prk(&id.vault_id_hex)?;
                    let state = load_root_state(&id, &prk)?;
                    for (item_id, j) in &state.items {
                        let status = if j.quarantined {
                            format!("QUARANTINED ({} proof(s))", j.equivocations.len())
                        } else if j.heads.len() > 1 {
                            format!("CONFLICT ({} heads)", j.heads.len())
                        } else if let Some(h) = j.heads.iter().next()
                            && let Some(r) = j.revisions.get(h)
                        {
                            match &r.body.op {
                                RevisionOp::Delete => "DELETED".to_string(),
                                RevisionOp::Derive {
                                    generation, format, ..
                                } => format!("DERIVED gen={generation} ({})", format.as_str()),
                                RevisionOp::RotatePending {
                                    active_gen,
                                    pending_gen,
                                    ..
                                } => format!("ROTATE_PENDING {active_gen}->{pending_gen}"),
                                RevisionOp::Set { .. } => "ACTIVE (secret)".to_string(),
                            }
                        } else {
                            "EMPTY".to_string()
                        };
                        let head_short = j
                            .heads
                            .iter()
                            .map(|h| &h[..10.min(h.len())])
                            .collect::<Vec<_>>()
                            .join(",");
                        item_rows.push((
                            item_id.clone(),
                            status,
                            head_short,
                            format!("{} rev(s)", j.revisions.len()),
                        ));
                    }
                }
                VaultRole::Leaf => {
                    let (state, grants) = load_leaf_state_and_grants(&id)?;
                    for (item_id, entry) in &state.items {
                        let status = match &entry.status {
                            LeafItemStatus::Active { .. } => "ACTIVE (leaf)".to_string(),
                            LeafItemStatus::Deleted => "DELETED".to_string(),
                            LeafItemStatus::Conflict { conflicting_heads } => {
                                format!("CONFLICT ({} heads)", conflicting_heads.len())
                            }
                            LeafItemStatus::Quarantined { .. } => "QUARANTINED".to_string(),
                        };
                        let head_short = entry
                            .heads
                            .iter()
                            .map(|h| &h[..10.min(h.len())])
                            .collect::<Vec<_>>()
                            .join(",");
                        item_rows.push((
                            item_id.clone(),
                            status,
                            head_short,
                            format!("grant_epoch={}/{}", entry.grant_epoch, grants.grant_epoch),
                        ));
                    }
                }
                VaultRole::None => {}
            }
            id_opt = Some(id);
        }
    }

    if as_json {
        let principia_present =
            has_secret_metadata(PRINCIPIA_VMK_SERVICE, PRINCIPIA_VMK_ACCOUNT).unwrap_or(false);
        #[cfg(target_os = "macos")]
        let aqua_broker = Some(crate::vault_agent::probe_agent_status());
        #[cfg(not(target_os = "macos"))]
        let aqua_broker: Option<serde_json::Value> = None;
        let obj = serde_json::json!({
            "self": self_lbl,
            "configured_role": self_role.as_str(),
            "initialized": id_opt.is_some(),
            "vault_id": id_opt.as_ref().map(|i| i.vault_id_hex.as_str()),
            "installation_id": id_opt.as_ref().map(|i| i.installation_id_hex.as_str()),
            "backend": backend_name(),
            "aqua_broker": aqua_broker,
            "principia_vmk_present_locally": principia_present,
            "sync_on_write": cfg.vault.sync_on_write,
            "require_inner_mesh": cfg.vault.require_inner_mesh || cfg.security.require_inner_mesh,
            "roots": roots,
            "leaves": leaves,
            "excluded_outer": excluded,
            "items": item_rows.iter().map(|(k, st, h, meta)| serde_json::json!({
                "item": k, "status": st, "heads": h, "meta": meta
            })).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&obj)?);
        return Ok(());
    }

    println!("hop vault status ({self_lbl}):");
    println!("  configured role: {}", self_role.as_str());
    println!("  secret backend:  {}", backend_name());
    #[cfg(target_os = "macos")]
    {
        let agent = crate::vault_agent::probe_agent_status();
        println!("  aqua broker:     {}", agent.summary);
    }
    println!("  sync on write:   {}", cfg.vault.sync_on_write);
    println!(
        "  strict wg-hop:   {}",
        cfg.vault.require_inner_mesh || cfg.security.require_inner_mesh
    );
    if let Some(ref id) = id_opt {
        println!("  vault_id:        {}", id.vault_id_hex);
        println!("  installation:    {}", id.installation_id_hex);
        println!("  policy_epoch:    {}", id.policy_epoch);
    } else if self_role == VaultRole::None {
        println!("  initialized:     disabled (outer/excluded device)");
    } else {
        println!("  initialized:     no (run `hop vault init --from-principia` or enroll from root)");
    }
    println!("  roots:           {}", roots.join(", "));
    println!(
        "  leaves:          {}",
        if leaves.is_empty() {
            "(none)".to_string()
        } else {
            leaves.join(", ")
        }
    );
    println!(
        "  outer/excluded:  {}",
        if excluded.is_empty() {
            "(none)".to_string()
        } else {
            excluded.join(", ")
        }
    );
    if !item_rows.is_empty() {
        println!("  items ({}):", item_rows.len());
        for (item, st, heads, meta) in &item_rows {
            println!("    - {item:<24} {st:<28} heads=[{heads}] ({meta})");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_rev(
        key: &[u8; 32],
        item: &str,
        writer: &str,
        counter: u64,
        parents: Vec<String>,
        op: RevisionOp,
    ) -> Revision {
        let body = RevisionBody {
            item_id: item.to_string(),
            writer_id: writer.to_string(),
            counter,
            parents,
            created_unix: 1_700_000_000 + counter,
            op,
        };
        let canonical = Zeroizing::new(serde_json::to_vec(&body).unwrap());
        let rev_id = compute_revision_id(key, &canonical);
        Revision { rev_id, body }
    }

    #[test]
    fn concurrent_set_and_delete_preserves_conflict_and_resolves_cleanly() {
        let prk = extract_hop_prk(&[0x11u8; 32]);
        let vault_id = [0x22u8; 16];
        let rev_key = derive_revision_id_key(&prk, &vault_id).unwrap();

        let mut journal = ItemJournal {
            item_id: "api:token".to_string(),
            ..Default::default()
        };

        // Initial revision on m5
        let r1 = mk_rev(
            &rev_key,
            "api:token",
            "m5-inst",
            1,
            vec![],
            RevisionOp::Set {
                value_b64: B64_URL.encode(b"v1"),
                note: None,
            },
        );
        assert_eq!(
            merge_revision_into_journal(&rev_key, &mut journal, r1.clone()).unwrap(),
            MergeOutcome::Applied
        );

        // Concurrent edits: m5 updates to v2 while offline m4 tombstones (Delete)
        let r2_m5 = mk_rev(
            &rev_key,
            "api:token",
            "m5-inst",
            2,
            vec![r1.rev_id.clone()],
            RevisionOp::Set {
                value_b64: B64_URL.encode(b"v2"),
                note: None,
            },
        );
        let r2_m4 = mk_rev(
            &rev_key,
            "api:token",
            "m4-inst",
            1,
            vec![r1.rev_id.clone()],
            RevisionOp::Delete,
        );

        // Leaf receives m5's branch first, then m4's incomparable branch -> must detect Conflict!
        let mut leaf_state = LeafVaultState::default();
        let mut j_m5 = journal.clone();
        merge_revision_into_journal(&rev_key, &mut j_m5, r2_m5.clone()).unwrap();
        let proj_m5 = build_leaf_projection(&prk, &j_m5, 1).unwrap();
        merge_leaf_projection(&mut leaf_state, proj_m5).unwrap();
        assert!(matches!(
            leaf_state.items["api:token"].status,
            LeafItemStatus::Active { .. }
        ));

        let mut j_m4 = journal.clone();
        merge_revision_into_journal(&rev_key, &mut j_m4, r2_m4.clone()).unwrap();
        let proj_m4 = build_leaf_projection(&prk, &j_m4, 1).unwrap();
        merge_leaf_projection(&mut leaf_state, proj_m4).unwrap();
        assert!(matches!(
            leaf_state.items["api:token"].status,
            LeafItemStatus::Conflict { .. }
        ));

        // Leaf receives m5's successor r2_m5_b -> must prune superseded r2_m5 from conflict heads!
        let r2_m5_b = mk_rev(
            &rev_key,
            "api:token",
            "m5-inst",
            3,
            vec![r2_m5.rev_id.clone()],
            RevisionOp::Set {
                value_b64: B64_URL.encode(b"v2b"),
                note: None,
            },
        );
        merge_revision_into_journal(&rev_key, &mut j_m5, r2_m5_b.clone()).unwrap();
        let proj_m5_b = build_leaf_projection(&prk, &j_m5, 1).unwrap();
        merge_leaf_projection(&mut leaf_state, proj_m5_b).unwrap();
        assert_eq!(leaf_state.items["api:token"].heads.len(), 2);
        assert!(leaf_state.items["api:token"].heads.contains(&r2_m5_b.rev_id));
        assert!(leaf_state.items["api:token"].heads.contains(&r2_m4.rev_id));
        assert!(!leaf_state.items["api:token"].heads.contains(&r2_m5.rev_id));

        // Root merges both branches -> preserves 2 heads (Conflict)
        merge_revision_into_journal(&rev_key, &mut journal, r2_m5.clone()).unwrap();
        merge_revision_into_journal(&rev_key, &mut journal, r2_m5_b.clone()).unwrap();
        merge_revision_into_journal(&rev_key, &mut journal, r2_m4.clone()).unwrap();
        assert_eq!(journal.heads.len(), 2);

        // Explicit resolution descending from both heads clears conflict on both root and leaf!
        let r3 = mk_rev(
            &rev_key,
            "api:token",
            "m5-inst",
            4,
            vec![r2_m5_b.rev_id.clone(), r2_m4.rev_id.clone()],
            RevisionOp::Set {
                value_b64: B64_URL.encode(b"v2b"),
                note: None,
            },
        );
        merge_revision_into_journal(&rev_key, &mut journal, r3).unwrap();
        assert_eq!(journal.heads.len(), 1);
        let resolved_proj = build_leaf_projection(&prk, &journal, 1).unwrap();
        merge_leaf_projection(&mut leaf_state, resolved_proj).unwrap();
        assert!(matches!(
            leaf_state.items["api:token"].status,
            LeafItemStatus::Active { .. }
        ));
    }

    #[test]
    fn equivocation_quarantines_replicates_and_dominates_leaf() {
        let prk = extract_hop_prk(&[0x33u8; 32]);
        let vault_id = [0x44u8; 16];
        let rev_key = derive_revision_id_key(&prk, &vault_id).unwrap();

        let mut journal = ItemJournal {
            item_id: "zfs:tank-data".to_string(),
            ..Default::default()
        };
        let a = mk_rev(
            &rev_key,
            "zfs:tank-data",
            "cloned-writer",
            1,
            vec![],
            RevisionOp::Set {
                value_b64: B64_URL.encode(b"branch-a"),
                note: None,
            },
        );
        let b = mk_rev(
            &rev_key,
            "zfs:tank-data",
            "cloned-writer",
            1,
            vec![],
            RevisionOp::Set {
                value_b64: B64_URL.encode(b"branch-b"),
                note: None,
            },
        );
        assert_eq!(
            merge_revision_into_journal(&rev_key, &mut journal, a.clone()).unwrap(),
            MergeOutcome::Applied
        );
        // Leaf first receives healthy Active projection of `a`.
        let mut leaf_state = LeafVaultState::default();
        let active_proj = build_leaf_projection(&prk, &journal, 1).unwrap();
        merge_leaf_projection(&mut leaf_state, active_proj).unwrap();
        assert!(matches!(
            leaf_state.items["zfs:tank-data"].status,
            LeafItemStatus::Active { .. }
        ));

        // Now root detects equivocation `b` -> records proof and quarantines.
        assert_eq!(
            merge_revision_into_journal(&rev_key, &mut journal, b).unwrap(),
            MergeOutcome::EquivocationQuarantined
        );
        assert!(journal.quarantined);
        assert_eq!(journal.equivocations.len(), 1);

        // Leaf receives Quarantined projection with IDENTICAL heads -> MUST transition to Quarantined!
        let q_proj = build_leaf_projection(&prk, &journal, 1).unwrap();
        merge_leaf_projection(&mut leaf_state, q_proj).unwrap();
        assert!(matches!(
            leaf_state.items["zfs:tank-data"].status,
            LeafItemStatus::Quarantined { .. }
        ));

        // Ordinary descendant from an unaware root CANNOT clear Quarantine at the same grant_epoch!
        let mut unaware_root = ItemJournal {
            item_id: "zfs:tank-data".to_string(),
            ..Default::default()
        };
        merge_revision_into_journal(&rev_key, &mut unaware_root, a.clone()).unwrap();
        let child = mk_rev(
            &rev_key,
            "zfs:tank-data",
            "other-root",
            1,
            vec![a.rev_id],
            RevisionOp::Set {
                value_b64: B64_URL.encode(b"overwrite-attempt"),
                note: None,
            },
        );
        merge_revision_into_journal(&rev_key, &mut unaware_root, child).unwrap();
        let desc_proj = build_leaf_projection(&prk, &unaware_root, 1).unwrap();
        merge_leaf_projection(&mut leaf_state, desc_proj).unwrap();
        assert!(matches!(
            leaf_state.items["zfs:tank-data"].status,
            LeafItemStatus::Quarantined { .. }
        ));
    }
}
