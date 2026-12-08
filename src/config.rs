use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

pub const DEFAULT_MAX_HOPS: usize = 16;
pub const DEFAULT_WATCH_POLL_SECS: u64 = 5;
pub const DEFAULT_PUSH_INTERVAL_SECS: u64 = 15;
pub const DEFAULT_SNAPSHOT_INTERVAL_SECS: u64 = 120;
pub const DEFAULT_MESH_INTERFACE: &str = "wg-hop";
pub const DEFAULT_MESH_SUBNET: &str = "10.99.0.0/24";
pub const DEFAULT_MESH_PORT: u16 = 51820;
pub const DEFAULT_MESH_KEEPALIVE_SECS: u16 = 25;

pub const KEX_PQ_STRICT_LIST: &[&str] = &[
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
];
pub const KEX_NON_NIST_PQ_LIST: &[&str] = &[
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
];

fn local_ssh_supported_kex() -> &'static BTreeSet<String> {
    static CACHE: OnceLock<BTreeSet<String>> = OnceLock::new();
    CACHE.get_or_init(|| {
        let mut set = BTreeSet::new();
        if let Ok(out) = std::process::Command::new("ssh")
            .args(["-Q", "kex"])
            .output()
            && out.status.success()
        {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let t = line.trim();
                if !t.is_empty() {
                    set.insert(t.to_string());
                }
            }
        }
        set
    })
}

pub(crate) fn local_ssh_mldsa44_algorithms() -> &'static [String] {
    static CACHE: OnceLock<Vec<String>> = OnceLock::new();
    CACHE.get_or_init(|| {
        let mut algos = Vec::new();
        if let Ok(out) = std::process::Command::new("ssh")
            .args(["-Q", "key"])
            .output()
            && out.status.success()
        {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let t = line.trim();
                if t == "ssh-mldsa44-ed25519" || t == "ssh-mldsa44-ed25519@openssh.com" {
                    algos.push(t.to_string());
                }
            }
        }
        algos
    })
}

/// Validates a wg-quick interface name (1..=15 chars, `[A-Za-z0-9_=+.-]`, no path traversal).
pub fn validate_wg_interface_name(raw: &str) -> Result<&str> {
    let s = raw.trim();
    if s.is_empty()
        || s.len() > 15
        || s == "."
        || s == ".."
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'=' | b'+' | b'.' | b'-'))
    {
        bail!(
            "invalid [mesh] interface name '{raw}' (expected 1..=15 chars from [A-Za-z0-9_=+.-])"
        );
    }
    Ok(s)
}

/// Parses a CIDR string (`ip/prefix`) and validates prefix length for IPv4 or IPv6.
pub fn parse_cidr(raw: &str) -> Result<(IpAddr, u8)> {
    let trimmed = raw.trim();
    let (ip_str, prefix_str) = trimmed
        .split_once('/')
        .with_context(|| format!("invalid CIDR '{raw}' (expected ip/prefix)"))?;
    let ip: IpAddr = ip_str
        .trim()
        .parse()
        .with_context(|| format!("invalid network IP in CIDR '{raw}'"))?;
    let prefix: u8 = prefix_str
        .trim()
        .parse()
        .with_context(|| format!("invalid prefix length in CIDR '{raw}'"))?;
    let max = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix > max {
        bail!("prefix length /{prefix} out of range for CIDR '{raw}'");
    }
    Ok((ip, prefix))
}

/// Checks whether `addr` belongs to the network `net/prefix` (matching address family).
pub fn ip_in_cidr(addr: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (addr, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            (u32::from(a) & mask) == (u32::from(n) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            (u128::from(a) & mask) == (u128::from(n) & mask)
        }
        _ => false,
    }
}

/// Trust tier separating full-trust inner mesh devices from blind/one-way outer nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceTier {
    /// Fully trusted personal devices eligible for the WireGuard pairwise-PSK inner mesh and private dev servers.
    Inner,
    /// Blind relays, one-way jump hosts, or semi-trusted endpoints excluded from the inner PSK mesh and dev servers.
    Outer,
}

impl DeviceTier {
    pub fn as_str(self) -> &'static str {
        match self {
            DeviceTier::Inner => "inner",
            DeviceTier::Outer => "outer",
        }
    }
}

/// Explicit vault participation role (never inferred from `trusted` alone).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VaultRole {
    /// Full-trust inner workstation holding the derived `hop PRK`, equal causal writer/resolver for the inner vault.
    Root,
    /// Read-only inner appliance receiving ONLY explicitly granted item projections (never holds `hop PRK` or root journal).
    Leaf,
    /// Explicitly excluded from vault replication.
    None,
}

impl VaultRole {
    pub fn as_str(self) -> &'static str {
        match self {
            VaultRole::Root => "root",
            VaultRole::Leaf => "leaf",
            VaultRole::None => "none",
        }
    }
}

/// Inner-to-inner causal vault sync configuration (`[vault]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultConfig {
    /// 16-byte vault identifier encoded as 32 lowercase hex characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<String>,
    /// Immediately push committed vault mutations to eligible awake inner peers (event-driven, zero polling). Default: true.
    #[serde(default = "default_true")]
    pub sync_on_write: bool,
    /// Fail closed for vault sync unless `wg-hop` inner PSK mesh is active (also honors `[security] require_inner_mesh`).
    #[serde(default)]
    pub require_inner_mesh: bool,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            vault_id: None,
            sync_on_write: true,
            require_inner_mesh: false,
        }
    }
}

/// Zero-trust cryptographic and SSH policy (ships hardened defaults).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    /// SSH key-exchange policy:
    /// - `"pq-strict"` (default): hybrid post-quantum (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`)
    /// - `"non-nist-pq"`: non-NIST hybrid (`sntrup761x25519-sha512` only — zero NIST/ML-KEM)
    /// - `"auto"`: defer to system OpenSSH defaults
    #[serde(default = "default_kex_policy")]
    pub kex_policy: String,
    /// Require pinned SSH host keys (`StrictHostKeyChecking=yes`). Use `hop keys pin <device>` to onboard hosts.
    #[serde(default = "default_true")]
    pub strict_host_keys: bool,
    /// Allow SSH agent forwarding (`ForwardAgent=yes`). Default `false` (strictly disabled).
    #[serde(default)]
    pub forward_agent: bool,
    /// Enforce `IdentitiesOnly=yes` to prevent ssh-agent key spraying (always enforced for `outer` nodes).
    #[serde(default = "default_true")]
    pub identities_only: bool,
    /// Fail-closed inner mesh routing: when `true`, `inner` devices ONLY route via `mesh_ip`
    /// (WireGuard pairwise-PSK tunnel) and never fall back to untrusted outer LAN/Tailscale or outer relays.
    #[serde(default)]
    pub require_inner_mesh: bool,
    /// Allow legacy classical Eternal Terminal (`et`, Curve25519) when `use_et = true` on a device. Default `false`.
    #[serde(default)]
    pub allow_legacy_et: bool,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            kex_policy: default_kex_policy(),
            strict_host_keys: true,
            forward_agent: false,
            identities_only: true,
            require_inner_mesh: false,
            allow_legacy_et: false,
        }
    }
}

impl SecurityConfig {
    pub fn effective_kex_policy<'a>(&'a self, device_override: Option<&'a str>) -> &'a str {
        device_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.kex_policy.trim())
    }

    pub fn kex_algorithms_for(&self, device_override: Option<&str>) -> Result<Option<String>> {
        let policy = self.effective_kex_policy(device_override).to_ascii_lowercase();
        let wanted: &[&str] = match policy.as_str() {
            "" | "pq-strict" | "pq" => KEX_PQ_STRICT_LIST,
            "non-nist-pq" | "non-nist" | "sntrup" => KEX_NON_NIST_PQ_LIST,
            "auto" | "system" => return Ok(None),
            other => bail!(
                "invalid security.kex_policy '{other}' (expected 'pq-strict', 'non-nist-pq', or 'auto')"
            ),
        };
        let supported = local_ssh_supported_kex();
        let filtered: Vec<&str> = if supported.is_empty() {
            wanted.to_vec()
        } else {
            wanted
                .iter()
                .copied()
                .filter(|alg| supported.contains(*alg))
                .collect()
        };
        if filtered.is_empty() {
            bail!(
                "local OpenSSH client supports none of the required post-quantum KEX algorithms for policy '{policy}' (wanted: {})",
                wanted.join(", ")
            );
        }
        Ok(Some(filtered.join(",")))
    }

    /// Compact 5-char tag reflecting the active SSH security policy so ControlMaster sockets never cross policy changes
    /// while staying well under macOS's 104-byte Unix domain socket path limit.
    pub fn control_policy_tag(&self, target_dev: &Device, is_target_inner: bool) -> String {
        let k = match self
            .effective_kex_policy(target_dev.kex_policy.as_deref())
            .to_ascii_lowercase()
            .as_str()
        {
            "" | "pq-strict" | "pq" => 'p',
            "non-nist-pq" | "non-nist" | "sntrup" => 'n',
            "auto" | "system" => 'a',
            _ => 'x',
        };
        let sh = if self.strict_host_keys { '1' } else { '0' };
        let fa = if self.forward_agent && is_target_inner {
            '1'
        } else {
            '0'
        };
        let io = if !is_target_inner || self.identities_only {
            '1'
        } else {
            '0'
        };
        let tier = if is_target_inner { 'i' } else { 'o' };
        format!("{k}{sh}{fa}{io}{tier}")
    }

    /// Canonical OpenSSH security flags enforced on every `hop` SSH invocation (`ssh`, `run`, `tunnel`, `cp`, `probe`).
    pub fn ssh_security_args(
        &self,
        target_dev: &Device,
        is_target_inner: bool,
    ) -> Result<Vec<String>> {
        let mut args = Vec::new();
        if let Some(kex) = self.kex_algorithms_for(target_dev.kex_policy.as_deref())? {
            args.push("-o".to_string());
            args.push(format!("KexAlgorithms={kex}"));
        }
        let mldsa = local_ssh_mldsa44_algorithms();
        if !mldsa.is_empty() {
            let joined = mldsa.join(",");
            args.push("-o".to_string());
            args.push(format!("PubkeyAcceptedAlgorithms=+{joined}"));
            args.push("-o".to_string());
            args.push(format!("HostKeyAlgorithms=+{joined}"));
        }
        args.push("-o".to_string());
        args.push(if self.strict_host_keys {
            "StrictHostKeyChecking=yes".to_string()
        } else {
            "StrictHostKeyChecking=accept-new".to_string()
        });
        args.push("-o".to_string());
        args.push("ForwardX11=no".to_string());
        if !self.forward_agent || !is_target_inner {
            args.push("-o".to_string());
            args.push("ForwardAgent=no".to_string());
        }
        if !is_target_inner || self.identities_only {
            args.push("-o".to_string());
            args.push("IdentitiesOnly=yes".to_string());
        }
        Ok(args)
    }
}

/// Inner WireGuard pairwise-PSK mesh configuration (`[mesh]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshConfig {
    /// WireGuard interface name (default: `"wg-hop"`)
    #[serde(default = "default_mesh_interface")]
    pub interface: String,
    /// Inner private CIDR subnet (default: `"10.99.0.0/24"`)
    #[serde(default = "default_mesh_subnet")]
    pub subnet: String,
    /// Default WireGuard UDP listen port (default: `51820`)
    #[serde(default = "default_mesh_port")]
    pub listen_port: u16,
    /// PersistentKeepalive seconds for roaming NAT traversal (default: `25`)
    #[serde(default = "default_mesh_keepalive")]
    pub keepalive_secs: u16,
    /// Generate optional Rosenpass (Classic McEliece + Kyber + offline PSK) config alongside `wg-hop.conf`
    #[serde(default)]
    pub rosenpass: bool,
}

impl Default for MeshConfig {
    fn default() -> Self {
        Self {
            interface: default_mesh_interface(),
            subnet: default_mesh_subnet(),
            listen_port: DEFAULT_MESH_PORT,
            keepalive_secs: DEFAULT_MESH_KEEPALIVE_SECS,
            rosenpass: false,
        }
    }
}

fn default_kex_policy() -> String {
    "pq-strict".to_string()
}

fn default_mesh_interface() -> String {
    DEFAULT_MESH_INTERFACE.to_string()
}

fn default_mesh_subnet() -> String {
    DEFAULT_MESH_SUBNET.to_string()
}

fn default_mesh_port() -> u16 {
    DEFAULT_MESH_PORT
}

fn default_mesh_keepalive() -> u16 {
    DEFAULT_MESH_KEEPALIVE_SECS
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HopnetConfig {
    /// Active server exposure transports: `tailscale`, `cloudflare`, `direct` (VPN/ZeroTier/LAN allowlisted proxy)
    #[serde(default)]
    pub transports: Vec<String>,
    /// Local VPN/ZeroTier/WireGuard/LAN IP(s) to bind when using the `direct` allowlisted server proxy
    #[serde(default)]
    pub bind_ips: Vec<String>,
    /// Rewrite HTTP `Host` header to `127.0.0.1:<port>` on `direct` / `cloudflare` proxy connections
    #[serde(default = "default_true")]
    pub rewrite_host: bool,
    /// Poll interval in seconds for `hop serve watch` (clamped 2..=60)
    #[serde(default = "default_poll_secs")]
    pub poll_secs: u64,
    /// Automatically prune exposed routes whose local upstream stops listening during `sync` / `watch`
    #[serde(default = "default_true")]
    pub auto_prune: bool,
    /// Optional base domain for Cloudflare subdomain URLs (e.g. "example.net" -> https://<slug>.example.net)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_domain: Option<String>,
    /// Optional static Cloudflare Tunnel origin hostname for this device (e.g. "origin-laptop.example.net")
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_host: Option<String>,
    /// Optional loopback port (127.0.0.1) for local Cloudflare Tunnel ingress router inside `hop serve watch`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress_port: Option<u16>,
    /// Env var holding shared secret verified on `X-Hop-Ingress-Secret`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress_secret_env: Option<String>,
    /// File path (0600) holding shared secret verified on `X-Hop-Ingress-Secret`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress_secret_file: Option<String>,
    /// Optional HTTPS endpoint receiving `hop.heartbeat/v1` POST updates from `hop serve watch`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push_url: Option<String>,
    /// Env var holding bearer token for heartbeat/snapshot POST requests
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push_token_env: Option<String>,
    /// File path (0600) holding bearer token for heartbeat/snapshot POST requests
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub push_token_file: Option<String>,
    /// Heartbeat push interval in seconds (clamped 5..=300; also pushes immediately on server change)
    #[serde(default = "default_push_interval_secs")]
    pub push_interval_secs: u64,
    /// Optional endpoint receiving periodic JSON snapshot payloads (e.g. dashboard telemetry)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_url: Option<String>,
    /// Optional command producing a JSON snapshot on stdout for `snapshot_url`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_cmd: Option<String>,
    /// Interval in seconds between periodic snapshot pushes (clamped 30..=3600)
    #[serde(default = "default_snapshot_interval_secs")]
    pub snapshot_interval_secs: u64,
    /// Optional HTTPS endpoint for signed Wake-on-LAN queue (`https://ethvor.net/api/hop/wake`)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wake_url: Option<String>,
    /// Env var holding least-privilege bearer token for `hop waked` polling/acks
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wake_poll_token_env: Option<String>,
    /// File path (0600) holding least-privilege bearer token for `hop waked` polling/acks
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wake_poll_token_file: Option<String>,
    /// File path (0600) holding 256-bit symmetric key for HMAC-SHA-512 dashboard wake verification
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wake_hmac_key_file: Option<String>,
    /// Explicitly allow HMAC-SHA-512 dashboard-originated wake orders (default: false; ML-DSA-65 root-only)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wake_allow_dashboard: Option<bool>,
}

impl Default for HopnetConfig {
    fn default() -> Self {
        Self {
            transports: Vec::new(),
            bind_ips: Vec::new(),
            rewrite_host: true,
            poll_secs: DEFAULT_WATCH_POLL_SECS,
            auto_prune: true,
            public_domain: None,
            origin_host: None,
            ingress_port: None,
            ingress_secret_env: None,
            ingress_secret_file: None,
            push_url: None,
            push_token_env: None,
            push_token_file: None,
            push_interval_secs: DEFAULT_PUSH_INTERVAL_SECS,
            snapshot_url: None,
            snapshot_cmd: None,
            snapshot_interval_secs: DEFAULT_SNAPSHOT_INTERVAL_SECS,
            wake_url: None,
            wake_poll_token_env: None,
            wake_poll_token_file: None,
            wake_hmac_key_file: None,
            wake_allow_dashboard: None,
        }
    }
}

impl HopnetConfig {
    pub fn effective_poll_secs(&self) -> u64 {
        self.poll_secs.clamp(2, 60)
    }

    pub fn effective_push_interval_secs(&self) -> u64 {
        self.push_interval_secs.clamp(5, 300)
    }

    pub fn effective_snapshot_interval_secs(&self) -> u64 {
        self.snapshot_interval_secs.clamp(30, 3600)
    }

    /// Effective enabled exposure backends.
    /// Defaults to `["tailscale"]`, automatically adding `"direct"` when `bind_ips` is set
    /// and `"cloudflare"` when `ingress_port` or `origin_host` is configured.
    pub fn effective_transports(&self) -> Vec<String> {
        if !self.transports.is_empty() {
            return self
                .transports
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
        }
        let mut out = vec!["tailscale".to_string()];
        if !self.bind_ips.is_empty() {
            out.push("direct".to_string());
        }
        if self.ingress_port.is_some() || self.origin_host.is_some() {
            out.push("cloudflare".to_string());
        }
        out
    }

    pub fn uses_transport(&self, name: &str) -> bool {
        self.effective_transports()
            .iter()
            .any(|t| t.eq_ignore_ascii_case(name))
    }

    pub fn resolve_ingress_secret(&self) -> Option<String> {
        resolve_secret(
            self.ingress_secret_env.as_deref(),
            self.ingress_secret_file.as_deref(),
        )
    }

    pub fn resolve_push_token(&self) -> Option<String> {
        resolve_secret(
            self.push_token_env.as_deref(),
            self.push_token_file.as_deref(),
        )
    }

    pub fn effective_wake_url(&self) -> Option<String> {
        if let Some(u) = self.wake_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            return Some(u.trim_end_matches('/').to_string());
        }
        let push = self.push_url.as_deref()?.trim().trim_end_matches('/');
        push.strip_suffix("/heartbeat")
            .map(|prefix| format!("{prefix}/wake"))
    }

    pub fn resolve_wake_poll_token(&self) -> Option<String> {
        resolve_secret(
            self.wake_poll_token_env.as_deref(),
            self.wake_poll_token_file.as_deref(),
        )
    }
}

fn default_true() -> bool {
    true
}

fn default_poll_secs() -> u64 {
    DEFAULT_WATCH_POLL_SECS
}

fn default_push_interval_secs() -> u64 {
    DEFAULT_PUSH_INTERVAL_SECS
}

fn default_snapshot_interval_secs() -> u64 {
    DEFAULT_SNAPSHOT_INTERVAL_SECS
}

pub fn expand_tilde_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("~/")
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    PathBuf::from(trimmed)
}

pub fn resolve_secret(env_name: Option<&str>, file_path: Option<&str>) -> Option<String> {
    if let Some(var) = env_name.map(str::trim).filter(|s| !s.is_empty())
        && let Ok(val) = env::var(var)
    {
        let t = val.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    if let Some(raw_path) = file_path.map(str::trim).filter(|s| !s.is_empty()) {
        let p = expand_tilde_path(raw_path);
        if let Ok(raw) = fs::read_to_string(p) {
            let t = raw.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    None
}

/// Enrolled blind UDP carrier handle on a relay/ingress node.
/// Maps an opaque handle string to upstream WireGuard/Rosenpass UDP targets.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CarrierHandleConfig {
    /// Upstream WireGuard UDP socket address (`host:port`, e.g. `192.168.1.125:51822` or `127.0.0.1:51822`)
    pub wg_target: String,
    /// Optional upstream Rosenpass UDP socket address (`host:port`, e.g. `192.168.1.125:51823`)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rosenpass_target: Option<String>,
    /// Optional outbound bind interface when forwarding upstream UDP datagrams
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_interface: Option<String>,
    /// Optional description (non-secret)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Optional multigraph link-state daemon and topology dashboard settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingConfig {
    /// Local network interfaces to probe as parallel egress edges (e.g. `["en7", "en0"]`)
    #[serde(default)]
    pub egress_interfaces: Vec<String>,
    /// Local probe interval in seconds for `hop routed` (default: 15)
    #[serde(default = "default_routing_probe_secs")]
    pub probe_interval_secs: u64,
    /// LSA expiry TTL in seconds (clamped 30..=300, default: 180)
    #[serde(default = "default_routing_lsa_ttl_secs")]
    pub lsa_ttl_secs: u64,
    /// Local HTTP dashboard/SSE bind address (default: `127.0.0.1`)
    #[serde(default = "default_routing_http_bind")]
    pub http_bind: String,
    /// Local HTTP dashboard/SSE port (default: 7781)
    #[serde(default = "default_routing_http_port")]
    pub http_port: u16,
    /// Preferred always-on peers for outbound bidirectional control sessions
    #[serde(default)]
    pub control_peers: Vec<String>,
    /// 32-byte hex fleet identifier binding signed LSAs to this fleet
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fleet_id: Option<String>,
    /// Active ML-DSA-65 signing key epoch for this node (monotonic, default: 1)
    #[serde(default = "default_lsa_key_epoch")]
    pub lsa_key_epoch: u64,
}

fn default_routing_probe_secs() -> u64 {
    15
}
fn default_routing_lsa_ttl_secs() -> u64 {
    180
}
fn default_routing_http_bind() -> String {
    "127.0.0.1".to_string()
}
fn default_routing_http_port() -> u16 {
    7781
}
fn default_lsa_key_epoch() -> u64 {
    1
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            egress_interfaces: Vec::new(),
            probe_interval_secs: default_routing_probe_secs(),
            lsa_ttl_secs: default_routing_lsa_ttl_secs(),
            http_bind: default_routing_http_bind(),
            http_port: default_routing_http_port(),
            control_peers: Vec::new(),
            fleet_id: None,
            lsa_key_epoch: default_lsa_key_epoch(),
        }
    }
}

/// Validates a local OS network interface name (1..=15 chars, `[A-Za-z0-9_.:-]`).
pub fn validate_interface_name(raw: &str) -> Result<&str> {
    let s = raw.trim();
    if s.is_empty()
        || s.len() > 15
        || s == "."
        || s == ".."
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
    {
        bail!("invalid interface name '{raw}'");
    }
    Ok(s)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HopConfig {
    /// Optional name for this local machine (e.g. "laptop")
    #[serde(default)]
    pub self_name: Option<String>,
    /// Maximum acyclic hop count (default 16, up to 64)
    #[serde(default = "default_max_hops")]
    pub max_hops: usize,
    /// Optional external CLI commands emitting JSON server arrays (e.g. `["kern servers --all --json"]`)
    #[serde(default)]
    pub server_sources: Vec<String>,
    /// Optional external CLI status probes (e.g. `{ caf = "caf status --json" }`) included in fleet reports and heartbeats
    #[serde(default)]
    pub status_sources: BTreeMap<String, String>,
    /// Additional trusted non-SSH peer names or IPs (e.g. mobile devices on Tailscale/ZeroTier/VPN)
    #[serde(default)]
    pub trusted_peers: Vec<String>,
    /// Zero-trust security policy (ships hardened PQ-SSH + strict host-key defaults)
    #[serde(default)]
    pub security: SecurityConfig,
    /// Inner WireGuard pairwise-PSK mesh configuration
    #[serde(default)]
    pub mesh: MeshConfig,
    /// Inner-to-inner causal vault configuration
    #[serde(default)]
    pub vault: VaultConfig,
    /// Formal hopnet exposure and sync configuration
    #[serde(default)]
    pub hopnet: HopnetConfig,
    /// Multigraph link-state routing and topology dashboard configuration
    #[serde(default)]
    pub routing: RoutingConfig,
    /// Enrolled opaque handles served by `hop carrier serve --handle <id>` on this node
    #[serde(default)]
    pub carrier_handles: BTreeMap<String, CarrierHandleConfig>,
    #[serde(default)]
    pub devices: BTreeMap<String, Device>,
}

fn default_max_hops() -> usize {
    DEFAULT_MAX_HOPS
}

impl HopConfig {
    pub fn effective_max_hops(&self) -> usize {
        self.max_hops.clamp(1, 64)
    }

    pub fn self_label(&self) -> String {
        if let Some(s) = &self.self_name
            && !s.trim().is_empty()
        {
            return s.trim().to_string();
        }
        if let Ok(out) = std::process::Command::new("hostname").arg("-s").output()
            && out.status.success()
        {
            let h = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !h.is_empty() {
                return h;
            }
        }
        "local".to_string()
    }

    pub fn is_device_inner(&self, alias: &str) -> bool {
        let is_self = alias == self.self_label();
        match self.devices.get(alias) {
            Some(dev) => dev.is_inner(is_self),
            None => is_self,
        }
    }

    pub fn relay_aliases_for(&self, target: &str) -> Vec<String> {
        let target_is_inner = self.is_device_inner(target);
        let strict_inner = self.security.require_inner_mesh && target_is_inner;
        let is_allowed_relay = |alias: &str| -> bool {
            if alias == target {
                return false;
            }
            if !strict_inner {
                return true;
            }
            // Fail closed: under require_inner_mesh, inner targets may ONLY relay through
            // other `inner` devices that have a valid literal `mesh_ip` (never outer relays).
            self.is_device_inner(alias)
                && self
                    .devices
                    .get(alias)
                    .and_then(Device::clean_mesh_ip)
                    .is_some()
        };
        if let Some(dev) = self.devices.get(target)
            && !dev.via.is_empty()
        {
            return dev
                .via
                .iter()
                .filter(|r| is_allowed_relay(r.as_str()))
                .cloned()
                .collect();
        }
        self.devices
            .iter()
            .filter(|(name, dev)| {
                dev.relay.unwrap_or(false) && is_allowed_relay(name.as_str())
            })
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// Lowercase identifiers (aliases, short DNS labels, full hostnames, IPs) of personal inner/trusted peers.
    pub fn trusted_identifiers(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let self_lbl = self.self_label();
        out.insert(self_lbl.to_ascii_lowercase());

        for (alias, dev) in &self.devices {
            if !dev.is_inner(alias == &self_lbl) {
                continue;
            }
            out.insert(alias.to_ascii_lowercase());
            if let Some(mesh_ip) = dev.clean_mesh_ip() {
                insert_host_variants(&mut out, mesh_ip);
            }
            for h in &dev.hosts {
                insert_host_variants(&mut out, h);
            }
        }
        for peer in &self.trusted_peers {
            insert_host_variants(&mut out, peer);
        }
        out
    }

    /// Literal IPv4/IPv6 addresses configured on inner/trusted devices and `trusted_peers` (plus loopback).
    pub fn trusted_ips(&self) -> BTreeSet<IpAddr> {
        let mut out = BTreeSet::new();
        out.insert(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        out.insert(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));

        let self_lbl = self.self_label();
        for (alias, dev) in &self.devices {
            if !dev.is_inner(alias == &self_lbl) {
                continue;
            }
            if let Some(mesh_ip) = dev.clean_mesh_ip()
                && let Ok(ip) = mesh_ip.parse::<IpAddr>()
            {
                out.insert(ip.to_canonical());
            }
            for h in &dev.hosts {
                if let Ok(ip) = h.trim().parse::<IpAddr>() {
                    out.insert(ip.to_canonical());
                }
            }
        }
        for peer in &self.trusted_peers {
            if let Ok(ip) = peer.trim().parse::<IpAddr>() {
                out.insert(ip.to_canonical());
            }
        }
        for bind in &self.hopnet.bind_ips {
            if let Ok(ip) = bind.trim().parse::<IpAddr>() {
                out.insert(ip.to_canonical());
            }
        }
        out
    }

    /// Returns true if `host` matches any configured inner device `mesh_ip`.
    pub fn is_known_mesh_ip(&self, host: &str) -> bool {
        let trimmed = host.trim();
        let self_lbl = self.self_label();
        self.devices.iter().any(|(alias, dev)| {
            dev.is_inner(alias == &self_lbl) && dev.clean_mesh_ip() == Some(trimmed)
        })
    }
}

/// Parses a `cf://<hostname>` Cloudflare Access SSH host specification.
pub fn parse_cloudflare_host(host: &str) -> Option<&str> {
    let trimmed = host.trim();
    let rest = trimmed
        .strip_prefix("cf://")
        .or_else(|| trimmed.strip_prefix("CF://"))?;
    let clean = rest.trim().trim_end_matches('/');
    (!clean.is_empty()).then_some(clean)
}

/// Produces a DNS-safe 1st-level subdomain label (`a-z`, `0-9`, `-`, max 63 chars).
pub fn slugify_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(63));
    let mut prev_dash = true;
    for ch in raw.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() {
            if out.len() < 63 {
                out.push(lower);
            }
            prev_dash = false;
        } else if !prev_dash && out.len() < 63 {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "app".to_string()
    } else {
        out
    }
}

/// Classifies a host address with awareness of configured inner WireGuard mesh IPs.
pub fn classify_host_transport_with_cfg(cfg: &HopConfig, host: &str) -> &'static str {
    if cfg.is_known_mesh_ip(host) {
        return "inner-wg";
    }
    classify_host_transport(host)
}

/// Classifies a host address into a human transport label (`cloudflare`, `tailscale`, `lan`, `vpn`, or `dns`).
pub fn classify_host_transport(host: &str) -> &'static str {
    if parse_cloudflare_host(host).is_some() {
        return "cloudflare";
    }
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.ends_with(".ts.net") {
        return "tailscale";
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                if o[0] == 100 && (64..=127).contains(&o[1]) {
                    "tailscale"
                } else if o[0] == 192 && o[1] == 168 {
                    "lan"
                } else if o[0] == 10 {
                    "vpn/lan"
                } else if o[0] == 172 && (16..=31).contains(&o[1]) {
                    "vpn/zt"
                } else {
                    "direct-ip"
                }
            }
            IpAddr::V6(v6) => {
                let seg = v6.segments();
                if seg[0] == 0xfd7a && seg[1] == 0x115c && seg[2] == 0xa1e0 {
                    "tailscale"
                } else if (seg[0] & 0xfe00) == 0xfc00 {
                    "vpn"
                } else {
                    "direct-ip"
                }
            }
        };
    }
    "dns"
}

fn insert_host_variants(set: &mut BTreeSet<String>, raw: &str) {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() {
        return;
    }
    set.insert(trimmed.clone());
    if let Some((first, _)) = trimmed.split_once('.')
        && !first.chars().all(|c| c.is_ascii_digit())
    {
        set.insert(first.to_string());
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    /// All candidate addresses (LAN, Tailscale, ZeroTier, DDNS) raced in parallel
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    /// Optional SSH private key path (e.g. `~/.ssh/id_ed25519_relay`)
    #[serde(default)]
    pub identity_file: Option<String>,
    /// Allow this device to serve as a 2-hop / 3-hop `ssh -J` relay node
    #[serde(default)]
    pub relay: Option<bool>,
    /// Optional explicit relay list for reaching this device
    #[serde(default)]
    pub via: Vec<String>,
    /// Auto-attach tmux on interactive ssh
    #[serde(default)]
    pub tmux: Option<bool>,
    /// Prefer Eternal Terminal (`et`) for 1-hop interactive ssh when installed
    #[serde(default)]
    pub use_et: Option<bool>,
    #[serde(default)]
    pub wol_mac: Option<String>,
    #[serde(default)]
    pub wol_via: Option<String>,
    #[serde(default)]
    pub boot_commands: BTreeMap<String, String>,
    /// Whether this device is a personal trusted peer allowed to access exposed private servers
    #[serde(default)]
    pub trusted: Option<bool>,
    /// Explicit trust tier (`"inner"` for trusted PSK mesh nodes, `"outer"` for blind/one-way relays).
    /// When omitted, defaults to `inner` if `trusted = true` (or local self), else `outer`.
    #[serde(default)]
    pub tier: Option<DeviceTier>,
    /// Inner WireGuard pairwise-PSK IP address (e.g. `"10.99.0.1"`). Only honored on `inner` tier devices.
    #[serde(default)]
    pub mesh_ip: Option<String>,
    /// Inner WireGuard public key (base64). Only honored on `inner` tier devices.
    #[serde(default)]
    pub mesh_pubkey: Option<String>,
    /// Optional explicit outer WireGuard endpoint (`host:port`). Defaults to first outer host + `[mesh] listen_port`.
    #[serde(default)]
    pub mesh_endpoint: Option<String>,
    /// Optional per-device SSH KEX policy override (`"pq-strict"`, `"non-nist-pq"`, or `"auto"`).
    #[serde(default)]
    pub kex_policy: Option<String>,
    /// Explicit vault participation role (`"root"`, `"leaf"`, or `"none"`). Requires explicit `tier = "inner"`.
    #[serde(default)]
    pub vault_role: Option<VaultRole>,
    /// Exact item IDs granted to a `vault_role = "leaf"` device (e.g. `["zfs:tank-data"]`). Ignored for outer/root.
    #[serde(default)]
    pub vault_grants: Vec<String>,
    /// Optional dedicated SSH private key path used specifically for vault RPC calls (e.g. forced-command key on a leaf).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_ssh_key: Option<String>,
    /// Optional explicit OS interface binding for probes and SSH dials to this device (e.g. `en0`, `eth0`)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_interface: Option<String>,
    /// Optional list of parallel local egress interfaces to probe toward this device (e.g. `["en7", "en0"]`)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
    /// Optional pinned ML-DSA-65 public key (base64) for verifying link-state records from this device
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lsa_pubkey: Option<String>,
    /// Minimum accepted ML-DSA-65 key epoch for this device (bumped on rotation / quarantine recovery)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lsa_key_epoch: Option<u64>,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServersFile {
    #[serde(default)]
    pub servers: Vec<FleetServerSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetServerSpec {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    pub port: u16,
    #[serde(default = "default_local_host")]
    pub host: String,
    #[serde(default = "default_scheme")]
    pub scheme: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

fn default_local_host() -> String {
    "127.0.0.1".to_string()
}

fn default_scheme() -> String {
    "http".to_string()
}

impl Device {
    pub fn effective_tier(&self, is_self: bool) -> DeviceTier {
        if let Some(t) = self.tier {
            return t;
        }
        if is_self || self.trusted.unwrap_or(false) {
            DeviceTier::Inner
        } else {
            DeviceTier::Outer
        }
    }

    pub fn is_inner(&self, is_self: bool) -> bool {
        self.effective_tier(is_self) == DeviceTier::Inner
    }

    pub fn is_outer(&self, is_self: bool) -> bool {
        self.effective_tier(is_self) == DeviceTier::Outer
    }

    /// Strict vault eligibility: requires EXPLICIT `tier = "inner"` AND explicit `vault_role`.
    /// Never inferred from legacy `trusted = true` or local self.
    pub fn explicit_vault_role(&self) -> VaultRole {
        if self.tier != Some(DeviceTier::Inner) {
            return VaultRole::None;
        }
        self.vault_role.unwrap_or(VaultRole::None)
    }

    pub fn clean_mesh_ip(&self) -> Option<&str> {
        let s = self.mesh_ip.as_deref()?.trim();
        if s.is_empty() || s.parse::<IpAddr>().is_err() {
            return None;
        }
        Some(s)
    }

    pub fn parsed_mesh_ip(&self) -> Result<Option<IpAddr>> {
        let Some(raw) = self.mesh_ip.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        let ip: IpAddr = raw
            .parse()
            .with_context(|| format!("invalid mesh_ip '{raw}' (must be a literal IPv4/IPv6 address)"))?;
        Ok(Some(ip))
    }

    /// Candidate hosts to probe/connect for this device under the active `[security]` policy.
    /// - If `inner` and `security.require_inner_mesh` is true: returns ONLY `mesh_ip` (fail-closed!).
    /// - If `inner` and `mesh_ip` is set: includes `mesh_ip` first followed by outer `hosts`.
    /// - If `outer`: returns only outer `hosts` (never uses `mesh_ip`).
    pub fn effective_hosts(&self, cfg: &HopConfig, is_self: bool) -> Vec<String> {
        if self.is_outer(is_self) {
            return self.hosts.clone();
        }
        if cfg.security.require_inner_mesh {
            return self
                .clean_mesh_ip()
                .map(|ip| vec![ip.to_string()])
                .unwrap_or_default();
        }
        let mut out = Vec::with_capacity(self.hosts.len() + 1);
        if let Some(ip) = self.clean_mesh_ip() {
            out.push(ip.to_string());
        }
        for h in &self.hosts {
            if !out.iter().any(|existing| existing == h) {
                out.push(h.clone());
            }
        }
        out
    }

    pub fn ssh_port(&self) -> u16 {
        self.port.unwrap_or(22)
    }

    pub fn target_spec(&self, host: &str) -> String {
        match &self.user {
            Some(u) if !u.trim().is_empty() => format!("{u}@{host}"),
            _ => host.to_string(),
        }
    }

    pub fn expanded_identity_file(&self) -> Option<String> {
        let raw = self.identity_file.as_deref()?.trim();
        if raw.is_empty() {
            return None;
        }
        if let Some(rest) = raw.strip_prefix("~/")
            && let Some(home) = dirs::home_dir()
        {
            return Some(home.join(rest).display().to_string());
        }
        Some(raw.to_string())
    }

    /// Formats `user@host:path` (or `user@[v6]:path`) for `rsync`.
    pub fn rsync_spec(&self, host: &str, path: &str) -> String {
        let formatted_host = if host.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        format!("{}:{path}", self.target_spec(&formatted_host))
    }
}

/// When running under `sudo` as root, resolves the invoking caller's home directory
/// strictly from `SUDO_UID` / `SUDO_USER` cross-checked against the OS account database.
#[cfg(unix)]
pub fn invoking_user_home() -> Option<PathBuf> {
    let sudo_user = env::var("SUDO_USER").ok()?;
    let sudo_uid = env::var("SUDO_UID").ok()?;
    let user = sudo_user.trim();
    let uid_str = sudo_uid.trim();
    if user.is_empty()
        || user.len() > 64
        || user == "root"
        || uid_str.is_empty()
        || uid_str == "0"
        || !uid_str.bytes().all(|b| b.is_ascii_digit())
        || !user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        let uid_out = std::process::Command::new("/usr/bin/dscl")
            .args([".", "-read", &format!("/Users/{user}"), "UniqueID"])
            .output()
            .ok()?;
        if !uid_out.status.success() {
            return None;
        }
        let actual_uid = String::from_utf8_lossy(&uid_out.stdout)
            .strip_prefix("UniqueID:")?
            .trim()
            .to_string();
        if actual_uid != uid_str {
            return None;
        }
        let out = std::process::Command::new("/usr/bin/dscl")
            .args([".", "-read", &format!("/Users/{user}"), "NFSHomeDirectory"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let dir = text.strip_prefix("NFSHomeDirectory:")?.trim();
        let p = PathBuf::from(dir);
        let meta = fs::symlink_metadata(&p).ok()?;
        (meta.is_dir() && !meta.file_type().is_symlink()).then_some(p)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let raw = fs::read_to_string("/etc/passwd").ok()?;
        for line in raw.lines() {
            let cols: Vec<&str> = line.split(':').collect();
            if cols.len() >= 6 && cols[0] == user && cols[2] == uid_str {
                let p = PathBuf::from(cols[5]);
                let meta = fs::symlink_metadata(&p).ok()?;
                if meta.is_dir() && !meta.file_type().is_symlink() {
                    return Some(p);
                }
            }
        }
        None
    }
}

#[cfg(not(unix))]
pub fn invoking_user_home() -> Option<PathBuf> {
    None
}

pub fn config_path() -> Result<PathBuf> {
    if let Ok(val) = env::var("HOP_CONFIG")
        && !val.trim().is_empty()
    {
        return Ok(PathBuf::from(val.trim()));
    }
    let home = dirs::home_dir().context("could not resolve home directory")?;
    Ok(home.join(".config").join("hop").join("devices.toml"))
}

/// Scoped config loader ONLY for `hop mesh daemon` operations when invoked via `sudo`.
/// Rejects symlinks on `devices.toml` and returns both the parsed config and its resolved mesh directory.
pub fn load_config_for_mesh_daemon() -> Result<(HopConfig, PathBuf)> {
    let primary = config_path()?;
    let resolved = if primary.exists() {
        primary
    } else if let Some(sudo_home) = invoking_user_home() {
        let cand = sudo_home.join(".config").join("hop").join("devices.toml");
        if cand.exists() { cand } else { primary }
    } else {
        primary
    };
    let meta = fs::symlink_metadata(&resolved).with_context(|| {
        format!(
            "hop config not found at {}. Create it with [devices.<alias>] entries.",
            resolved.display()
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!(
            "refusing non-regular or symlink hop config at {}",
            resolved.display()
        );
    }
    let raw = fs::read_to_string(&resolved)
        .with_context(|| format!("failed reading {}", resolved.display()))?;
    let cfg: HopConfig =
        toml::from_str(&raw).with_context(|| format!("invalid TOML in {}", resolved.display()))?;
    let mesh_root = resolved
        .parent()
        .context("could not resolve hop config directory")?
        .join("mesh");
    Ok((cfg, mesh_root))
}

pub fn mesh_psk_path_in(mesh_root: &Path, node_a: &str, node_b: &str) -> PathBuf {
    let (first, second) = if node_a <= node_b {
        (node_a, node_b)
    } else {
        (node_b, node_a)
    };
    let enc_a = encode_alias_component(first);
    let enc_b = encode_alias_component(second);
    mesh_root
        .join("psks")
        .join(format!("{enc_a}--{enc_b}.psk"))
}

pub fn hop_config_dir() -> Result<PathBuf> {
    let cfg = config_path()?;
    cfg.parent()
        .map(Path::to_path_buf)
        .context("could not resolve hop config directory")
}

pub fn mesh_dir() -> Result<PathBuf> {
    Ok(hop_config_dir()?.join("mesh"))
}

pub fn vault_dir() -> Result<PathBuf> {
    Ok(hop_config_dir()?.join("vault"))
}

fn encode_alias_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.as_bytes() {
        if b.is_ascii_lowercase() || b.is_ascii_digit() {
            out.push(*b as char);
        } else {
            out.push_str(&format!("_{b:02x}"));
        }
    }
    out
}

pub fn mesh_psk_path(node_a: &str, node_b: &str) -> Result<PathBuf> {
    let (first, second) = if node_a <= node_b {
        (node_a, node_b)
    } else {
        (node_b, node_a)
    };
    let enc_a = encode_alias_component(first);
    let enc_b = encode_alias_component(second);
    Ok(mesh_dir()?
        .join("psks")
        .join(format!("{enc_a}--{enc_b}.psk")))
}

pub fn cache_dir() -> Result<PathBuf> {
    if let Ok(val) = env::var("HOP_CACHE")
        && !val.trim().is_empty()
    {
        return Ok(PathBuf::from(val.trim()));
    }
    let home = dirs::home_dir().context("could not resolve home directory")?;
    Ok(home.join(".cache").join("hop"))
}

pub fn edges_cache_path() -> Result<PathBuf> {
    Ok(cache_dir()?.join("edges.json"))
}

pub fn direct_routes_path() -> Result<PathBuf> {
    Ok(cache_dir()?.join("direct-routes.json"))
}

pub fn ingress_state_path() -> Result<PathBuf> {
    Ok(cache_dir()?.join("ingress-routes.json"))
}

pub fn ephemeral_servers_path() -> Result<PathBuf> {
    Ok(cache_dir()?.join("ephemeral-servers.json"))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EphemeralServersFile {
    #[serde(default)]
    pub servers: Vec<EphemeralServerRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EphemeralServerRecord {
    pub name: String,
    pub slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(default = "default_local_host")]
    pub host: String,
    pub port: u16,
    #[serde(default = "default_scheme")]
    pub scheme: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    pub created_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_unix: Option<u64>,
}

pub fn load_ephemeral_servers() -> EphemeralServersFile {
    let Ok(path) = ephemeral_servers_path() else {
        return EphemeralServersFile::default();
    };
    let Ok(raw) = fs::read_to_string(path) else {
        return EphemeralServersFile::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn save_ephemeral_servers(file: &EphemeralServersFile) -> Result<()> {
    let path = ephemeral_servers_path()?;
    ensure_parent(&path)?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, serde_json::to_string_pretty(file)?)?;
    fs::rename(&tmp, &path)?;
    Ok(())
}

pub fn servers_config_path() -> Result<PathBuf> {
    let cfg = config_path()?;
    let dir = cfg
        .parent()
        .context("could not resolve hop config directory")?;
    Ok(dir.join("servers.toml"))
}

pub fn load_servers_config() -> Result<ServersFile> {
    let path = servers_config_path()?;
    if !path.is_file() {
        return Ok(ServersFile::default());
    }
    let raw =
        fs::read_to_string(&path).with_context(|| format!("failed reading {}", path.display()))?;
    toml::from_str(&raw).with_context(|| format!("invalid TOML in {}", path.display()))
}

pub fn save_servers_config(file: &ServersFile) -> Result<()> {
    let path = servers_config_path()?;
    ensure_parent(&path)?;
    let text = toml::to_string_pretty(file)?;
    fs::write(&path, text).with_context(|| format!("failed writing {}", path.display()))
}

pub fn load_config() -> Result<HopConfig> {
    let path = config_path()?;
    if !path.is_file() {
        bail!(
            "hop config not found at {}. Create it with [devices.<alias>] entries.",
            path.display()
        );
    }
    let raw =
        fs::read_to_string(&path).with_context(|| format!("failed reading {}", path.display()))?;
    toml::from_str(&raw).with_context(|| format!("invalid TOML in {}", path.display()))
}

pub fn lookup<'a>(cfg: &'a HopConfig, alias: &str) -> Result<&'a Device> {
    cfg.devices.get(alias).with_context(|| {
        let avail: Vec<&str> = cfg.devices.keys().map(String::as_str).collect();
        format!(
            "unknown device '{alias}' (configured: {})",
            if avail.is_empty() {
                "none".to_string()
            } else {
                avail.join(", ")
            }
        )
    })
}

pub fn ensure_parent(path: &Path) -> Result<()> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p)?;
    }
    Ok(())
}
