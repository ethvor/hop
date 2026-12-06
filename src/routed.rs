use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use crate::config::{
    HopConfig, cache_dir, classify_host_transport_with_cfg, ensure_parent, ip_in_cidr, parse_cidr,
};
use crate::connect::build_ssh_command;
use crate::graph::{
    Edge, Route, RouteStep, compute_edge_weight_ms, interface_carrier_up,
    probe_device_hosts_detailed, ranked_acyclic_routes_filtered, save_graph_cache,
};
use crate::lsa::{
    IngestOutcome, LsaEdge, LsaRecord, LsaScope, LsaSummaryEntry, Lsdb, MAX_LSA_BYTES,
    derive_fleet_id, ensure_local_lsa_keypair, is_non_public_ip_host, sign_local_lsa,
    write_private_file,
};
use crate::vault_crypto::hex_encode;

pub const TOPOLOGY_SCHEMA_V2: &str = "hop.topology/v2";
pub const WG_STATUS_FILE: &str = "/var/run/hop/wg-hop-status.json";
const WG_STATUS_MAX_AGE_SECS: u64 = 120;
const EVENT_RING_CAP: usize = 256;
const MAX_HTTP_CONNS: usize = 32;
const MAX_SYNC_LINE_BYTES: usize = MAX_LSA_BYTES + 1024;
const MAX_SYNC_MESSAGES: usize = 1024;
const PEER_SYNC_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(target_os = "macos")]
const ROUTED_LAUNCHD_LABEL: &str = "com.hop.routed";
#[cfg(target_os = "linux")]
const ROUTED_SYSTEMD_UNIT: &str = "hop-routed.service";

/// Optional non-secret per-peer WireGuard/Rosenpass timestamps written by root mesh daemon.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WgStatusProjection {
    pub schema: String,
    pub updated_unix: u64,
    #[serde(default)]
    pub peers: BTreeMap<String, WgPeerStatus>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WgPeerStatus {
    #[serde(default)]
    pub latest_handshake_unix: Option<u64>,
    #[serde(default)]
    pub rosenpass_rotation_unix: Option<u64>,
}

/// Live `hop.topology/v2` snapshot matching Rev 2 schema.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologySnapshotV2 {
    pub schema: String,
    pub cursor: String,
    pub revision: u64,
    pub boot_epoch: u64,
    pub view: String,
    pub fleet_id_prefix: String,
    pub self_node: String,
    pub generated_unix_ms: u64,
    pub expires_unix_ms: u64,
    pub policy: TopologyPolicy,
    pub nodes: Vec<TopologyNodeV2>,
    pub edges: Vec<TopologyEdgeV2>,
    pub preferred_routes: BTreeMap<String, TopologyRouteV2>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologyPolicy {
    pub require_inner_mesh: bool,
    pub rosenpass_required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologyNodeV2 {
    pub alias: String,
    pub tier: String,
    pub relay_enabled: bool,
    pub key_epoch: u64,
    pub lsa_seq: u64,
    pub lsa_sig_alg: String,
    pub lsa_key_id_prefix: String,
    pub lsa_age_ms: Option<u64>,
    pub status: String,
    pub quarantined: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologyEdgeV2 {
    pub edge_id: String,
    pub from: String,
    pub to: String,
    pub scope: String,
    pub transport: String,
    pub underlay: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub egress_binding: Option<String>,
    pub observation_type: String,
    pub failure_class: String,
    pub state: String,
    pub weight_ms: u64,
    pub raw_rtt_ms: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rosenpass_rotation_age_ms: Option<u64>,
    pub measured_age_ms: u64,
    pub expires_in_ms: u64,
    pub origin_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologyRouteV2 {
    pub target: String,
    pub reachable: bool,
    pub protection: String,
    pub total_weight_ms: u64,
    pub total_rtt_ms: f64,
    pub hop_count: usize,
    pub edge_ids: Vec<String>,
    pub path_aliases: Vec<String>,
}

/// Allowlist-built cloud heartbeat projection (`hop.topology.cloud/v2`) for ethvor's private
/// authenticated dashboard (`ethvor.net`): preserves full multigraph weights, parallel transports,
/// Dijkstra preferred routes, and ML-DSA-65 status while stripping literal private IPs and NIC names.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudTopologySnapshot {
    pub schema: String,
    pub cursor: String,
    pub revision: u64,
    pub boot_epoch: u64,
    pub self_node: String,
    pub generated_unix_ms: u64,
    pub expires_unix_ms: u64,
    pub policy: TopologyPolicy,
    pub nodes: Vec<TopologyNodeV2>,
    pub edges: Vec<CloudTopologyEdge>,
    pub preferred_routes: BTreeMap<String, CloudTopologyRoute>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudTopologyEdge {
    pub edge_key: String,
    pub from: String,
    pub to: String,
    pub scope: String,
    pub transport: String,
    pub underlay: String,
    pub observation_type: String,
    pub failure_class: String,
    pub state: String,
    pub weight_ms: u64,
    pub raw_rtt_ms: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rosenpass_rotation_age_ms: Option<u64>,
    pub measured_age_ms: u64,
    pub expires_in_ms: u64,
    pub origin_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudTopologyRoute {
    pub target: String,
    pub reachable: bool,
    pub protection: String,
    pub total_weight_ms: u64,
    pub total_rtt_ms: f64,
    pub hop_count: usize,
    pub path_aliases: Vec<String>,
    pub edge_keys: Vec<String>,
}

/// Allowlist-built redacted snapshot safe for public/cloud dashboards (zero inner IPs/aliases/NICs).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactedTopologySnapshot {
    pub schema: String,
    pub cursor: String,
    pub revision: u64,
    pub boot_epoch: u64,
    pub view: String,
    pub generated_unix_ms: u64,
    pub expires_unix_ms: u64,
    pub summary: RedactedFleetSummary,
    pub outer_nodes: Vec<RedactedNodeSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactedFleetSummary {
    pub total_nodes: usize,
    pub online_nodes: usize,
    pub reachable_targets: usize,
    pub active_edges: usize,
    pub quarantined_nodes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactedNodeSummary {
    pub alias: String,
    pub status: String,
    pub relay_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TopologyDeltaEvent {
    schema: String,
    cursor: String,
    revision: u64,
    boot_epoch: u64,
    generated_unix_ms: u64,
    snapshot: TopologySnapshotV2,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum SyncWireMsg {
    Summary { entries: Vec<LsaSummaryEntry> },
    Lsa { record: Box<LsaRecord> },
    Done,
}

struct SharedState {
    cfg: HopConfig,
    boot_epoch: u64,
    revision: u64,
    lsdb: Lsdb,
    smoothed_rtt: BTreeMap<String, f64>,
    latest_snapshot: TopologySnapshotV2,
    event_ring: VecDeque<(u64, String)>,
}

struct RoutedHub {
    state: RwLock<SharedState>,
    notify: (Mutex<u64>, Condvar),
    http_token: String,
    http_bind: String,
    http_port: u16,
    active_conns: AtomicUsize,
}

/// Reads a single newline-delimited frame bounded to `max_bytes` so an adversarial peer
/// cannot exhaust memory before the 16 KiB LSA size check.
fn read_bounded_line<R: BufRead>(r: &mut R, max_bytes: usize) -> Result<Option<String>> {
    let mut buf = Vec::new();
    let n = r
        .take((max_bytes + 1) as u64)
        .read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        bail!("NDJSON line exceeds {max_bytes} byte bound");
    }
    Ok(Some(String::from_utf8(buf)?))
}

pub fn topology_cache_path() -> Result<PathBuf> {
    Ok(cache_dir()?.join("topology.v2.json"))
}

pub fn routed_token_path() -> Result<PathBuf> {
    Ok(cache_dir()?.join("routed-http.token"))
}

fn read_wg_status_projection() -> Option<WgStatusProjection> {
    let raw = fs::read_to_string(WG_STATUS_FILE).ok()?;
    let proj: WgStatusProjection = serde_json::from_str(&raw).ok()?;
    let now = now_unix();
    if now.saturating_sub(proj.updated_unix) > WG_STATUS_MAX_AGE_SECS {
        return None;
    }
    Some(proj)
}

fn random_hex_token(byte_len: usize) -> Result<String> {
    let rng = SystemRandom::new();
    let mut buf = vec![0u8; byte_len];
    rng.fill(&mut buf)
        .map_err(|_| anyhow::anyhow!("CSPRNG failed"))?;
    Ok(hex_encode(&buf))
}

fn write_token_file(path: &Path, token: &str) -> Result<()> {
    ensure_parent(path)?;
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(token.as_bytes())?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)?;
    Ok(())
}

fn infer_underlay(transport: &str, egress_binding: Option<&str>) -> String {
    if let Some(iface) = egress_binding {
        if iface.starts_with("wl") || iface == "en0" {
            return "wifi".to_string();
        }
        if iface.starts_with("eth") || iface.starts_with("en") || iface.starts_with("nic") {
            return "ethernet".to_string();
        }
    }
    match transport {
        "wg-hop" | "inner-wg" => "overlay".to_string(),
        "tailscale" | "vpn/zt" => "tailscale".to_string(),
        "cloudflare" | "cf" => "cloudflare".to_string(),
        "lan" => "lan".to_string(),
        _ => "unknown".to_string(),
    }
}

/// Probes local outgoing edges, updates EWMA smoothing, and splits them strictly by scope:
/// - `inner_edges`: all outgoing edges (for inner-tier LSAs over `wg-hop`)
/// - `outer_edges`: ONLY outer-safe edges (zero inner targets, zero `10.99.x` or `192.168.x` LAN IPs)
fn measure_local_edges(
    cfg: &HopConfig,
    smoothed: &mut BTreeMap<String, f64>,
) -> (Vec<LsaEdge>, Vec<LsaEdge>) {
    let self_lbl = cfg.self_label();
    let now_ms = now_unix_ms();
    let now_s = now_unix();
    let wg_status = read_wg_status_projection();

    let mut handles = Vec::new();
    for (alias, dev) in &cfg.devices {
        if alias == &self_lbl {
            continue;
        }
        let cfg_c = cfg.clone();
        let alias_c = alias.clone();
        let dev_c = dev.clone();
        handles.push(thread::spawn(move || {
            let hits = probe_device_hosts_detailed(
                &cfg_c,
                &dev_c,
                false,
                Duration::from_millis(850),
            );
            (alias_c, dev_c, hits)
        }));
    }

    let mut inner_edges = Vec::new();
    let mut outer_edges = Vec::new();

    for h in handles {
        let Ok((alias, dev, hits)) = h.join() else {
            continue;
        };
        let target_is_inner = dev.is_inner(false);
        let rp_age_ms = wg_status.as_ref().and_then(|st| {
            let pk = dev.mesh_pubkey.as_deref()?;
            let prefix: String = pk.chars().take(12).collect();
            let ps = st.peers.get(pk).or_else(|| st.peers.get(&prefix))?;
            let rot = ps.rosenpass_rotation_unix?;
            Some(now_s.saturating_sub(rot).saturating_mul(1000))
        });

        for hit in hits {
            let raw_t = classify_host_transport_with_cfg(cfg, &hit.host);
            let transport = match raw_t {
                "inner-wg" => "wg-hop",
                other => other,
            }
            .to_string();
            let iface_tag = hit.egress_binding.as_deref().unwrap_or("auto");
            let edge_id = format!("{self_lbl}->{alias}:{transport}:{iface_tag}:{}", hit.host);
            let prev = smoothed.get(&edge_id).copied();
            let smooth_rtt = match prev {
                Some(old) => ((old * 0.7 + hit.rtt_ms * 0.3) * 10.0).round() / 10.0,
                None => hit.rtt_ms,
            };
            smoothed.insert(edge_id.clone(), smooth_rtt);
            let weight_ms = compute_edge_weight_ms(&transport, smooth_rtt);

            let edge = LsaEdge {
                edge_id,
                to: alias.clone(),
                host: hit.host.clone(),
                transport: transport.clone(),
                underlay: infer_underlay(&transport, hit.egress_binding.as_deref()),
                egress_binding: hit.egress_binding,
                observation_type: hit.observation_type,
                failure_class: "none".to_string(),
                state: "up".to_string(),
                weight_ms,
                raw_rtt_ms: hit.rtt_ms,
                rosenpass_rotation_age_ms: if transport == "wg-hop" { rp_age_ms } else { None },
                measured_unix_ms: now_ms,
            };

            inner_edges.push(edge.clone());

            // Strict two-scope split-horizon: outer LSAs NEVER include inner nodes, wg-hop, or private/LAN/CGNAT IPs
            if !target_is_inner && transport != "wg-hop" && !is_non_public_ip_host(&hit.host) {
                outer_edges.push(edge);
            }
        }
    }

    (inner_edges, outer_edges)
}

/// Decides whether new edge measurements represent a material change worth re-signing & flooding
/// (up/down state flip, `>= max(15%, 5ms)` weight change, or nearing TTL expiry).
fn should_republish_lsa(existing: Option<&LsaRecord>, new_edges: &[LsaEdge], now_s: u64) -> bool {
    let Some(prev) = existing else {
        return true;
    };
    if prev.expires_at_unix.saturating_sub(now_s) <= 35 {
        return true;
    }
    if prev.edges.len() != new_edges.len() {
        return true;
    }
    let prev_map: BTreeMap<&str, &LsaEdge> = prev
        .edges
        .iter()
        .map(|e| (e.edge_id.as_str(), e))
        .collect();
    for ne in new_edges {
        let Some(pe) = prev_map.get(ne.edge_id.as_str()) else {
            return true;
        };
        if pe.state != ne.state {
            return true;
        }
        let diff = ne.weight_ms.abs_diff(pe.weight_ms);
        let pct_thresh = (pe.weight_ms.saturating_mul(15)) / 100;
        if diff >= pct_thresh.max(5) {
            return true;
        }
    }
    false
}

/// Builds a full `hop.topology/v2` snapshot from the verified LSDB at the given `(boot_epoch, revision)`.
pub fn build_topology_snapshot(
    cfg: &HopConfig,
    lsdb: &Lsdb,
    boot_epoch: u64,
    revision: u64,
) -> TopologySnapshotV2 {
    let now_s = now_unix();
    let now_ms = now_unix_ms();
    let self_lbl = cfg.self_label();
    let fleet_id = derive_fleet_id(cfg);
    let fleet_id_prefix: String = fleet_id.chars().take(8).collect();
    let quarantined = lsdb.quarantined_origins(cfg);
    let edge_graph = lsdb.to_edge_graph(cfg);

    let mut nodes = Vec::new();
    for (alias, dev) in &cfg.devices {
        let is_self = alias == &self_lbl;
        let tier = if dev.is_inner(is_self) {
            "inner"
        } else {
            "outer"
        };
        let rec = lsdb
            .get(alias, LsaScope::Inner)
            .or_else(|| lsdb.get(alias, LsaScope::Outer));
        let is_q = quarantined.contains(alias);
        let has_incoming_up = edge_graph.edges.iter().any(|e| e.to == *alias);
        let status = if is_q {
            "quarantined"
        } else if is_self || rec.is_some() || has_incoming_up {
            "online"
        } else {
            "offline"
        };
        nodes.push(TopologyNodeV2 {
            alias: alias.clone(),
            tier: tier.to_string(),
            relay_enabled: dev.relay.unwrap_or(false),
            key_epoch: rec
                .map(|r| r.key_epoch)
                .unwrap_or_else(|| dev.lsa_key_epoch.unwrap_or(1)),
            lsa_seq: rec.map(|r| r.seq).unwrap_or(0),
            lsa_sig_alg: rec
                .map(|r| r.signature_alg.clone())
                .unwrap_or_else(|| "ml-dsa-65".to_string()),
            lsa_key_id_prefix: rec
                .map(|r| r.origin_key_id.chars().take(8).collect())
                .unwrap_or_default(),
            lsa_age_ms: rec.map(|r| now_s.saturating_sub(r.issued_at_unix).saturating_mul(1000)),
            status: status.to_string(),
            quarantined: is_q,
        });
    }

    let mut edges = Vec::new();
    let mut seen_edge_ids = BTreeMap::new();
    for rec in lsdb.records_for_scope(true) {
        if quarantined.contains(&rec.origin) {
            continue;
        }
        let exp_in_ms = rec.expires_at_unix.saturating_sub(now_s).saturating_mul(1000);
        for e in &rec.edges {
            // Prefer inner record if both scopes contain the same edge_id
            if seen_edge_ids.contains_key(&e.edge_id) && rec.scope == LsaScope::Outer {
                continue;
            }
            seen_edge_ids.insert(e.edge_id.clone(), ());
            edges.push(TopologyEdgeV2 {
                edge_id: e.edge_id.clone(),
                from: rec.origin.clone(),
                to: e.to.clone(),
                scope: rec.scope.as_str().to_string(),
                transport: e.transport.clone(),
                underlay: e.underlay.clone(),
                egress_binding: e.egress_binding.clone(),
                observation_type: e.observation_type.clone(),
                failure_class: e.failure_class.clone(),
                state: e.state.clone(),
                weight_ms: e.weight_ms,
                raw_rtt_ms: e.raw_rtt_ms,
                rosenpass_rotation_age_ms: e.rosenpass_rotation_age_ms,
                measured_age_ms: now_ms.saturating_sub(e.measured_unix_ms),
                expires_in_ms: exp_in_ms,
                origin_seq: rec.seq,
            });
        }
    }
    edges.sort_by(|a, b| a.edge_id.cmp(&b.edge_id));

    let max_hops = cfg.effective_max_hops();
    let mut preferred_routes = BTreeMap::new();
    for (alias, dev) in &cfg.devices {
        if alias == &self_lbl {
            continue;
        }
        let target_is_inner = dev.is_inner(false);
        let strict_inner = cfg.security.require_inner_mesh && target_is_inner;
        let allowed_relays = cfg.relay_aliases_for(alias);

        let routes = ranked_acyclic_routes_filtered(
            &edge_graph,
            &self_lbl,
            alias,
            max_hops,
            1,
            |e: &Edge| {
                if quarantined.contains(&e.from) || quarantined.contains(&e.to) {
                    return false;
                }
                let Some(dst_dev) = cfg.devices.get(&e.to) else {
                    return false;
                };
                if e.to != *alias {
                    if strict_inner {
                        if !allowed_relays.iter().any(|r| r == &e.to) {
                            return false;
                        }
                    } else if !dst_dev.relay.unwrap_or(false)
                        && !allowed_relays.iter().any(|r| r == &e.to)
                    {
                        return false;
                    }
                }
                let allowed_hosts = dst_dev.effective_hosts(cfg, e.to == self_lbl);
                allowed_hosts.iter().any(|h| h == &e.host)
            },
        );

        if let Some(best) = routes.into_iter().next() {
            let mut prev = self_lbl.clone();
            let mut route_edge_ids = Vec::with_capacity(best.steps.len());
            let mut total_weight: u64 = 0;
            let mut all_wg_hop = !best.steps.is_empty();
            for (idx, s) in best.steps.iter().enumerate() {
                // Match exact (from, to, host, egress_binding) so parallel NICs never misreport
                if let Some(te) = edges.iter().find(|te| {
                    te.from == prev
                        && te.to == s.alias
                        && te.egress_binding == s.egress_binding
                        && te.edge_id.ends_with(&format!(":{}", s.host))
                }) {
                    if te.transport != "wg-hop" {
                        all_wg_hop = false;
                    }
                    route_edge_ids.push(te.edge_id.clone());
                    total_weight = total_weight.saturating_add(te.weight_ms);
                } else {
                    if classify_host_transport_with_cfg(cfg, &s.host) != "inner-wg" {
                        all_wg_hop = false;
                    }
                    route_edge_ids.push(format!("{prev}->{}:{}", s.alias, s.host));
                    total_weight = total_weight.saturating_add(s.rtt_ms.round() as u64);
                }
                if idx > 0 {
                    total_weight = total_weight.saturating_add(4);
                }
                prev = s.alias.clone();
            }
            let protection = if all_wg_hop {
                if cfg.mesh.rosenpass {
                    "wg-hop+rosenpass"
                } else {
                    "wg-hop"
                }
            } else {
                "pq-ssh"
            };
            preferred_routes.insert(
                alias.clone(),
                TopologyRouteV2 {
                    target: alias.clone(),
                    reachable: true,
                    protection: protection.to_string(),
                    total_weight_ms: total_weight,
                    total_rtt_ms: best.total_rtt_ms,
                    hop_count: best.hop_count(),
                    edge_ids: route_edge_ids,
                    path_aliases: best.steps.iter().map(|s| s.alias.clone()).collect(),
                },
            );
        } else {
            preferred_routes.insert(
                alias.clone(),
                TopologyRouteV2 {
                    target: alias.clone(),
                    reachable: false,
                    protection: if target_is_inner {
                        "wg-hop+rosenpass"
                    } else {
                        "pq-ssh"
                    }
                    .to_string(),
                    total_weight_ms: 0,
                    total_rtt_ms: 0.0,
                    hop_count: 0,
                    edge_ids: Vec::new(),
                    path_aliases: Vec::new(),
                },
            );
        }
    }

    let cursor = format!("{self_lbl}:{boot_epoch}:inner:{revision}");
    let ttl_ms = cfg.routing.lsa_ttl_secs.clamp(30, 300).saturating_mul(1000);
    TopologySnapshotV2 {
        schema: TOPOLOGY_SCHEMA_V2.to_string(),
        cursor,
        revision,
        boot_epoch,
        view: "inner".to_string(),
        fleet_id_prefix,
        self_node: self_lbl,
        generated_unix_ms: now_ms,
        expires_unix_ms: now_ms.saturating_add(ttl_ms),
        policy: TopologyPolicy {
            require_inner_mesh: cfg.security.require_inner_mesh,
            rosenpass_required: cfg.mesh.rosenpass,
        },
        nodes,
        edges,
        preferred_routes,
    }
}

/// Builds a sanitized `hop.topology.cloud/v2` projection from the live `hop routed` daemon
/// or fresh topology cache for authenticated `hop.heartbeat/v1` pushes (zero raw IPs or NIC names).
pub fn load_cloud_topology_projection(cfg: &HopConfig) -> Option<CloudTopologySnapshot> {
    let full = fetch_local_daemon_snapshot(cfg).or_else(load_fresh_topology_cache)?;
    let mut id_to_key: BTreeMap<String, String> = BTreeMap::new();
    let mut bucket_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut edges = Vec::with_capacity(full.edges.len());

    for e in &full.edges {
        let base = format!("{}->{}:{}:{}", e.from, e.to, e.transport, e.underlay);
        let idx = bucket_counts.entry(base.clone()).or_insert(0);
        let key = format!("{base}:{idx}");
        *idx += 1;
        id_to_key.insert(e.edge_id.clone(), key.clone());
        edges.push(CloudTopologyEdge {
            edge_key: key,
            from: e.from.clone(),
            to: e.to.clone(),
            scope: e.scope.clone(),
            transport: e.transport.clone(),
            underlay: e.underlay.clone(),
            observation_type: e.observation_type.clone(),
            failure_class: e.failure_class.clone(),
            state: e.state.clone(),
            weight_ms: e.weight_ms,
            raw_rtt_ms: e.raw_rtt_ms,
            rosenpass_rotation_age_ms: e.rosenpass_rotation_age_ms,
            measured_age_ms: e.measured_age_ms,
            expires_in_ms: e.expires_in_ms,
            origin_seq: e.origin_seq,
        });
    }

    let mut preferred_routes = BTreeMap::new();
    for (target, r) in &full.preferred_routes {
        let edge_keys = r
            .edge_ids
            .iter()
            .filter_map(|id| id_to_key.get(id).cloned())
            .collect();
        preferred_routes.insert(
            target.clone(),
            CloudTopologyRoute {
                target: r.target.clone(),
                reachable: r.reachable,
                protection: r.protection.clone(),
                total_weight_ms: r.total_weight_ms,
                total_rtt_ms: r.total_rtt_ms,
                hop_count: r.hop_count,
                path_aliases: r.path_aliases.clone(),
                edge_keys,
            },
        );
    }

    Some(CloudTopologySnapshot {
        schema: "hop.topology.cloud/v2".to_string(),
        cursor: full.cursor,
        revision: full.revision,
        boot_epoch: full.boot_epoch,
        self_node: full.self_node,
        generated_unix_ms: full.generated_unix_ms,
        expires_unix_ms: full.expires_unix_ms,
        policy: full.policy,
        nodes: full.nodes,
        edges,
        preferred_routes,
    })
}

/// Constructs the cloud/public redacted projection strictly from an explicit allowlist.
/// Never leaks inner aliases, inner IPs, LAN IPs, interface names, or inner edge IDs.
pub fn build_redacted_snapshot(full: &TopologySnapshotV2) -> RedactedTopologySnapshot {
    let outer_nodes: Vec<RedactedNodeSummary> = full
        .nodes
        .iter()
        .filter(|n| n.tier == "outer")
        .map(|n| RedactedNodeSummary {
            alias: n.alias.clone(),
            status: n.status.clone(),
            relay_enabled: n.relay_enabled,
        })
        .collect();
    RedactedTopologySnapshot {
        schema: "hop.topology.redacted/v2".to_string(),
        cursor: format!("redacted:{}:{}", full.boot_epoch, full.revision),
        revision: full.revision,
        boot_epoch: full.boot_epoch,
        view: "redacted".to_string(),
        generated_unix_ms: full.generated_unix_ms,
        expires_unix_ms: full.expires_unix_ms,
        summary: RedactedFleetSummary {
            total_nodes: full.nodes.len(),
            online_nodes: full.nodes.iter().filter(|n| n.status == "online").count(),
            reachable_targets: full
                .preferred_routes
                .values()
                .filter(|r| r.reachable)
                .count(),
            active_edges: full.edges.iter().filter(|e| e.state == "up").count(),
            quarantined_nodes: full.nodes.iter().filter(|n| n.quarantined).count(),
        },
        outer_nodes,
    }
}

fn save_topology_cache(snap: &TopologySnapshotV2) -> Result<()> {
    let path = topology_cache_path()?;
    ensure_parent(&path)?;
    write_private_file(&path, &serde_json::to_vec_pretty(snap)?)?;
    Ok(())
}

/// Syncs verified LSDB records bidirectionally over a single PQ-SSH `hop routed peer-sync` call
/// with strict inner-mesh verification and a hard wall-clock deadline.
fn sync_with_peer_once(
    cfg: &HopConfig,
    peer_alias: &str,
    peer_host: &str,
    scope: LsaScope,
    hub: &Arc<RoutedHub>,
) -> Result<usize> {
    let allow_inner = scope == LsaScope::Inner;
    if allow_inner {
        // Never transmit inner-scope LSAs without verifying active inner WireGuard mesh
        crate::mesh::verify_inner_mesh_active(cfg, peer_alias)?;
        let expected_mesh = cfg
            .devices
            .get(peer_alias)
            .and_then(|d| d.clean_mesh_ip())
            .with_context(|| format!("inner peer '{peer_alias}' missing mesh_ip"))?;
        if peer_host != expected_mesh {
            bail!("refusing inner sync to '{peer_alias}' over non-mesh host '{peer_host}'");
        }
    }
    let route = Route {
        target: peer_alias.to_string(),
        steps: vec![RouteStep {
            alias: peer_alias.to_string(),
            host: peer_host.to_string(),
            rtt_ms: 0.0,
            egress_binding: cfg
                .devices
                .get(peer_alias)
                .and_then(|d| d.bind_interface.clone()),
        }],
        total_rtt_ms: 0.0,
    };

    let mut cmd = build_ssh_command(cfg, &route, false, true)?;
    cmd.args(["hop", "routed", "peer-sync", "--scope", scope.as_str()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn()?;
    let mut stdin = child.stdin.take().context("missing sync stdin")?;
    let stdout = child.stdout.take().context("missing sync stdout")?;

    // Watchdog kills stalled SSH peer-sync children after PEER_SYNC_TIMEOUT
    let done_flag = Arc::new(AtomicBool::new(false));
    let child_arc = Arc::new(Mutex::new(child));
    let done_w = Arc::clone(&done_flag);
    let child_w = Arc::clone(&child_arc);
    let watchdog = thread::spawn(move || {
        let start = Instant::now();
        while !done_w.load(Ordering::Relaxed) && start.elapsed() < PEER_SYNC_TIMEOUT {
            thread::sleep(Duration::from_millis(100));
        }
        if !done_w.load(Ordering::Relaxed)
            && let Ok(mut c) = child_w.lock()
        {
            let _ = c.kill();
        }
    });

    // Send our summary + all our valid records in scope
    let (summary, records) = {
        let guard = hub.state.read().map_err(|_| anyhow::anyhow!("lock poisoned"))?;
        (
            guard.lsdb.summary(allow_inner),
            guard
                .lsdb
                .records_for_scope(allow_inner)
                .into_iter()
                .cloned()
                .collect::<Vec<_>>(),
        )
    };
    let sum_line = serde_json::to_string(&SyncWireMsg::Summary { entries: summary })?;
    let _ = writeln!(stdin, "{sum_line}");
    for r in records {
        if let Ok(line) = serde_json::to_string(&SyncWireMsg::Lsa { record: Box::new(r) }) {
            let _ = writeln!(stdin, "{line}");
        }
    }
    if let Ok(done) = serde_json::to_string(&SyncWireMsg::Done) {
        let _ = writeln!(stdin, "{done}");
    }
    let _ = stdin.flush();
    drop(stdin);

    let mut accepted = 0usize;
    let mut reader = BufReader::new(stdout);
    for _ in 0..MAX_SYNC_MESSAGES {
        let Ok(Some(raw)) = read_bounded_line(&mut reader, MAX_SYNC_LINE_BYTES) else {
            break;
        };
        if raw.trim().is_empty() {
            continue;
        }
        let Ok(msg) = serde_json::from_str::<SyncWireMsg>(&raw) else {
            continue;
        };
        match msg {
            SyncWireMsg::Lsa { record } => {
                let mut guard = hub
                    .state
                    .write()
                    .map_err(|_| anyhow::anyhow!("lock poisoned"))?;
                if let Ok(IngestOutcome::AcceptedNew | IngestOutcome::QuarantinedEquivocation) =
                    guard.lsdb.ingest(cfg, *record, allow_inner)
                {
                    accepted += 1;
                }
            }
            SyncWireMsg::Done => break,
            SyncWireMsg::Summary { .. } => {}
        }
    }
    done_flag.store(true, Ordering::Relaxed);
    if let Ok(mut c) = child_arc.lock() {
        let _ = c.wait();
    }
    let _ = watchdog.join();
    Ok(accepted)
}

/// Verifies that an inbound SSH `peer-sync --scope inner` session arrived strictly over the
/// inner WireGuard mesh subnet (`cfg.mesh.subnet`), matching `hop vault rpc` transport enforcement.
fn verify_inbound_inner_ssh_transport(cfg: &HopConfig) -> Result<()> {
    let Ok(ssh_conn) = std::env::var("SSH_CONNECTION") else {
        // Non-SSH local invocation: require local node to be inner
        if !cfg.is_device_inner(&cfg.self_label()) {
            bail!("outer-tier node cannot serve inner-scope peer-sync");
        }
        return Ok(());
    };
    let parts: Vec<&str> = ssh_conn.split_whitespace().collect();
    if parts.len() < 4 {
        bail!("malformed SSH_CONNECTION for inner peer-sync");
    }
    let client_ip: IpAddr = parts[0]
        .parse()
        .context("invalid client IP in SSH_CONNECTION")?;
    let server_ip: IpAddr = parts[2]
        .parse()
        .context("invalid server IP in SSH_CONNECTION")?;
    let (net, prefix) = parse_cidr(&cfg.mesh.subnet)?;
    if !ip_in_cidr(client_ip, net, prefix) || !ip_in_cidr(server_ip, net, prefix) {
        bail!(
            "refusing inner-scope peer-sync from outer SSH connection ({client_ip} -> {server_ip}, required subnet {})",
            cfg.mesh.subnet
        );
    }
    Ok(())
}

/// Server-side handler for bidirectional LSA exchange over PQ-SSH (`hop routed peer-sync`).
pub fn cmd_routed_peer_sync(cfg: &HopConfig, scope_str: &str) -> Result<()> {
    let scope = match scope_str {
        "inner" => LsaScope::Inner,
        "outer" => LsaScope::Outer,
        other => bail!("invalid --scope '{other}' (expected 'inner' or 'outer')"),
    };
    let allow_inner = scope == LsaScope::Inner;
    if allow_inner {
        verify_inbound_inner_ssh_transport(cfg)?;
    }
    let _ = ensure_local_lsa_keypair(false);
    let mut lsdb = Lsdb::load_with_cached_records(cfg)?;

    // Only re-probe locally if our own LSA for this scope is absent or nearing expiry
    let self_lbl = cfg.self_label();
    let now_s = now_unix();
    let need_local = lsdb
        .get(&self_lbl, scope)
        .is_none_or(|r| r.expires_at_unix.saturating_sub(now_s) <= 45);
    if need_local {
        let mut smoothed = BTreeMap::new();
        let (inner_edges, outer_edges) = measure_local_edges(cfg, &mut smoothed);
        if allow_inner
            && cfg.is_device_inner(&self_lbl)
            && let Ok(rec) = sign_local_lsa(cfg, LsaScope::Inner, inner_edges)
        {
            let _ = lsdb.ingest(cfg, rec, true);
        }
        if let Ok(rec) = sign_local_lsa(cfg, LsaScope::Outer, outer_edges) {
            let _ = lsdb.ingest(cfg, rec, true);
        }
    }

    // Read inbound peer records with strict per-line byte bound
    let stdin = io::stdin().lock();
    let mut reader = BufReader::new(stdin);
    for _ in 0..MAX_SYNC_MESSAGES {
        let Ok(Some(raw)) = read_bounded_line(&mut reader, MAX_SYNC_LINE_BYTES) else {
            break;
        };
        if raw.trim().is_empty() {
            continue;
        }
        let Ok(msg) = serde_json::from_str::<SyncWireMsg>(&raw) else {
            continue;
        };
        match msg {
            SyncWireMsg::Lsa { record } => {
                let _ = lsdb.ingest(cfg, *record, allow_inner);
            }
            SyncWireMsg::Done => break,
            SyncWireMsg::Summary { .. } => {}
        }
    }

    // Emit our verified records in scope back to the caller
    let mut stdout = io::stdout().lock();
    let sum = SyncWireMsg::Summary {
        entries: lsdb.summary(allow_inner),
    };
    writeln!(stdout, "{}", serde_json::to_string(&sum)?)?;
    for rec in lsdb.records_for_scope(allow_inner) {
        let msg = SyncWireMsg::Lsa {
            record: Box::new(rec.clone()),
        };
        writeln!(stdout, "{}", serde_json::to_string(&msg)?)?;
    }
    writeln!(stdout, "{}", serde_json::to_string(&SyncWireMsg::Done)?)?;
    stdout.flush()?;

    // Persist updated verified LSDB records + EdgeGraph + TopologySnapshot cache locally
    lsdb.save_records();
    let eg = lsdb.to_edge_graph(cfg);
    let _ = save_graph_cache(&eg);
    let snap = build_topology_snapshot(cfg, &lsdb, now_unix(), 1);
    let _ = save_topology_cache(&snap);
    Ok(())
}

fn publish_revision(hub: &Arc<RoutedHub>) {
    let new_rev = {
        let Ok(mut guard) = hub.state.write() else {
            return;
        };
        guard.lsdb.prune_expired();
        guard.lsdb.save_records();
        guard.revision = guard.revision.saturating_add(1);
        let snap = build_topology_snapshot(
            &guard.cfg,
            &guard.lsdb,
            guard.boot_epoch,
            guard.revision,
        );
        let eg = guard.lsdb.to_edge_graph(&guard.cfg);
        let _ = save_graph_cache(&eg);
        let _ = save_topology_cache(&snap);

        let evt = TopologyDeltaEvent {
            schema: TOPOLOGY_SCHEMA_V2.to_string(),
            cursor: snap.cursor.clone(),
            revision: snap.revision,
            boot_epoch: snap.boot_epoch,
            generated_unix_ms: snap.generated_unix_ms,
            snapshot: snap.clone(),
        };
        if let Ok(json) = serde_json::to_string(&evt) {
            let rev = guard.revision;
            guard.event_ring.push_back((rev, json));
            while guard.event_ring.len() > EVENT_RING_CAP {
                guard.event_ring.pop_front();
            }
        }
        guard.latest_snapshot = snap;
        guard.revision
    };

    let (lock, cvar) = &hub.notify;
    if let Ok(mut seq) = lock.lock() {
        *seq = new_rev;
        cvar.notify_all();
    }
}

/// Runs the lightweight unprivileged `hop routed` link-state + SSE topology dashboard daemon.
pub fn cmd_routed_run(cfg: &HopConfig) -> Result<()> {
    let (_pk, key_id) = ensure_local_lsa_keypair(false)?;
    let boot_epoch = now_unix();
    let lsdb = Lsdb::load_with_cached_records(cfg)?;
    let initial_snap = build_topology_snapshot(cfg, &lsdb, boot_epoch, 0);

    // Bind listener BEFORE writing the token file so a duplicate daemon cannot clobber a live token
    let bind_addr = format!("{}:{}", cfg.routing.http_bind, cfg.routing.http_port);
    let listener = TcpListener::bind(&bind_addr)
        .with_context(|| format!("failed binding hop routed HTTP/SSE server on {bind_addr}"))?;

    let http_token = random_hex_token(24)?;
    write_token_file(&routed_token_path()?, &http_token)?;

    let hub = Arc::new(RoutedHub {
        state: RwLock::new(SharedState {
            cfg: cfg.clone(),
            boot_epoch,
            revision: 0,
            lsdb,
            smoothed_rtt: BTreeMap::new(),
            latest_snapshot: initial_snap,
            event_ring: VecDeque::with_capacity(EVENT_RING_CAP),
        }),
        notify: (Mutex::new(0), Condvar::new()),
        http_token: http_token.clone(),
        http_bind: cfg.routing.http_bind.clone(),
        http_port: cfg.routing.http_port,
        active_conns: AtomicUsize::new(0),
    });

    let running = Arc::new(AtomicBool::new(true));

    // Spawn bounded local HTTP + SSE dashboard server on configured bind:port (default 127.0.0.1:7781)
    let hub_http = Arc::clone(&hub);
    let run_http = Arc::clone(&running);
    thread::spawn(move || {
        for incoming in listener.incoming() {
            if !run_http.load(Ordering::Relaxed) {
                break;
            }
            if let Ok(mut stream) = incoming {
                let prev = hub_http.active_conns.fetch_add(1, Ordering::AcqRel);
                if prev >= MAX_HTTP_CONNS {
                    hub_http.active_conns.fetch_sub(1, Ordering::AcqRel);
                    let _ = write_http_resp(
                        &mut stream,
                        "503 Service Unavailable",
                        "application/json",
                        None,
                        br#"{"error":"too_many_connections"}"#,
                    );
                    continue;
                }
                let h = Arc::clone(&hub_http);
                if thread::Builder::new()
                    .spawn(move || {
                        let _ = handle_http_client(stream, &h);
                        h.active_conns.fetch_sub(1, Ordering::AcqRel);
                    })
                    .is_err()
                {
                    hub_http.active_conns.fetch_sub(1, Ordering::AcqRel);
                }
            }
        }
    });

    eprintln!(
        "[hop routed] node={} key_id={key_id} boot={boot_epoch} http=http://{bind_addr}/",
        cfg.self_label()
    );

    let probe_interval = Duration::from_secs(cfg.routing.probe_interval_secs.clamp(5, 120));
    let mut last_probe = Instant::now() - probe_interval;
    let mut last_carrier_state: BTreeMap<String, bool> = BTreeMap::new();
    let mut peer_offset: usize = 0;

    // Main lightweight event loop: 1s carrier check + periodic lock-free probe & parallel peer sync
    while running.load(Ordering::Relaxed) {
        let mut carrier_changed = false;
        for iface in &cfg.routing.egress_interfaces {
            let up = interface_carrier_up(iface);
            if last_carrier_state.insert(iface.clone(), up) != Some(up) {
                carrier_changed = true;
            }
        }

        if carrier_changed || last_probe.elapsed() >= probe_interval {
            last_probe = Instant::now();
            let mut changed = false;

            // Prune expired records first so expired remote routes never linger as reachable
            if let Ok(mut guard) = hub.state.write()
                && guard.lsdb.prune_expired() > 0
            {
                changed = true;
            }

            // 1. Measure local outgoing parallel edges LOCK-FREE (never block HTTP/SSE readers)
            let (cfg_snap, mut sm_snap) = {
                let Ok(guard) = hub.state.read() else {
                    break;
                };
                (guard.cfg.clone(), guard.smoothed_rtt.clone())
            };
            let (inner_edges, outer_edges) = measure_local_edges(&cfg_snap, &mut sm_snap);

            let now_s = now_unix();
            let self_lbl = cfg.self_label();
            let self_is_inner = cfg.is_device_inner(&self_lbl);

            {
                let Ok(mut guard) = hub.state.write() else {
                    break;
                };
                guard.smoothed_rtt = sm_snap;
                let st = &mut *guard;
                if self_is_inner
                    && should_republish_lsa(
                        st.lsdb.get(&self_lbl, LsaScope::Inner),
                        &inner_edges,
                        now_s,
                    )
                    && let Ok(rec) = sign_local_lsa(&st.cfg, LsaScope::Inner, inner_edges)
                    && let Ok(IngestOutcome::AcceptedNew) = st.lsdb.ingest(&st.cfg, rec, true)
                {
                    changed = true;
                }
                if should_republish_lsa(
                    st.lsdb.get(&self_lbl, LsaScope::Outer),
                    &outer_edges,
                    now_s,
                ) && let Ok(rec) = sign_local_lsa(&st.cfg, LsaScope::Outer, outer_edges)
                    && let Ok(IngestOutcome::AcceptedNew) = st.lsdb.ingest(&st.cfg, rec, true)
                {
                    changed = true;
                }
            }

            // 2. Outbound parallel bidirectional sync with rotating window of up to 3 peers
            // so down preferred peers can never starve reachable peers later in the list.
            let sync_peers = select_control_peers(cfg);
            if !sync_peers.is_empty() {
                let count = sync_peers.len().min(3);
                let mut batch = Vec::with_capacity(count);
                for i in 0..count {
                    batch.push(sync_peers[(peer_offset + i) % sync_peers.len()].clone());
                }
                peer_offset = (peer_offset + count) % sync_peers.len();

                let mut handles = Vec::with_capacity(batch.len());
                for (p_alias, p_host, scope) in batch {
                    let cfg_c = cfg.clone();
                    let hub_c = Arc::clone(&hub);
                    handles.push(thread::spawn(move || {
                        sync_with_peer_once(&cfg_c, &p_alias, &p_host, scope, &hub_c).unwrap_or(0)
                    }));
                }
                for h in handles {
                    if h.join().ok().is_some_and(|n| n > 0) {
                        changed = true;
                    }
                }
            }

            // Pick up any newly synced records OR quarantine flags written by inbound peer-sync RPCs
            if let Ok(disk_lsdb) = Lsdb::load_with_cached_records(cfg)
                && let Ok(mut guard) = hub.state.write()
            {
                let st = &mut *guard;
                let before_q = st.lsdb.quarantined_origins(&st.cfg);
                st.lsdb.merge_and_save_hwm();
                if st.lsdb.quarantined_origins(&st.cfg) != before_q {
                    changed = true;
                }
                for rec in disk_lsdb.records_for_scope(true) {
                    let allow_in = rec.scope == LsaScope::Inner;
                    if let Ok(IngestOutcome::AcceptedNew | IngestOutcome::QuarantinedEquivocation) =
                        st.lsdb.ingest(&st.cfg, rec.clone(), allow_in)
                    {
                        changed = true;
                    }
                }
            }

            // Always publish revision 1 on startup or whenever state changed
            let is_first = hub.state.read().is_ok_and(|g| g.revision == 0);
            if changed || is_first {
                publish_revision(&hub);
            }
        }

        thread::sleep(Duration::from_secs(1));
    }

    Ok(())
}

fn select_control_peers(cfg: &HopConfig) -> Vec<(String, String, LsaScope)> {
    let self_lbl = cfg.self_label();
    let self_is_inner = cfg.is_device_inner(&self_lbl);
    let mut ordered = Vec::new();
    let mut seen = BTreeMap::new();

    for alias in &cfg.routing.control_peers {
        if alias != &self_lbl
            && let Some(dev) = cfg.devices.get(alias)
        {
            let is_in = self_is_inner && dev.is_inner(false);
            // Inner sync strictly requires mesh_ip (never fall back to outer host)
            let host = if is_in {
                dev.clean_mesh_ip().map(str::to_string)
            } else {
                dev.effective_hosts(cfg, false).into_iter().next()
            };
            if let Some(h) = host {
                seen.insert(alias.clone(), ());
                ordered.push((
                    alias.clone(),
                    h,
                    if is_in {
                        LsaScope::Inner
                    } else {
                        LsaScope::Outer
                    },
                ));
            }
        }
    }

    // Add enrolled relays + inner peers automatically so zero manual control_peers config is required
    for (alias, dev) in &cfg.devices {
        if alias == &self_lbl || seen.contains_key(alias) {
            continue;
        }
        let is_in = self_is_inner && dev.is_inner(false);
        if !dev.relay.unwrap_or(false) && !is_in {
            continue;
        }
        let host = if is_in {
            dev.clean_mesh_ip().map(str::to_string)
        } else {
            dev.effective_hosts(cfg, false).into_iter().next()
        };
        if let Some(h) = host {
            ordered.push((
                alias.clone(),
                h,
                if is_in {
                    LsaScope::Inner
                } else {
                    LsaScope::Outer
                },
            ));
        }
    }
    ordered
}

fn read_http_request_head(stream: &mut TcpStream) -> Result<String> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    while buf.len() < 8192 {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn host_header_allowed(hub: &RoutedHub, host_hdr: Option<&str>) -> bool {
    let Some(raw) = host_hdr.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let port = hub.http_port;
    let bound = format!("{}:{port}", hub.http_bind);
    let allowed = [
        bound.as_str(),
        hub.http_bind.as_str(),
        &format!("127.0.0.1:{port}"),
        "127.0.0.1",
        &format!("localhost:{port}"),
        "localhost",
        &format!("[::1]:{port}"),
        "[::1]",
    ];
    allowed.iter().any(|a| raw.eq_ignore_ascii_case(a))
}

fn handle_http_client(mut stream: TcpStream, hub: &Arc<RoutedHub>) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let req_str = read_http_request_head(&mut stream)?;
    if req_str.is_empty() {
        return Ok(());
    }
    let mut lines = req_str.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("/");
    if method != "GET" {
        return write_http_resp(
            &mut stream,
            "405 Method Not Allowed",
            "text/plain",
            None,
            b"Method Not Allowed",
        );
    }

    let mut host_header: Option<String> = None;
    let mut sec_fetch_site: Option<String> = None;
    let mut auth_header: Option<String> = None;
    let mut cookie_header: Option<String> = None;
    let mut last_event_id: Option<String> = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            match kl.as_str() {
                "host" => host_header = Some(val),
                "sec-fetch-site" => sec_fetch_site = Some(val),
                "authorization" => auth_header = Some(val),
                "cookie" => cookie_header = Some(val),
                "last-event-id" => last_event_id = Some(val),
                _ => {}
            }
        }
    }

    // Reject DNS rebinding & cross-site requests strictly
    if !host_header_allowed(hub, host_header.as_deref()) {
        return write_http_resp(
            &mut stream,
            "403 Forbidden",
            "application/json",
            None,
            br#"{"error":"invalid_host"}"#,
        );
    }
    if let Some(ref sfs) = sec_fetch_site
        && !matches!(sfs.to_ascii_lowercase().as_str(), "same-origin" | "none")
    {
        return write_http_resp(
            &mut stream,
            "403 Forbidden",
            "application/json",
            None,
            br#"{"error":"cross_site_forbidden"}"#,
        );
    }

    let (path, query) = raw_target.split_once('?').unwrap_or((raw_target, ""));
    let query_token = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("token="));

    // Authenticated bootstrap: GET /?token=<valid_token> sets HttpOnly SameSite=Strict cookie and redirects to /
    if (path == "/" || path == "/index.html")
        && let Some(tok) = query_token
        && constant_time_eq(tok.trim().as_bytes(), hub.http_token.as_bytes())
    {
        let cookie = format!(
            "hop_sid={}; HttpOnly; SameSite=Strict; Path=/",
            hub.http_token
        );
        let hdr = format!(
            "HTTP/1.1 302 Found\r\nLocation: /\r\nSet-Cookie: {cookie}\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(hdr.as_bytes())?;
        stream.flush()?;
        return Ok(());
    }

    let authed = is_http_authorized(&hub.http_token, auth_header.as_deref(), cookie_header.as_deref());
    if path == "/" || path == "/index.html" {
        if !authed {
            return write_http_resp(
                &mut stream,
                "401 Unauthorized",
                "text/html; charset=utf-8",
                None,
                UNLOCK_HTML.as_bytes(),
            );
        }
        return write_http_resp(
            &mut stream,
            "200 OK",
            "text/html; charset=utf-8",
            None,
            DASHBOARD_HTML.as_bytes(),
        );
    }

    if !authed {
        return write_http_resp(
            &mut stream,
            "401 Unauthorized",
            "application/json",
            None,
            br#"{"error":"unauthorized"}"#,
        );
    }

    match path {
        "/v1/topology/snapshot" => {
            let snap = hub
                .state
                .read()
                .map_err(|_| anyhow::anyhow!("lock poisoned"))?
                .latest_snapshot
                .clone();
            let body = if query.split('&').any(|kv| kv == "view=redacted") {
                serde_json::to_vec(&build_redacted_snapshot(&snap))?
            } else {
                serde_json::to_vec(&snap)?
            };
            write_http_resp(&mut stream, "200 OK", "application/json", None, &body)
        }
        "/v1/routes" => {
            let snap = hub
                .state
                .read()
                .map_err(|_| anyhow::anyhow!("lock poisoned"))?
                .latest_snapshot
                .clone();
            let target = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("target="))
                .unwrap_or("");
            let body = if target.is_empty() {
                serde_json::to_vec(&snap.preferred_routes)?
            } else {
                serde_json::to_vec(&snap.preferred_routes.get(target))?
            };
            write_http_resp(&mut stream, "200 OK", "application/json", None, &body)
        }
        "/v1/topology/events" => {
            let redacted_view = query.split('&').any(|kv| kv == "view=redacted");
            let query_cursor = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("cursor="))
                .map(str::to_string)
                .or(last_event_id);
            stream_topology_sse(stream, hub, query_cursor.as_deref(), redacted_view)
        }
        _ => write_http_resp(
            &mut stream,
            "404 Not Found",
            "application/json",
            None,
            br#"{"error":"not_found"}"#,
        ),
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_http_authorized(expected: &str, auth: Option<&str>, cookie: Option<&str>) -> bool {
    if let Some(a) = auth
        && let Some(tok) = a.strip_prefix("Bearer ")
        && constant_time_eq(tok.trim().as_bytes(), expected.as_bytes())
    {
        return true;
    }
    if let Some(c) = cookie {
        for part in c.split(';') {
            if let Some(val) = part.trim().strip_prefix("hop_sid=")
                && constant_time_eq(val.trim().as_bytes(), expected.as_bytes())
            {
                return true;
            }
        }
    }
    false
}

fn write_http_resp(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    set_cookie: Option<&str>,
    body: &[u8],
) -> Result<()> {
    let mut hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(c) = set_cookie {
        hdr.push_str(&format!("Set-Cookie: {c}\r\n"));
    }
    hdr.push_str("\r\n");
    stream.write_all(hdr.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;
    Ok(())
}

fn parse_sse_cursor(cur: &str, expected_boot: u64) -> Option<u64> {
    let parts: Vec<&str> = cur.trim().split(':').collect();
    match parts.as_slice() {
        [_, boot_s, _, rev_s] => {
            if boot_s.parse::<u64>().ok() == Some(expected_boot) {
                rev_s.parse::<u64>().ok()
            } else {
                None
            }
        }
        [boot_s, rev_s] => {
            if boot_s.parse::<u64>().ok() == Some(expected_boot) {
                rev_s.parse::<u64>().ok()
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Atomic initial snapshot + ordered SSE event stream keyed by opaque `(node:boot_epoch:view:rev)` cursor.
fn stream_topology_sse(
    mut stream: TcpStream,
    hub: &Arc<RoutedHub>,
    client_cursor: Option<&str>,
    redacted_view: bool,
) -> Result<()> {
    stream.set_read_timeout(None)?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    stream.write_all(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\nX-Accel-Buffering: no\r\n\r\n",
    )?;
    stream.flush()?;

    // Atomically read initial snapshot & cursor
    let (mut last_sent_rev, boot_epoch, self_node, init_payload) = {
        let guard = hub
            .state
            .read()
            .map_err(|_| anyhow::anyhow!("lock poisoned"))?;
        let snap = guard.latest_snapshot.clone();
        let json = if redacted_view {
            serde_json::to_string(&build_redacted_snapshot(&snap))?
        } else {
            serde_json::to_string(&snap)?
        };
        (snap.revision, guard.boot_epoch, snap.self_node.clone(), json)
    };
    let view_label = if redacted_view { "redacted" } else { "inner" };
    let make_id = |rev: u64| format!("{self_node}:{boot_epoch}:{view_label}:{rev}");

    // If client supplied a cursor from the SAME boot_epoch still inside our ring buffer, replay deltas;
    // otherwise emit a fresh atomic `event: snapshot` so restarts or lagged clients resync cleanly.
    let mut replayed = false;
    if !redacted_view
        && let Some(cur) = client_cursor
        && let Some(client_rev) = parse_sse_cursor(cur, boot_epoch)
    {
        let guard = hub
            .state
            .read()
            .map_err(|_| anyhow::anyhow!("lock poisoned"))?;
        let oldest_in_ring = guard.event_ring.front().map(|(r, _)| *r).unwrap_or(u64::MAX);
        if client_rev >= oldest_in_ring.saturating_sub(1) && client_rev <= guard.revision {
            let to_send: Vec<(u64, String)> = guard
                .event_ring
                .iter()
                .filter(|(r, _)| *r > client_rev)
                .cloned()
                .collect();
            drop(guard);
            for (r, payload) in to_send {
                write!(
                    stream,
                    "id: {}\nevent: delta\ndata: {payload}\n\n",
                    make_id(r)
                )?;
                last_sent_rev = r;
            }
            stream.flush()?;
            replayed = true;
        }
    }

    if !replayed {
        write!(
            stream,
            "id: {}\nevent: snapshot\ndata: {init_payload}\n\n",
            make_id(last_sent_rev)
        )?;
        stream.flush()?;
    }

    // Stream live updates as soon as new revisions publish; emit 15s keepalive comments
    loop {
        let (lock, cvar) = &hub.notify;
        let current_seq = {
            let guard = lock.lock().map_err(|_| anyhow::anyhow!("lock poisoned"))?;
            if *guard <= last_sent_rev {
                let (g, _) = cvar
                    .wait_timeout(guard, Duration::from_secs(15))
                    .map_err(|_| anyhow::anyhow!("condvar poisoned"))?;
                *g
            } else {
                *guard
            }
        };

        if current_seq <= last_sent_rev {
            if stream.write_all(b": keepalive\n\n").is_err() || stream.flush().is_err() {
                break;
            }
            continue;
        }

        if redacted_view {
            let snap = hub
                .state
                .read()
                .map_err(|_| anyhow::anyhow!("lock poisoned"))?
                .latest_snapshot
                .clone();
            let payload = serde_json::to_string(&build_redacted_snapshot(&snap))?;
            if write!(
                stream,
                "id: {}\nevent: snapshot\ndata: {payload}\n\n",
                make_id(snap.revision)
            )
            .is_err()
                || stream.flush().is_err()
            {
                break;
            }
            last_sent_rev = snap.revision;
            continue;
        }

        let batch: Vec<(u64, String)> = {
            let guard = hub
                .state
                .read()
                .map_err(|_| anyhow::anyhow!("lock poisoned"))?;
            guard
                .event_ring
                .iter()
                .filter(|(r, _)| *r > last_sent_rev)
                .cloned()
                .collect()
        };
        if batch.is_empty() {
            let snap = hub
                .state
                .read()
                .map_err(|_| anyhow::anyhow!("lock poisoned"))?
                .latest_snapshot
                .clone();
            let payload = serde_json::to_string(&snap)?;
            if write!(
                stream,
                "id: {}\nevent: snapshot\ndata: {payload}\n\n",
                make_id(snap.revision)
            )
            .is_err()
                || stream.flush().is_err()
            {
                break;
            }
            last_sent_rev = snap.revision;
        } else {
            for (r, payload) in batch {
                if write!(
                    stream,
                    "id: {}\nevent: delta\ndata: {payload}\n\n",
                    make_id(r)
                )
                .is_err()
                {
                    return Ok(());
                }
                last_sent_rev = r;
            }
            if stream.flush().is_err() {
                break;
            }
        }
    }
    Ok(())
}

/// CLI `hop graph [--json] [--watch] [--redacted]`:
/// Reads live topology from running `hop routed` (or fresh local snapshot if daemon is stopped).
pub fn cmd_graph(cfg: &HopConfig, as_json: bool, watch: bool, redacted: bool) -> Result<()> {
    if watch {
        return cmd_graph_watch(cfg, redacted);
    }

    let snap = match fetch_local_daemon_snapshot(cfg).or_else(load_fresh_topology_cache) {
        Some(s) => s,
        None => {
            // Live one-shot fallback when hop routed is not running
            let mut lsdb = Lsdb::load_with_cached_records(cfg)?;
            let _ = ensure_local_lsa_keypair(false);
            let mut sm = BTreeMap::new();
            let (inner_e, outer_e) = measure_local_edges(cfg, &mut sm);
            if cfg.is_device_inner(&cfg.self_label())
                && let Ok(rec) = sign_local_lsa(cfg, LsaScope::Inner, inner_e)
            {
                let _ = lsdb.ingest(cfg, rec, true);
            }
            if let Ok(rec) = sign_local_lsa(cfg, LsaScope::Outer, outer_e) {
                let _ = lsdb.ingest(cfg, rec, true);
            }
            build_topology_snapshot(cfg, &lsdb, now_unix(), 1)
        }
    };

    if redacted {
        println!("{}", serde_json::to_string_pretty(&build_redacted_snapshot(&snap))?);
        return Ok(());
    }
    if as_json {
        println!("{}", serde_json::to_string_pretty(&snap)?);
        return Ok(());
    }

    println!(
        "hop graph  node={}  rev={}  nodes={}  edges={}  cursor={}",
        snap.self_node,
        snap.revision,
        snap.nodes.len(),
        snap.edges.len(),
        snap.cursor
    );
    println!();
    println!("  PREFERRED ROUTES:");
    for (target, r) in &snap.preferred_routes {
        if r.reachable {
            println!(
                "    {:<14} {:<30} weight={}ms  rtt={:.1}ms  ({})",
                target,
                r.path_aliases.join(" -> "),
                r.total_weight_ms,
                r.total_rtt_ms,
                r.protection
            );
        } else {
            println!("    {:<14} unreachable", target);
        }
    }
    Ok(())
}

fn fetch_local_daemon_snapshot(cfg: &HopConfig) -> Option<TopologySnapshotV2> {
    let token = fs::read_to_string(routed_token_path().ok()?).ok()?;
    let addr = format!("{}:{}", cfg.routing.http_bind, cfg.routing.http_port);
    let mut stream = TcpStream::connect_timeout(&addr.parse().ok()?, Duration::from_millis(350)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    write!(
        stream,
        "GET /v1/topology/snapshot HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        token.trim()
    )
    .ok()?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).ok()?;
    let text = String::from_utf8_lossy(&raw);
    let (_, body) = text.split_once("\r\n\r\n")?;
    serde_json::from_str::<TopologySnapshotV2>(body).ok()
}

fn load_fresh_topology_cache() -> Option<TopologySnapshotV2> {
    let raw = fs::read_to_string(topology_cache_path().ok()?).ok()?;
    let snap: TopologySnapshotV2 = serde_json::from_str(&raw).ok()?;
    if snap.expires_unix_ms > now_unix_ms() {
        Some(snap)
    } else {
        None
    }
}

fn cmd_graph_watch(cfg: &HopConfig, redacted: bool) -> Result<()> {
    let token = fs::read_to_string(routed_token_path()?)
        .context("hop routed is not running (missing routed-http.token); start with `hop routed run` or `hop routed install`")?;
    let addr = format!("{}:{}", cfg.routing.http_bind, cfg.routing.http_port);
    let mut stream = TcpStream::connect(&addr)
        .with_context(|| format!("failed connecting to hop routed at http://{addr}"))?;
    let path = if redacted {
        "/v1/topology/events?view=redacted"
    } else {
        "/v1/topology/events"
    };
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {}\r\nAccept: text/event-stream\r\n\r\n",
        token.trim()
    )?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    // Skip HTTP response headers
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
    }
    // Emit NDJSON for every SSE `data: ...` payload
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        if let Some(data) = line.strip_prefix("data: ") {
            let trimmed = data.trim();
            if redacted {
                if let Ok(snap) = serde_json::from_str::<TopologySnapshotV2>(trimmed) {
                    println!("{}", serde_json::to_string(&build_redacted_snapshot(&snap))?);
                } else if let Ok(evt) = serde_json::from_str::<TopologyDeltaEvent>(trimmed) {
                    println!(
                        "{}",
                        serde_json::to_string(&build_redacted_snapshot(&evt.snapshot))?
                    );
                }
            } else {
                println!("{trimmed}");
            }
        }
    }
    Ok(())
}

/// Generates (or prints) this node's ML-DSA-65 LSA signing public key.
pub fn cmd_routed_keygen(force: bool, as_json: bool) -> Result<()> {
    let (pk_b64, key_id) = ensure_local_lsa_keypair(force)?;
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "algorithm": "ml-dsa-65",
                "key_id": key_id,
                "lsa_pubkey": pk_b64,
            }))?
        );
    } else {
        println!("key_id = \"{key_id}\"");
        println!("lsa_pubkey = \"{pk_b64}\"");
    }
    Ok(())
}

/// Lightweight unprivileged daemon service install/uninstall/status (macOS LaunchAgent / Linux systemd).
pub fn cmd_routed_service(cfg: &HopConfig, action: &str) -> Result<()> {
    let hop_bin = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("hop"));
    #[cfg(target_os = "macos")]
    {
        let home = dirs::home_dir().context("cannot determine home directory")?;
        let plist = home
            .join("Library/LaunchAgents")
            .join(format!("{ROUTED_LAUNCHD_LABEL}.plist"));
        let uid_out = Command::new("/usr/bin/id").arg("-u").output()?;
        let uid = String::from_utf8_lossy(&uid_out.stdout).trim().to_string();
        let domain = format!("gui/{uid}");
        match action {
            "install" => {
                ensure_parent(&plist)?;
                let log_dir = cache_dir()?;
                fs::create_dir_all(&log_dir)?;
                let content = format!(
                    r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>{ROUTED_LAUNCHD_LABEL}</string>
  <key>ProgramArguments</key><array>
    <string>{}</string><string>routed</string><string>run</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>{}/routed.log</string>
  <key>StandardErrorPath</key><string>{}/routed.log</string>
</dict></plist>
"#,
                    hop_bin.display(),
                    log_dir.display(),
                    log_dir.display()
                );
                fs::write(&plist, content)?;
                let _ = Command::new("launchctl")
                    .args(["bootout", &domain, &plist.display().to_string()])
                    .status();
                let st = Command::new("launchctl")
                    .args(["bootstrap", &domain, &plist.display().to_string()])
                    .status()?;
                if !st.success() {
                    bail!("launchctl bootstrap failed for {ROUTED_LAUNCHD_LABEL}");
                }
                println!(
                    "Installed and started {ROUTED_LAUNCHD_LABEL} (dashboard: http://{}:{}/)",
                    cfg.routing.http_bind, cfg.routing.http_port
                );
            }
            "uninstall" => {
                let _ = Command::new("launchctl")
                    .args(["bootout", &domain, &plist.display().to_string()])
                    .status();
                let _ = fs::remove_file(&plist);
                println!("Removed {ROUTED_LAUNCHD_LABEL}");
            }
            "status" => {
                let up = fetch_local_daemon_snapshot(cfg).is_some();
                println!(
                    "{ROUTED_LAUNCHD_LABEL}: installed={} running={} url=http://{}:{}/",
                    plist.is_file(),
                    up,
                    cfg.routing.http_bind,
                    cfg.routing.http_port
                );
            }
            _ => bail!("unknown routed service action '{action}'"),
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let is_root = Command::new("/usr/bin/id")
            .arg("-u")
            .output()
            .ok()
            .is_some_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "0");
        let unit_path = if is_root {
            PathBuf::from(format!("/etc/systemd/system/{ROUTED_SYSTEMD_UNIT}"))
        } else {
            dirs::home_dir()
                .context("cannot determine home directory")?
                .join(".config/systemd/user")
                .join(ROUTED_SYSTEMD_UNIT)
        };
        let sc = |args: &[&str]| -> Result<bool> {
            let mut cmd = Command::new("systemctl");
            if !is_root {
                cmd.arg("--user");
            }
            Ok(cmd.args(args).status()?.success())
        };
        match action {
            "install" => {
                if is_root {
                    use std::os::unix::fs::MetadataExt;
                    let meta = fs::metadata(&hop_bin).with_context(|| {
                        format!("failed inspecting {}", hop_bin.display())
                    })?;
                    if meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
                        bail!(
                            "refusing to install root systemd unit for non-root or writable binary {} (install root-owned 0755 binary to /usr/local/bin/hop first)",
                            hop_bin.display()
                        );
                    }
                }
                ensure_parent(&unit_path)?;
                let unit = format!(
                    "[Unit]\nDescription=hop multigraph link-state routing daemon\nAfter=network-online.target\n\n[Service]\nExecStart=\"{}\" routed run\nRestart=always\nRestartSec=3\n\n[Install]\nWantedBy={}\n",
                    hop_bin.display(),
                    if is_root { "multi-user.target" } else { "default.target" }
                );
                fs::write(&unit_path, unit)?;
                let _ = sc(&["daemon-reload"]);
                if !sc(&["enable", "--now", ROUTED_SYSTEMD_UNIT])? {
                    bail!("systemctl enable --now {ROUTED_SYSTEMD_UNIT} failed");
                }
                println!(
                    "Installed and started {ROUTED_SYSTEMD_UNIT} (dashboard: http://{}:{}/)",
                    cfg.routing.http_bind, cfg.routing.http_port
                );
            }
            "uninstall" => {
                let _ = sc(&["disable", "--now", ROUTED_SYSTEMD_UNIT]);
                let _ = fs::remove_file(&unit_path);
                let _ = sc(&["daemon-reload"]);
                println!("Removed {ROUTED_SYSTEMD_UNIT}");
            }
            "status" => {
                let up = fetch_local_daemon_snapshot(cfg).is_some();
                println!(
                    "{ROUTED_SYSTEMD_UNIT}: installed={} running={} url=http://{}:{}/",
                    unit_path.is_file(),
                    up,
                    cfg.routing.http_bind,
                    cfg.routing.http_port
                );
            }
            _ => bail!("unknown routed service action '{action}'"),
        }
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (cfg, action, hop_bin);
        bail!("routed service install is supported on macOS and Linux")
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

const UNLOCK_HTML: &str = r##"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>hop topology auth</title>
<style>body{background:#0b0f14;color:#e6edf3;font:14px ui-monospace,monospace;display:grid;place-items:center;height:100vh;margin:0}
form{background:#121923;border:1px solid #1f2c3d;padding:24px;border-radius:8px;display:flex;flex-direction:column;gap:12px;width:360px}
input{background:#0b0f14;color:#e6edf3;border:1px solid #1f2c3d;padding:8px;border-radius:4px;font:inherit}
button{background:#34d399;color:#0b0f14;border:0;padding:8px;border-radius:4px;font:inherit;font-weight:700;cursor:pointer}
p{color:#8b9cb3;font-size:12px;margin:0}</style></head>
<body><form method="GET" action="/">
<strong>hop topology dashboard</strong>
<p>Paste the local daemon token from <code>~/.cache/hop/routed-http.token</code> (sets an HttpOnly session cookie).</p>
<input name="token" type="password" placeholder="daemon token" required autofocus>
<button type="submit">Unlock</button>
</form></body></html>
"##;

const DASHBOARD_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>hop topology</title>
<style>
  :root { --bg:#0b0f14; --panel:#121923; --border:#1f2c3d; --text:#e6edf3; --dim:#8b9cb3; --inner:#34d399; --outer:#f59e0b; --down:#64748b; --err:#f43f5e; --accent:#38bdf8; }
  * { box-sizing:border-box; margin:0; padding:0; }
  body { background:var(--bg); color:var(--text); font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace; display:grid; grid-template-rows:48px 1fr; height:100vh; }
  header { display:flex; align-items:center; justify-content:space-between; padding:0 16px; border-bottom:1px solid var(--border); background:var(--panel); }
  header .title { font-weight:700; letter-spacing:.03em; display:flex; gap:12px; align-items:center; }
  .pill { padding:2px 8px; border-radius:999px; font-size:11px; border:1px solid var(--border); color:var(--dim); }
  .pill.live { border-color:var(--inner); color:var(--inner); }
  main { display:grid; grid-template-columns:1fr 380px; overflow:hidden; }
  #canvas-wrap { position:relative; overflow:hidden; }
  svg { width:100%; height:100%; display:block; }
  aside { border-left:1px solid var(--border); background:var(--panel); overflow:auto; padding:14px; display:flex; flex-direction:column; gap:16px; }
  h2 { font-size:11px; text-transform:uppercase; letter-spacing:.08em; color:var(--dim); margin-bottom:8px; }
  table { width:100%; border-collapse:collapse; font-size:12px; }
  th, td { text-align:left; padding:5px 6px; border-bottom:1px solid var(--border); }
  th { color:var(--dim); font-weight:600; }
  .tag { display:inline-block; padding:1px 6px; border-radius:4px; font-size:10px; }
  .tag.inner { background:#064e3b; color:var(--inner); }
  .tag.outer { background:#451a03; color:var(--outer); }
  .tag.wg { background:#0c4a6e; color:var(--accent); }
  .muted { color:var(--dim); }
  .err { color:var(--err); }
</style>
</head>
<body>
<header>
  <div class="title">
    <span>hop multigraph topology</span>
    <span id="conn" class="pill">connecting...</span>
    <span id="meta" class="pill">rev -</span>
  </div>
  <div id="cursor" class="muted"></div>
</header>
<main>
  <div id="canvas-wrap"><svg id="graph" viewBox="0 0 900 620"></svg></div>
  <aside>
    <section>
      <h2>Preferred Routes (Dijkstra)</h2>
      <table><thead><tr><th>Target</th><th>Path</th><th>Wt</th><th>RTT</th></tr></thead><tbody id="routes"></tbody></table>
    </section>
    <section>
      <h2>Weighted Edges</h2>
      <table><thead><tr><th>Edge</th><th>Transport</th><th>Wt</th><th>RTT</th></tr></thead><tbody id="edges"></tbody></table>
    </section>
  </aside>
</main>
<script>
let state = null;
function esc(s) { return String(s ?? '').replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])); }
function render(snap) {
  state = snap;
  document.getElementById('meta').textContent = `self=${snap.self_node} rev=${snap.revision} nodes=${snap.nodes.length} edges=${snap.edges.length}`;
  document.getElementById('cursor').textContent = snap.cursor;

  const rt = document.getElementById('routes');
  rt.innerHTML = Object.values(snap.preferred_routes).map(r => `
    <tr>
      <td><strong>${esc(r.target)}</strong></td>
      <td class="${r.reachable ? '' : 'muted'}">${r.reachable ? esc(r.path_aliases.join(' -> ')) : 'unreachable'}</td>
      <td>${r.reachable ? r.total_weight_ms + 'ms' : '-'}</td>
      <td class="muted">${r.reachable ? r.total_rtt_ms.toFixed(1) + 'ms' : '-'}</td>
    </tr>`).join('');

  const ed = document.getElementById('edges');
  ed.innerHTML = snap.edges.map(e => `
    <tr>
      <td>${esc(e.from)} -> ${esc(e.to)}</td>
      <td><span class="tag wg">${esc(e.transport)}${e.egress_binding ? ':' + esc(e.egress_binding) : ''}</span></td>
      <td>${e.weight_ms}ms</td>
      <td class="muted">${e.raw_rtt_ms.toFixed(1)}ms</td>
    </tr>`).join('');

  const svg = document.getElementById('graph');
  const cx = 450, cy = 310, rad = 225;
  const pos = {};
  const nodes = snap.nodes;
  nodes.forEach((n, i) => {
    const a = (i / Math.max(nodes.length, 1)) * Math.PI * 2 - Math.PI / 2;
    pos[n.alias] = n.alias === snap.self_node ? {x: cx, y: cy} : {x: cx + Math.cos(a) * rad, y: cy + Math.sin(a) * rad};
  });

  const preferredEdgeIds = new Set();
  Object.values(snap.preferred_routes).forEach(r => (r.edge_ids || []).forEach(id => preferredEdgeIds.add(id)));

  const pairCounts = {};
  let lines = '';
  snap.edges.forEach(e => {
    const p1 = pos[e.from], p2 = pos[e.to];
    if (!p1 || !p2) return;
    const key = [e.from, e.to].sort().join('|');
    const idx = pairCounts[key] = (pairCounts[key] || 0) + 1;
    const offset = (idx - 1) * 18 * (idx % 2 === 0 ? 1 : -1);
    const mx = (p1.x + p2.x) / 2, my = (p1.y + p2.y) / 2;
    const dx = p2.x - p1.x, dy = p2.y - p1.y, len = Math.hypot(dx, dy) || 1;
    const qx = mx - (dy / len) * offset, qy = my + (dx / len) * offset;
    const isPref = preferredEdgeIds.has(e.edge_id);
    const color = e.transport === 'wg-hop' ? '#34d399' : '#38bdf8';
    lines += `<path d="M ${p1.x} ${p1.y} Q ${qx} ${qy} ${p2.x} ${p2.y}" fill="none" stroke="${color}" stroke-width="${isPref ? 2.4 : 1.1}" stroke-opacity="${isPref ? 0.92 : 0.35}" />`;
    lines += `<text x="${qx}" y="${qy - 4}" fill="#cbd5e1" font-size="10" text-anchor="middle">${esc(e.transport)} ${e.weight_ms}ms</text>`;
  });

  let circles = '';
  nodes.forEach(n => {
    const p = pos[n.alias];
    const fill = n.quarantined ? '#f43f5e' : (n.status !== 'online' ? '#334155' : (n.tier === 'inner' ? '#065f46' : '#78350f'));
    const stroke = n.quarantined ? '#fb7185' : (n.tier === 'inner' ? '#34d399' : '#f59e0b');
    circles += `<g transform="translate(${p.x},${p.y})">
      <circle r="${n.alias === snap.self_node ? 28 : 22}" fill="${fill}" stroke="${stroke}" stroke-width="2" />
      <text y="4" fill="#f8fafc" font-size="11" font-weight="700" text-anchor="middle">${esc(n.alias)}</text>
      <text y="36" fill="#94a3b8" font-size="10" text-anchor="middle">${esc(n.tier)}${n.relay_enabled ? ' relay' : ''}</text>
    </g>`;
  });
  svg.innerHTML = lines + circles;
}

const es = new EventSource('/v1/topology/events');
es.onopen = () => { const c = document.getElementById('conn'); c.textContent = 'live sse'; c.className = 'pill live'; };
es.onerror = () => { const c = document.getElementById('conn'); c.textContent = 'reconnecting...'; c.className = 'pill'; };
es.addEventListener('snapshot', e => render(JSON.parse(e.data)));
es.addEventListener('delta', e => { const d = JSON.parse(e.data); if (d.snapshot) render(d.snapshot); });
</script>
</body>
</html>
"##;
