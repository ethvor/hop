use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::fs;
use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::config::{Device, HopConfig, edges_cache_path, ensure_parent, parse_cloudflare_host};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub host: String,
    pub rtt_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeInfo {
    pub alias: String,
    pub relay: bool,
    pub hosts: Vec<String>,
    pub description: Option<String>,
}

/// Directed weighted topology snapshot, cached at `~/.cache/hop/edges.json`
/// and emitted via `hop probe --json` as a clean feed for topology maps and dashboards.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeGraph {
    pub schema: String,
    pub updated_unix: u64,
    pub self_node: String,
    pub max_hops: usize,
    pub nodes: Vec<NodeInfo>,
    pub edges: Vec<Edge>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteStep {
    pub alias: String,
    pub host: String,
    pub rtt_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Route {
    pub target: String,
    /// Ordered acyclic chain `[hop1, ..., target]` (len 1 = direct, len 2 = 2-hop, len 3 = 3-hop)
    pub steps: Vec<RouteStep>,
    pub total_rtt_ms: f64,
}

impl Route {
    pub fn hop_count(&self) -> usize {
        self.steps.len()
    }

    pub fn compact_path_with_cfg(&self, cfg: &HopConfig) -> String {
        if self.steps.len() == 1 {
            let host = &self.steps[0].host;
            let transport = crate::config::classify_host_transport_with_cfg(cfg, host);
            let label = match transport {
                "vpn/zt" => "vpn",
                other => other,
            };
            format!("direct ({label})")
        } else {
            self.steps
                .iter()
                .map(|s| s.alias.as_str())
                .collect::<Vec<_>>()
                .join(" -> ")
        }
    }

    pub fn compact_path(&self) -> String {
        if self.steps.len() == 1 {
            let host = &self.steps[0].host;
            let transport = crate::config::classify_host_transport(host);
            let label = match transport {
                "vpn/zt" => "vpn",
                other => other,
            };
            format!("direct ({label})")
        } else {
            self.steps
                .iter()
                .map(|s| s.alias.as_str())
                .collect::<Vec<_>>()
                .join(" -> ")
        }
    }

    pub fn summary(&self) -> String {
        let rtt = if self.total_rtt_ms >= 100.0 {
            format!("{:.0}ms", self.total_rtt_ms)
        } else {
            format!("{:.1}ms", self.total_rtt_ms)
        };
        if self.steps.len() == 1 {
            let host = crate::ui::short_host(&self.steps[0].host);
            format!("direct ({host}) {rtt}")
        } else {
            let chain = self
                .steps
                .iter()
                .map(|s| s.alias.as_str())
                .collect::<Vec<_>>()
                .join(" -> ");
            format!("{chain} ({rtt})")
        }
    }
}

/// Measures TCP port-22 RTT to a single host (1 RTT = live TCP SYN/SYN-ACK time).
pub fn measure_tcp_rtt(host: &str, port: u16, timeout: Duration) -> Option<f64> {
    let addrs: Vec<_> = (host, port).to_socket_addrs().ok()?.collect();
    for addr in addrs {
        let start = Instant::now();
        if TcpStream::connect_timeout(&addr, timeout).is_ok() {
            return Some((start.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0);
        }
    }
    None
}

/// Probes a `cf://<hostname>` Cloudflare Access SSH endpoint via HTTPS status check.
/// Rejects HTTP 530/502/503 (tunnel disconnected) and requires local `cloudflared`.
pub fn probe_cloudflare_host(cf_host: &str, timeout: Duration) -> Option<f64> {
    crate::connect::find_cloudflared_bin()?;
    let max_secs = timeout.as_secs_f64().clamp(1.2, 4.0);
    let url = format!("https://{cf_host}/");
    let start = Instant::now();
    let out = Command::new("curl")
        .args([
            "-sS",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "--max-time",
            &format!("{max_secs:.1}"),
            &url,
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let code: u16 = String::from_utf8_lossy(&out.stdout).trim().parse().ok()?;
    if code == 0 || code == 530 || code == 502 || code == 503 || code == 522 || code == 524 {
        return None;
    }
    let elapsed_ms = (start.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;
    // Keep a conservative floor above typical LAN/Tailscale direct RTTs so direct transports win when healthy
    Some(elapsed_ms.max(45.0))
}

/// Races all effective hosts for one device in parallel and returns all reachable hosts.
/// For `inner` devices, a reachable `mesh_ip` (inner WireGuard PSK tunnel) is strictly preferred first.
pub fn probe_device_hosts(
    cfg: &HopConfig,
    dev: &Device,
    is_self: bool,
    timeout: Duration,
) -> Vec<(String, f64)> {
    let port = dev.ssh_port();
    let hosts = dev.effective_hosts(cfg, is_self);
    let preferred_mesh = dev
        .is_inner(is_self)
        .then(|| dev.clean_mesh_ip().map(str::to_string))
        .flatten();
    let mut handles = Vec::with_capacity(hosts.len());
    for host in hosts {
        handles.push(thread::spawn(move || {
            if let Some(cf_host) = parse_cloudflare_host(&host) {
                probe_cloudflare_host(cf_host, timeout.max(Duration::from_millis(1800)))
                    .map(|rtt| (host, rtt))
            } else {
                measure_tcp_rtt(&host, port, timeout).map(|rtt| (host, rtt))
            }
        }));
    }
    let mut hits: Vec<(String, f64)> = handles
        .into_iter()
        .filter_map(|h| h.join().ok().flatten())
        .collect();
    hits.sort_by(|a, b| {
        let a_mesh = preferred_mesh.as_deref() == Some(a.0.as_str());
        let b_mesh = preferred_mesh.as_deref() == Some(b.0.as_str());
        match (a_mesh, b_mesh) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            _ => a.1.total_cmp(&b.1),
        }
    });
    hits
}

/// Probes direct 1-hop TCP edges from this machine to every configured device in parallel.
pub fn probe_local(cfg: &HopConfig, timeout: Duration) -> EdgeGraph {
    let self_node = cfg.self_label();
    let mut handles = Vec::new();
    for (alias, dev) in &cfg.devices {
        if alias == &self_node {
            continue;
        }
        let alias = alias.clone();
        let dev = dev.clone();
        let cfg_clone = cfg.clone();
        handles.push(thread::spawn(move || {
            let hits = probe_device_hosts(&cfg_clone, &dev, false, timeout);
            (alias, hits)
        }));
    }

    let mut edges = Vec::new();
    for h in handles {
        if let Ok((alias, hits)) = h.join() {
            // Preserve all reachable parallel transports per direct peer
            for (host, rtt_ms) in hits {
                edges.push(Edge {
                    from: self_node.clone(),
                    to: alias.clone(),
                    host,
                    rtt_ms,
                });
            }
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
        updated_unix: now_unix(),
        self_node,
        max_hops: cfg.effective_max_hops(),
        nodes,
        edges,
    }
}

/// Probes local edges AND queries every reachable `relay = true` peer in parallel
/// via `ssh <relay> hop probe --local --json` to assemble the full multi-hop graph.
pub fn probe_fleet(cfg: &HopConfig, timeout: Duration) -> EdgeGraph {
    let mut graph = probe_local(cfg, timeout);

    // Find best direct host for each reachable relay peer
    let mut relay_targets: Vec<(String, String, Device, bool)> = Vec::new();
    for (alias, dev) in &cfg.devices {
        if !dev.relay.unwrap_or(false) || alias == &graph.self_node {
            continue;
        }
        let is_inner = dev.is_inner(false);
        if let Some(best) = graph
            .edges
            .iter()
            .filter(|e| e.from == graph.self_node && e.to == *alias)
            .min_by(|a, b| a.rtt_ms.total_cmp(&b.rtt_ms))
        {
            relay_targets.push((alias.clone(), best.host.clone(), dev.clone(), is_inner));
        }
    }

    let mut handles = Vec::with_capacity(relay_targets.len());
    for (alias, host, dev, is_inner) in relay_targets {
        let sec = cfg.security.clone();
        handles.push(thread::spawn(move || {
            let Ok(sec_args) = sec.ssh_security_args(&dev, is_inner) else {
                return Vec::new();
            };
            let mut cmd = Command::new("ssh");
            cmd.args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=3"]);
            cmd.args(sec_args);
            let effective_host = if let Some(cf_host) = parse_cloudflare_host(&host) {
                let Some(cf_bin) = crate::connect::find_cloudflared_bin() else {
                    return Vec::new();
                };
                cmd.args([
                    "-o",
                    &format!(
                        "ProxyCommand='{}' access ssh --hostname '{}'",
                        cf_bin.replace('\'', "'\\''"),
                        cf_host.replace('\'', "'\\''")
                    ),
                ]);
                cf_host.to_string()
            } else {
                host.clone()
            };
            let target = dev.target_spec(&effective_host);
            if let Some(p) = dev.port {
                cmd.args(["-p", &p.to_string()]);
            }
            if let Some(key) = dev.expanded_identity_file() {
                cmd.args(["-i", &key]);
            }
            cmd.args([&target, "hop probe --local --json"]);
            cmd.stdin(Stdio::null());
            let Ok(out) = cmd.output() else {
                return Vec::new();
            };
            if !out.status.success() {
                return Vec::new();
            }
            let Some(peer_graph) = parse_probe_json_graph(&out.stdout) else {
                return Vec::new();
            };
            peer_graph
                .edges
                .into_iter()
                .map(|mut e| {
                    // Normalize `from` to this peer's configured alias
                    e.from = alias.clone();
                    e
                })
                .collect::<Vec<_>>()
        }));
    }

    for h in handles {
        if let Ok(peer_edges) = h.join() {
            graph.edges.extend(peer_edges);
        }
    }

    graph
}

#[derive(Deserialize)]
struct ProbeJsonEnvelope {
    graph: EdgeGraph,
}

/// Parses either `{ "graph": EdgeGraph, ... }` (current `hop probe --local --json`)
/// or a bare `EdgeGraph` for backwards compatibility with older peers.
fn parse_probe_json_graph(raw: &[u8]) -> Option<EdgeGraph> {
    if let Ok(env) = serde_json::from_slice::<ProbeJsonEnvelope>(raw) {
        return Some(env.graph);
    }
    serde_json::from_slice::<EdgeGraph>(raw).ok()
}

#[derive(Clone, Eq, PartialEq)]
struct DijkstraState {
    /// Cost in tenths of a millisecond (integer key for exact BinaryHeap ordering)
    cost_tenths: u64,
    hops: usize,
    node: String,
}

impl Ord for DijkstraState {
    fn cmp(&self, other: &Self) -> Ordering {
        // Reverse for min-heap: lower cost first, then fewer hops, then lexicographical
        other
            .cost_tenths
            .cmp(&self.cost_tenths)
            .then_with(|| other.hops.cmp(&self.hops))
            .then_with(|| other.node.cmp(&self.node))
    }
}

impl PartialOrd for DijkstraState {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn rtt_to_tenths(rtt_ms: f64) -> u64 {
    if !rtt_ms.is_finite() || rtt_ms < 0.0 {
        return u64::MAX / 4;
    }
    (rtt_ms * 10.0).round().clamp(0.0, (u64::MAX / 4) as f64) as u64
}

/// Binary-heap Dijkstra over the full directed multigraph without collapsing parallel edges.
/// Filters edges using `allow_edge` BEFORE edge selection and respects `max_hops` (1..=64).
pub fn dijkstra_route_filtered<F>(
    graph: &EdgeGraph,
    src: &str,
    dst: &str,
    max_hops: usize,
    excluded: &BTreeSet<(String, String, String)>,
    allow_edge: F,
) -> Option<Route>
where
    F: Fn(&Edge) -> bool,
{
    let cap_hops = max_hops.clamp(1, 64);
    let mut adj: BTreeMap<&str, Vec<&Edge>> = BTreeMap::new();
    for e in &graph.edges {
        if !allow_edge(e) {
            continue;
        }
        if excluded.contains(&(e.from.clone(), e.to.clone(), e.host.clone())) {
            continue;
        }
        adj.entry(e.from.as_str()).or_default().push(e);
    }

    // Track best (cost_tenths, hops) per (node, hops_used) when hop cap matters;
    // since hop cap <= 64 and all edge weights >= 0, dominating on (node) works when
    // hops <= cap_hops, and we also preserve pareto-best by hops if a shorter-hop path exists.
    let mut dist: BTreeMap<(String, usize), u64> = BTreeMap::new();
    let mut best_overall: BTreeMap<String, u64> = BTreeMap::new();
    let mut prev: BTreeMap<(String, usize), (String, usize, String, f64)> = BTreeMap::new();
    let mut heap = BinaryHeap::new();

    dist.insert((src.to_string(), 0), 0);
    best_overall.insert(src.to_string(), 0);
    heap.push(DijkstraState {
        cost_tenths: 0,
        hops: 0,
        node: src.to_string(),
    });

    while let Some(DijkstraState {
        cost_tenths,
        hops,
        node,
    }) = heap.pop()
    {
        if node == dst && hops >= 1 {
            // Reconstruct path
            let mut steps = Vec::with_capacity(hops);
            let mut cur_node = node;
            let mut cur_hops = hops;
            while cur_hops > 0 {
                let (p_node, p_hops, host, rtt_ms) = prev.get(&(cur_node.clone(), cur_hops))?;
                steps.push(RouteStep {
                    alias: cur_node,
                    host: host.clone(),
                    rtt_ms: *rtt_ms,
                });
                cur_node = p_node.clone();
                cur_hops = *p_hops;
            }
            steps.reverse();
            return Some(Route {
                target: dst.to_string(),
                steps,
                total_rtt_ms: (cost_tenths as f64) / 10.0,
            });
        }

        if let Some(&recorded) = dist.get(&(node.clone(), hops))
            && cost_tenths > recorded
        {
            continue;
        }
        if hops >= cap_hops {
            continue;
        }

        let Some(edges) = adj.get(node.as_str()) else {
            continue;
        };
        for e in edges {
            let next_hops = hops + 1;
            let next_cost = cost_tenths.saturating_add(rtt_to_tenths(e.rtt_ms));
            // Prune strictly dominated states: if we already reached e.to with <= next_cost
            // in <= next_hops, this state cannot improve any valid path.
            if let Some(&any_best) = best_overall.get(&e.to)
                && next_cost >= any_best
                && (1..=next_hops).any(|h| {
                    dist.get(&(e.to.clone(), h))
                        .is_some_and(|&c| c <= next_cost)
                })
            {
                continue;
            }
            let key = (e.to.clone(), next_hops);
            let is_better = dist.get(&key).is_none_or(|&old| next_cost < old);
            if is_better {
                dist.insert(key.clone(), next_cost);
                let overall = best_overall.entry(e.to.clone()).or_insert(u64::MAX);
                if next_cost < *overall {
                    *overall = next_cost;
                }
                prev.insert(key, (node.clone(), hops, e.host.clone(), e.rtt_ms));
                heap.push(DijkstraState {
                    cost_tenths: next_cost,
                    hops: next_hops,
                    node: e.to.clone(),
                });
            }
        }
    }

    None
}

/// Finds ranked shortest acyclic routes from `src` to `dst` with `1..=max_hops` hops
/// using multigraph binary-heap Dijkstra plus single-edge exclusion for distinct alternates.
pub fn ranked_acyclic_routes_filtered<F>(
    graph: &EdgeGraph,
    src: &str,
    dst: &str,
    max_hops: usize,
    max_routes: usize,
    allow_edge: F,
) -> Vec<Route>
where
    F: Fn(&Edge) -> bool,
{
    let mut results: Vec<Route> = Vec::new();
    let mut seen_paths: BTreeSet<Vec<(String, String)>> = BTreeSet::new();
    let empty_excl = BTreeSet::new();

    let Some(best) = dijkstra_route_filtered(graph, src, dst, max_hops, &empty_excl, &allow_edge)
    else {
        return results;
    };
    let sig: Vec<(String, String)> = best
        .steps
        .iter()
        .map(|s| (s.alias.clone(), s.host.clone()))
        .collect();
    seen_paths.insert(sig);
    results.push(best.clone());

    if max_routes <= 1 {
        return results;
    }

    // Generate distinct alternates by excluding each directed edge of the best route one at a time
    let mut prev_node = src.to_string();
    let mut candidates = Vec::new();
    for step in &best.steps {
        let mut excl = BTreeSet::new();
        excl.insert((prev_node.clone(), step.alias.clone(), step.host.clone()));
        if let Some(alt) = dijkstra_route_filtered(graph, src, dst, max_hops, &excl, &allow_edge) {
            let alt_sig: Vec<(String, String)> = alt
                .steps
                .iter()
                .map(|s| (s.alias.clone(), s.host.clone()))
                .collect();
            if seen_paths.insert(alt_sig) {
                candidates.push(alt);
            }
        }
        prev_node = step.alias.clone();
    }

    candidates.sort_by(|a, b| {
        a.total_rtt_ms
            .total_cmp(&b.total_rtt_ms)
            .then_with(|| a.hop_count().cmp(&b.hop_count()))
    });
    results.extend(candidates.into_iter().take(max_routes.saturating_sub(1)));
    results
}

/// Finds ranked shortest routes across the multigraph (up to 64 hops, no parallel-edge collapse).
pub fn ranked_acyclic_routes(
    graph: &EdgeGraph,
    src: &str,
    dst: &str,
    max_hops: usize,
) -> Vec<Route> {
    ranked_acyclic_routes_filtered(graph, src, dst, max_hops, 4, |_| true)
}

pub fn save_graph_cache(graph: &EdgeGraph) -> Result<()> {
    let path = edges_cache_path()?;
    ensure_parent(&path)?;
    fs::write(&path, serde_json::to_string_pretty(graph)?)?;
    Ok(())
}

pub fn load_graph_cache() -> Option<EdgeGraph> {
    let path = edges_cache_path().ok()?;
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
