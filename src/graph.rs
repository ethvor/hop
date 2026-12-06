use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::fs;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
#[cfg(target_os = "macos")]
use std::num::NonZeroU32;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::config::{
    Device, HopConfig, classify_host_transport_with_cfg, edges_cache_path, ensure_parent,
    parse_cloudflare_host, validate_interface_name,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub host: String,
    pub rtt_ms: f64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub edge_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub transport: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_binding: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub observation_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight_ms: Option<u64>,
}

impl Edge {
    pub fn effective_weight_tenths(&self) -> u64 {
        if let Some(w) = self.weight_ms {
            return w.saturating_mul(10);
        }
        let pref = transport_preference_ms(&self.transport);
        rtt_to_tenths(self.rtt_ms).saturating_add(pref.saturating_mul(10))
    }
}

pub fn transport_preference_ms(transport: &str) -> u64 {
    match transport {
        "inner-wg" | "wg-hop" => 0,
        "lan" => 2,
        "tailscale" | "vpn/zt" => 8,
        "cloudflare" | "cf" => 35,
        "carrier" => 12,
        _ => 5,
    }
}

pub fn compute_edge_weight_ms(transport: &str, rtt_ms: f64) -> u64 {
    let base = if rtt_ms.is_finite() && rtt_ms >= 0.0 {
        rtt_ms.round() as u64
    } else {
        10_000
    };
    base.saturating_add(transport_preference_ms(transport))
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_binding: Option<String>,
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

/// Returns `true` when the named local OS network interface currently has carrier UP.
/// On Linux reads `/sys/class/net/<iface>/carrier` (zero subprocess); on macOS parses `ifconfig -v`.
pub fn interface_carrier_up(iface: &str) -> bool {
    let Ok(clean) = validate_interface_name(iface) else {
        return false;
    };
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = fs::read_to_string(format!("/sys/class/net/{clean}/carrier")) {
            return raw.trim() == "1";
        }
        if let Ok(raw) = fs::read_to_string(format!("/sys/class/net/{clean}/operstate")) {
            let st = raw.trim();
            return st == "up" || st == "unknown";
        }
        false
    }
    #[cfg(target_os = "macos")]
    {
        let Ok(out) = Command::new("/sbin/ifconfig")
            .args(["-v", clean])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        else {
            return false;
        };
        if !out.status.success() {
            return false;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let has_up = text
            .lines()
            .next()
            .is_some_and(|l| l.contains("<UP,") || l.contains(",UP,") || l.contains(",UP>"));
        if !has_up {
            return false;
        }
        if let Some(status_line) = text.lines().find(|l| l.trim_start().starts_with("status:")) {
            return status_line
                .split_once(':')
                .is_some_and(|(_, v)| v.trim() == "active");
        }
        // Loopback / utun interfaces omit `status:` and are up when flags contain UP + RUNNING
        text.lines()
            .next()
            .is_some_and(|l| l.contains("RUNNING"))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = clean;
        true
    }
}

#[cfg(target_os = "macos")]
fn macos_iface_index_and_ips(iface: &str) -> (Option<u32>, Vec<IpAddr>) {
    let Ok(out) = Command::new("/sbin/ifconfig")
        .args(["-v", iface])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return (None, Vec::new());
    };
    if !out.status.success() {
        return (None, Vec::new());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut index = None;
    let mut ips = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if i == 0
            && let Some(pos) = line.rfind("index ")
        {
            let rest = &line[pos + 6..];
            if let Some(tok) = rest.split_whitespace().next() {
                index = tok.parse::<u32>().ok();
            }
        }
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("inet ")
            && let Some(tok) = rest.split_whitespace().next()
            && let Ok(ip) = tok.parse::<IpAddr>()
        {
            ips.push(ip);
        } else if let Some(rest) = trimmed.strip_prefix("inet6 ")
            && let Some(tok) = rest.split_whitespace().next()
        {
            let bare = tok.split('%').next().unwrap_or(tok);
            if let Ok(ip) = bare.parse::<IpAddr>() {
                ips.push(ip);
            }
        }
    }
    (index, ips)
}

#[cfg(target_os = "linux")]
fn linux_iface_ips(iface: &str) -> Vec<IpAddr> {
    let Ok(out) = Command::new("ip")
        .args(["-o", "addr", "show", "dev", iface])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let mut ips = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        for w in parts.windows(2) {
            if (w[0] == "inet" || w[0] == "inet6")
                && let Some(bare) = w[1].split('/').next()
                && let Ok(ip) = bare.parse::<IpAddr>()
            {
                ips.push(ip);
            }
        }
    }
    ips
}

/// Connects a UDP socket to `target`, optionally bound to an exact OS egress interface.
pub fn connect_udp_bound(target: SocketAddr, bind_iface: Option<&str>) -> Result<std::net::UdpSocket> {
    let clean_iface = match bind_iface {
        Some(raw) if !raw.trim().is_empty() => Some(validate_interface_name(raw)?),
        _ => None,
    };
    let domain = if target.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if let Some(iface) = clean_iface {
        #[cfg(target_os = "linux")]
        {
            if sock.bind_device(Some(iface.as_bytes())).is_err() {
                let local_ips = linux_iface_ips(iface);
                let ip = local_ips
                    .into_iter()
                    .find(|ip| ip.is_ipv6() == target.is_ipv6())
                    .with_context(|| {
                        format!("interface '{iface}' has no matching local IP for UDP target {target}")
                    })?;
                sock.bind(&SockAddr::from(SocketAddr::new(ip, 0)))?;
            }
        }
        #[cfg(target_os = "macos")]
        {
            let (if_idx, local_ips) = macos_iface_index_and_ips(iface);
            let mut bound = false;
            if let Some(nz) = if_idx.and_then(NonZeroU32::new) {
                let res = if target.is_ipv6() {
                    sock.bind_device_by_index_v6(Some(nz))
                } else {
                    sock.bind_device_by_index_v4(Some(nz))
                };
                if res.is_ok() {
                    bound = true;
                }
            }
            if let Some(ip) = local_ips
                .into_iter()
                .find(|ip| ip.is_ipv6() == target.is_ipv6())
                && sock.bind(&SockAddr::from(SocketAddr::new(ip, 0))).is_ok()
            {
                bound = true;
            }
            if !bound {
                bail!("failed binding UDP socket to macOS interface '{iface}'");
            }
        }
    } else {
        let any: SocketAddr = if target.is_ipv6() {
            "[::]:0".parse()?
        } else {
            "0.0.0.0:0".parse()?
        };
        sock.bind(&SockAddr::from(any))?;
    }
    sock.connect(&SockAddr::from(target))?;
    Ok(sock.into())
}

/// Connects a TCP stream to `(host, port)`, optionally bound to an exact OS egress interface
/// using `SO_BINDTODEVICE` / source-IP bind (Linux) or `IP_BOUND_IF` / source-IP bind (macOS).
pub fn connect_tcp_bound(
    host: &str,
    port: u16,
    bind_iface: Option<&str>,
    timeout: Duration,
) -> Result<TcpStream> {
    let clean_iface = match bind_iface {
        Some(raw) if !raw.trim().is_empty() => Some(validate_interface_name(raw)?),
        _ => None,
    };
    let literal_loopback = host.trim().eq_ignore_ascii_case("localhost")
        || host
            .trim()
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .with_context(|| format!("failed resolving {host}:{port}"))?
        .filter(|a| literal_loopback || !a.ip().is_loopback())
        .collect();
    if addrs.is_empty() {
        bail!("no permitted socket addresses resolved for {host}:{port}");
    }

    let mut last_err: Option<anyhow::Error> = None;
    for addr in addrs {
        let Some(iface) = clean_iface else {
            match TcpStream::connect_timeout(&addr, timeout) {
                Ok(s) => return Ok(s),
                Err(e) => {
                    last_err = Some(e.into());
                    continue;
                }
            }
        };

        let domain = if addr.is_ipv6() {
            Domain::IPV6
        } else {
            Domain::IPV4
        };
        let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;

        #[cfg(target_os = "linux")]
        {
            if sock.bind_device(Some(iface.as_bytes())).is_err() {
                // Non-root fallback: bind local IP of the requested interface
                let local_ips = linux_iface_ips(iface);
                if let Some(ip) = local_ips
                    .into_iter()
                    .find(|ip| ip.is_ipv6() == addr.is_ipv6())
                {
                    if let Err(e) = sock.bind(&SockAddr::from(SocketAddr::new(ip, 0))) {
                        last_err = Some(e.into());
                        continue;
                    }
                } else {
                    last_err = Some(anyhow::anyhow!(
                        "interface '{iface}' has no matching local IP for {addr}"
                    ));
                    continue;
                }
            }
        }

        #[cfg(target_os = "macos")]
        {
            let (if_idx, local_ips) = macos_iface_index_and_ips(iface);
            let mut bound = false;
            if let Some(nz) = if_idx.and_then(NonZeroU32::new) {
                let res = if addr.is_ipv6() {
                    sock.bind_device_by_index_v6(Some(nz))
                } else {
                    sock.bind_device_by_index_v4(Some(nz))
                };
                if res.is_ok() {
                    bound = true;
                }
            }
            if let Some(ip) = local_ips
                .into_iter()
                .find(|ip| ip.is_ipv6() == addr.is_ipv6())
                && sock.bind(&SockAddr::from(SocketAddr::new(ip, 0))).is_ok()
            {
                bound = true;
            }
            if !bound {
                last_err = Some(anyhow::anyhow!(
                    "failed binding socket to macOS interface '{iface}'"
                ));
                continue;
            }
        }

        match sock.connect_timeout(&SockAddr::from(addr), timeout) {
            Ok(()) => return Ok(sock.into()),
            Err(e) => last_err = Some(e.into()),
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("failed connecting to {host}:{port}")))
}

/// Measures TCP port-22 RTT to a single host with optional OS egress interface binding.
pub fn measure_tcp_rtt_bound(
    host: &str,
    port: u16,
    bind_iface: Option<&str>,
    timeout: Duration,
) -> Option<f64> {
    if let Some(iface) = bind_iface
        && !interface_carrier_up(iface)
    {
        return None;
    }
    let start = Instant::now();
    if connect_tcp_bound(host, port, bind_iface, timeout).is_ok() {
        return Some((start.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0);
    }
    None
}

/// Measures TCP port-22 RTT to a single host (1 RTT = live TCP SYN/SYN-ACK time).
pub fn measure_tcp_rtt(host: &str, port: u16, timeout: Duration) -> Option<f64> {
    measure_tcp_rtt_bound(host, port, None, timeout)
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

/// Detailed probe result for one outgoing edge from this node.
#[derive(Debug, Clone)]
pub struct ProbedHostHit {
    pub host: String,
    pub rtt_ms: f64,
    pub egress_binding: Option<String>,
    pub observation_type: String,
}

/// Races all effective hosts (and configured parallel egress interfaces) for one device in parallel.
pub fn probe_device_hosts_detailed(
    cfg: &HopConfig,
    dev: &Device,
    is_self: bool,
    timeout: Duration,
) -> Vec<ProbedHostHit> {
    let port = dev.ssh_port();
    let hosts = dev.effective_hosts(cfg, is_self);
    let preferred_mesh = dev
        .is_inner(is_self)
        .then(|| dev.clean_mesh_ip().map(str::to_string))
        .flatten();

    // Build candidate (host, Option<bind_iface>) pairs so parallel NICs (e.g. eth + wifi)
    // are measured independently as separate directed edges.
    let mut probes: Vec<(String, Option<String>)> = Vec::new();
    let parallel_ifaces: Vec<String> = if !dev.interfaces.is_empty() {
        dev.interfaces.clone()
    } else if let Some(b) = dev.bind_interface.as_deref() {
        vec![b.to_string()]
    } else {
        cfg.routing.egress_interfaces.clone()
    };

    for host in hosts {
        let is_cf = parse_cloudflare_host(&host).is_some();
        let is_mesh = preferred_mesh.as_deref() == Some(host.as_str());
        if is_cf || is_mesh || parallel_ifaces.is_empty() {
            probes.push((host, None));
        } else {
            for iface in &parallel_ifaces {
                if interface_carrier_up(iface) {
                    probes.push((host.clone(), Some(iface.clone())));
                }
            }
            // Always keep an unbound fallback probe if none of the configured ifaces are active
            if !probes.iter().any(|(h, _)| h == &host) {
                probes.push((host, None));
            }
        }
    }

    let mut handles = Vec::with_capacity(probes.len());
    for (host, bind_iface) in probes {
        handles.push(thread::spawn(move || {
            if let Some(cf_host) = parse_cloudflare_host(&host) {
                probe_cloudflare_host(cf_host, timeout.max(Duration::from_millis(1800))).map(
                    |rtt| ProbedHostHit {
                        host,
                        rtt_ms: rtt,
                        egress_binding: None,
                        observation_type: "cf_http_hint".to_string(),
                    },
                )
            } else {
                measure_tcp_rtt_bound(&host, port, bind_iface.as_deref(), timeout).map(|rtt| {
                    ProbedHostHit {
                        host,
                        rtt_ms: rtt,
                        egress_binding: bind_iface,
                        observation_type: "tcp_connect".to_string(),
                    }
                })
            }
        }));
    }

    let mut hits: Vec<ProbedHostHit> = handles
        .into_iter()
        .filter_map(|h| h.join().ok().flatten())
        .collect();
    hits.sort_by(|a, b| {
        let a_mesh = preferred_mesh.as_deref() == Some(a.host.as_str());
        let b_mesh = preferred_mesh.as_deref() == Some(b.host.as_str());
        match (a_mesh, b_mesh) {
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            _ => a.rtt_ms.total_cmp(&b.rtt_ms),
        }
    });
    hits
}

/// Races all effective hosts for one device in parallel and returns all reachable hosts.
/// For `inner` devices, a reachable `mesh_ip` (inner WireGuard PSK tunnel) is strictly preferred first.
pub fn probe_device_hosts(
    cfg: &HopConfig,
    dev: &Device,
    is_self: bool,
    timeout: Duration,
) -> Vec<(String, f64)> {
    probe_device_hosts_detailed(cfg, dev, is_self, timeout)
        .into_iter()
        .map(|h| (h.host, h.rtt_ms))
        .collect()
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
            let hits = probe_device_hosts_detailed(&cfg_clone, &dev, false, timeout);
            (alias, hits)
        }));
    }

    let mut edges = Vec::new();
    for h in handles {
        if let Ok((alias, hits)) = h.join() {
            // Preserve all reachable parallel transports and egress interfaces per direct peer
            for hit in hits {
                let raw_t = classify_host_transport_with_cfg(cfg, &hit.host);
                let transport = match raw_t {
                    "inner-wg" => "wg-hop",
                    other => other,
                }
                .to_string();
                let iface = hit.egress_binding.as_deref().unwrap_or("auto");
                let edge_id = format!("{self_node}->{alias}:{transport}:{iface}:{}", hit.host);
                let weight_ms = compute_edge_weight_ms(&transport, hit.rtt_ms);
                edges.push(Edge {
                    from: self_node.clone(),
                    to: alias.clone(),
                    host: hit.host,
                    rtt_ms: hit.rtt_ms,
                    edge_id,
                    transport,
                    egress_binding: hit.egress_binding,
                    observation_type: hit.observation_type,
                    weight_ms: Some(weight_ms),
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
    excluded: &BTreeSet<(String, String, String, Option<String>)>,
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
        if excluded.contains(&(
            e.from.clone(),
            e.to.clone(),
            e.host.clone(),
            e.egress_binding.clone(),
        )) {
            continue;
        }
        adj.entry(e.from.as_str()).or_default().push(e);
    }

    // Track best (cost_tenths, hops) per (node, hops_used) when hop cap matters;
    // since hop cap <= 64 and all edge weights >= 0, dominating on (node) works when
    // hops <= cap_hops, and we also preserve pareto-best by hops if a shorter-hop path exists.
    struct PrevStep {
        node: String,
        hops: usize,
        host: String,
        rtt_ms: f64,
        egress_binding: Option<String>,
    }

    let mut dist: BTreeMap<(String, usize), u64> = BTreeMap::new();
    let mut best_overall: BTreeMap<String, u64> = BTreeMap::new();
    let mut prev: BTreeMap<(String, usize), PrevStep> = BTreeMap::new();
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
            let mut raw_rtt_sum = 0.0;
            while cur_hops > 0 {
                let p = prev.get(&(cur_node.clone(), cur_hops))?;
                raw_rtt_sum += p.rtt_ms;
                steps.push(RouteStep {
                    alias: cur_node,
                    host: p.host.clone(),
                    rtt_ms: p.rtt_ms,
                    egress_binding: p.egress_binding.clone(),
                });
                cur_node = p.node.clone();
                cur_hops = p.hops;
            }
            steps.reverse();
            return Some(Route {
                target: dst.to_string(),
                steps,
                total_rtt_ms: (raw_rtt_sum * 10.0).round() / 10.0,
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
            // Policy-weighted integer cost + 4ms per relay hop overhead
            let hop_overhead_tenths: u64 = if hops >= 1 { 40 } else { 0 };
            let next_cost = cost_tenths
                .saturating_add(e.effective_weight_tenths())
                .saturating_add(hop_overhead_tenths);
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
                prev.insert(
                    key,
                    PrevStep {
                        node: node.clone(),
                        hops,
                        host: e.host.clone(),
                        rtt_ms: e.rtt_ms,
                        egress_binding: e.egress_binding.clone(),
                    },
                );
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
    let mut seen_paths: BTreeSet<Vec<(String, String, Option<String>)>> = BTreeSet::new();
    let mut cumulative_excl: BTreeSet<(String, String, String, Option<String>)> = BTreeSet::new();

    let Some(best) =
        dijkstra_route_filtered(graph, src, dst, max_hops, &cumulative_excl, &allow_edge)
    else {
        return results;
    };
    let sig_of = |r: &Route| -> Vec<(String, String, Option<String>)> {
        r.steps
            .iter()
            .map(|s| (s.alias.clone(), s.host.clone(), s.egress_binding.clone()))
            .collect()
    };
    seen_paths.insert(sig_of(&best));
    results.push(best);

    if max_routes <= 1 {
        return results;
    }

    // Iteratively discover distinct alternates by excluding edges from already-selected routes
    let mut candidates = Vec::new();
    while results.len() + candidates.len() < max_routes * 2 && results.len() < max_routes {
        let Some(anchor) = results.last().cloned() else {
            break;
        };
        let mut prev_node = src.to_string();
        let mut found_round = false;
        for step in &anchor.steps {
            let edge_key = (
                prev_node.clone(),
                step.alias.clone(),
                step.host.clone(),
                step.egress_binding.clone(),
            );
            let mut single_excl = cumulative_excl.clone();
            single_excl.insert(edge_key.clone());
            if let Some(alt) =
                dijkstra_route_filtered(graph, src, dst, max_hops, &single_excl, &allow_edge)
                && seen_paths.insert(sig_of(&alt))
            {
                candidates.push(alt);
                found_round = true;
            }
            prev_node = step.alias.clone();
        }
        if let Some(first) = anchor.steps.first() {
            cumulative_excl.insert((
                src.to_string(),
                first.alias.clone(),
                first.host.clone(),
                first.egress_binding.clone(),
            ));
        }
        if !found_round && candidates.is_empty() {
            break;
        }
        candidates.sort_by(|a, b| {
            a.total_rtt_ms
                .total_cmp(&b.total_rtt_ms)
                .then_with(|| a.hop_count().cmp(&b.hop_count()))
        });
        if let Some(next_best) = candidates.first().cloned() {
            candidates.remove(0);
            results.push(next_best);
        } else {
            break;
        }
    }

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
    crate::lsa::write_private_file(&path, &serde_json::to_vec_pretty(graph)?)?;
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
