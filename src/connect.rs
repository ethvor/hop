use std::io::IsTerminal;
use std::net::UdpSocket;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

use crate::config::{
    Device, HopConfig, cache_dir, lookup, parse_cloudflare_host, validate_interface_name,
};
use crate::graph::{
    Edge, Route, RouteStep, load_graph_cache, measure_tcp_rtt, measure_tcp_rtt_bound,
    probe_cloudflare_host, probe_device_hosts_detailed, probe_fleet, probe_local,
    ranked_acyclic_routes, ranked_acyclic_routes_filtered, save_graph_cache,
};
use crate::ui::{Align, Style, Table, short_host, truncate};

const DIRECT_TIMEOUT: Duration = Duration::from_millis(850);
/// Margin (ms) by which a cached multi-hop route must beat a live 1-hop route to prefer hopping
const MULTIHOP_SPEEDUP_MARGIN_MS: f64 = 15.0;

pub fn cmd_devices(cfg: &HopConfig, check: bool, as_json: bool) -> Result<()> {
    if cfg.devices.is_empty() {
        println!("No devices configured.");
        return Ok(());
    }
    let st = Style::stdout();
    let self_label = cfg.self_label();
    if check {
        let graph = probe_local(cfg, DIRECT_TIMEOUT);
        if as_json {
            println!("{}", serde_json::to_string_pretty(&graph)?);
            return Ok(());
        }
        st.header("hop devices", Some(&format!("from {self_label}")));
        println!();
        let mut tbl = Table::new(
            2,
            &[
                ("DEVICE", Align::Left),
                ("STATE", Align::Left),
                ("RTT", Align::Right),
                ("HOST", Align::Left),
                ("ROLE", Align::Left),
                ("NOTES", Align::Left),
            ],
        );
        for (alias, dev) in &cfg.devices {
            let best = graph
                .edges
                .iter()
                .filter(|e| e.to == *alias)
                .min_by(|a, b| a.rtt_ms.total_cmp(&b.rtt_ms));
            let role = if alias == &self_label {
                st.green("inner (local)")
            } else if dev.is_inner(false) && dev.relay.unwrap_or(false) {
                st.cyan("inner+relay")
            } else if dev.is_inner(false) {
                st.green("inner")
            } else if dev.relay.unwrap_or(false) {
                st.yellow("outer relay")
            } else {
                st.yellow("outer")
            };
            let notes = dev
                .description
                .as_deref()
                .map(|d| st.dim(&truncate(d, 34)))
                .unwrap_or_default();
            if alias == &self_label {
                tbl.row(vec![
                    st.bold_cyan(alias),
                    st.green("● local"),
                    st.dim("-"),
                    st.dim("this device"),
                    role,
                    notes,
                ]);
            } else if let Some(e) = best {
                tbl.row(vec![
                    st.bold(alias),
                    st.green("● up"),
                    st.rtt(e.rtt_ms),
                    short_host(&e.host),
                    role,
                    notes,
                ]);
            } else {
                let first_host = dev
                    .hosts
                    .first()
                    .map(|h| short_host(h))
                    .unwrap_or_else(|| "-".to_string());
                tbl.row(vec![
                    st.dim(alias),
                    st.dim("· down"),
                    st.dim("-"),
                    st.dim(&first_host),
                    role,
                    notes,
                ]);
            }
        }
        tbl.print(&st);
        return Ok(());
    }

    if as_json {
        println!("{}", serde_json::to_string_pretty(&cfg.devices)?);
        return Ok(());
    }
    st.header(
        "hop devices",
        Some(&format!("{} configured", cfg.devices.len())),
    );
    println!();
    let mut tbl = Table::new(
        2,
        &[
            ("DEVICE", Align::Left),
            ("ROLE", Align::Left),
            ("HOSTS", Align::Left),
            ("NOTES", Align::Left),
        ],
    );
    for (alias, dev) in &cfg.devices {
        let is_self = alias == &self_label;
        let name = if is_self {
            st.bold_cyan(alias)
        } else {
            st.bold(alias)
        };
        let role = if is_self {
            st.green("inner (local)")
        } else if dev.is_inner(false) && dev.relay.unwrap_or(false) {
            st.cyan("inner+relay")
        } else if dev.is_inner(false) {
            st.green("inner")
        } else if dev.relay.unwrap_or(false) {
            st.yellow("outer relay")
        } else {
            st.yellow("outer")
        };
        let hosts = dev
            .effective_hosts(cfg, is_self)
            .iter()
            .map(|h| short_host(h))
            .collect::<Vec<_>>()
            .join(", ");
        let notes = dev
            .description
            .as_deref()
            .map(|d| st.dim(&truncate(d, 36)))
            .unwrap_or_default();
        tbl.row(vec![name, role, hosts, notes]);
    }
    tbl.print(&st);
    Ok(())
}

pub fn cmd_probe(cfg: &HopConfig, local_only: bool, as_json: bool) -> Result<()> {
    let graph = if local_only {
        probe_local(cfg, DIRECT_TIMEOUT)
    } else {
        let g = probe_fleet(cfg, DIRECT_TIMEOUT);
        let _ = save_graph_cache(&g);
        g
    };

    let max_hops = cfg.effective_max_hops();
    let mut best_routes = serde_json::Map::new();
    for alias in cfg.devices.keys() {
        if alias == &graph.self_node {
            continue;
        }
        let routes = ranked_acyclic_routes(&graph, &graph.self_node, alias, max_hops);
        best_routes.insert(alias.clone(), serde_json::to_value(routes)?);
    }

    if as_json {
        let out = serde_json::json!({
            "graph": graph,
            "routes": best_routes,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    let st = Style::stdout();
    st.header(
        "hop probe",
        Some(&format!(
            "from {}  ({} edges, max {} hops)",
            graph.self_node,
            graph.edges.len(),
            max_hops
        )),
    );
    println!();
    let mut rows_data: Vec<(String, Option<Route>, Vec<Route>)> = Vec::new();
    let mut any_alts = false;
    for alias in cfg.devices.keys() {
        if alias == &graph.self_node {
            continue;
        }
        let mut routes = ranked_acyclic_routes(&graph, &graph.self_node, alias, max_hops);
        let best = if routes.is_empty() {
            None
        } else {
            Some(routes.remove(0))
        };
        let alts: Vec<Route> = routes.into_iter().take(2).collect();
        if !alts.is_empty() {
            any_alts = true;
        }
        rows_data.push((alias.clone(), best, alts));
    }

    let mut tbl = if any_alts {
        Table::new(
            2,
            &[
                ("DEVICE", Align::Left),
                ("BEST ROUTE", Align::Left),
                ("RTT", Align::Right),
                ("ALTERNATES", Align::Left),
            ],
        )
    } else {
        Table::new(
            2,
            &[
                ("DEVICE", Align::Left),
                ("BEST ROUTE", Align::Left),
                ("RTT", Align::Right),
            ],
        )
    };
    for (alias, best, alts) in rows_data {
        match best {
            Some(b) => {
                let mut row = vec![
                    st.bold(&alias),
                    b.compact_path_with_cfg(cfg),
                    st.rtt(b.total_rtt_ms),
                ];
                if any_alts {
                    let alt_str = alts
                        .iter()
                        .map(|r| {
                            format!(
                                "{} ({:.0}ms)",
                                r.compact_path_with_cfg(cfg),
                                r.total_rtt_ms
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                    row.push(st.dim(&alt_str));
                }
                tbl.row(row);
            }
            None => {
                let mut row = vec![st.dim(&alias), st.dim("unreachable"), st.dim("-")];
                if any_alts {
                    row.push(String::new());
                }
                tbl.row(row);
            }
        }
    }
    tbl.print(&st);
    Ok(())
}

/// Validates that every step in a cached multi-hop route is still permitted under the current local config
/// (prevents stale cache or untrusted relay graphs from substituting hosts or bypassing inner-mesh rules).
fn route_is_permitted(cfg: &HopConfig, target_alias: &str, route: &Route) -> bool {
    if route.steps.is_empty() || route.target != target_alias {
        return false;
    }
    let self_lbl = cfg.self_label();
    let strict_inner = cfg.security.require_inner_mesh && cfg.is_device_inner(target_alias);
    let allowed_relays = cfg.relay_aliases_for(target_alias);
    for (idx, step) in route.steps.iter().enumerate() {
        let Some(dev) = cfg.devices.get(&step.alias) else {
            return false;
        };
        let is_last = idx + 1 == route.steps.len();
        if is_last {
            if step.alias != target_alias {
                return false;
            }
        } else {
            // Intermediate hop must still be a permitted relay.
            // Under strict inner mesh, NEVER accept an outer `relay = true` peer from stale cache.
            if strict_inner {
                if !allowed_relays.iter().any(|r| r == &step.alias) {
                    return false;
                }
            } else if !dev.relay.unwrap_or(false)
                && !allowed_relays.iter().any(|r| r == &step.alias)
            {
                return false;
            }
        }
        let allowed_hosts = dev.effective_hosts(cfg, step.alias == self_lbl);
        if !allowed_hosts.iter().any(|h| h == &step.host) {
            return false;
        }
    }
    true
}

/// Selects the fastest reachable acyclic route (1, 2, or 3 hops).
/// Automatically prefers 2-hop or 3-hop if it beats 1-hop latency OR if all 1-hop routes fail.
/// When `security.require_inner_mesh = true` and target is `inner`, strictly fails closed to `mesh_ip`.
pub fn select_route(cfg: &HopConfig, alias: &str, direct_only: bool) -> Result<Route> {
    let dev = lookup(cfg, alias)?;
    let is_self = alias == cfg.self_label();
    let is_inner = dev.is_inner(is_self);
    let effective_hosts = dev.effective_hosts(cfg, is_self);

    let strict_inner = is_inner && cfg.security.require_inner_mesh;
    let mut direct_mesh_err: Option<anyhow::Error> = None;

    if strict_inner {
        if effective_hosts.is_empty() {
            bail!(
                "security.require_inner_mesh is enabled, but inner device '{alias}' has no valid literal `mesh_ip` configured in devices.toml"
            );
        }
        if let Err(err) = crate::mesh::verify_inner_mesh_active(cfg, alias) {
            direct_mesh_err = Some(err);
        }
    }

    let direct_route = if direct_mesh_err.is_none() {
        let direct_hits = probe_device_hosts_detailed(cfg, dev, is_self, DIRECT_TIMEOUT);
        direct_hits.first().map(|hit| Route {
            target: alias.to_string(),
            steps: vec![RouteStep {
                alias: alias.to_string(),
                host: hit.host.clone(),
                rtt_ms: hit.rtt_ms,
                egress_binding: hit.egress_binding.clone(),
            }],
            total_rtt_ms: hit.rtt_ms,
        })
    } else {
        None
    };

    if direct_only {
        if strict_inner {
            if let Some(d) = direct_route {
                return Ok(d);
            }
            if let Some(err) = direct_mesh_err {
                return Err(err);
            }
            bail!(
                "inner PSK mesh to '{alias}' ({}) is unreachable and security.require_inner_mesh=true refuses outer fallback (run `hop mesh status`)",
                effective_hosts.join(", ")
            );
        }
        return direct_route.with_context(|| {
            format!(
                "all direct hosts unreachable for '{alias}': {}",
                effective_hosts.join(", ")
            )
        });
    }

    // Check cached multigraph routes (2..=max_hops) if faster than direct OR if direct failed.
    // Filter edges by local security policy BEFORE Dijkstra selects parallel edges so a disallowed
    // faster transport never masks a valid mesh/inner parallel edge.
    let max_hops = cfg.effective_max_hops();
    if let Some(cache) = load_graph_cache() {
        let self_lbl = cfg.self_label();
        let allowed_relays = cfg.relay_aliases_for(alias);
        let edge_permitted = |e: &Edge| -> bool {
            let Some(dst_dev) = cfg.devices.get(&e.to) else {
                return false;
            };
            if e.to != alias {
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
        };
        let candidates = ranked_acyclic_routes_filtered(
            &cache,
            &cache.self_node,
            alias,
            max_hops,
            4,
            edge_permitted,
        );
        let multihop: Vec<Route> = candidates
            .into_iter()
            .filter(|r| r.hop_count() >= 2 && route_is_permitted(cfg, alias, r))
            .collect();

        for cand in multihop.into_iter().take(3) {
            if strict_inner
                && let Some(first) = cand.steps.first()
                && crate::mesh::verify_inner_mesh_active(cfg, &first.alias).is_err()
            {
                continue;
            }
            let worth_trying = match &direct_route {
                None => true,
                Some(d) => {
                    // For inner targets on an active direct mesh route, allow a faster multi-hop
                    // route ONLY if every hop stays strictly inside the inner mesh.
                    let direct_is_mesh =
                        is_inner && dev.clean_mesh_ip() == Some(d.steps[0].host.as_str());
                    let cand_is_all_inner_mesh = cand.steps.iter().all(|s| {
                        cfg.devices.get(&s.alias).is_some_and(|sd| {
                            sd.is_inner(s.alias == self_lbl)
                                && sd.clean_mesh_ip() == Some(s.host.as_str())
                        })
                    });
                    if direct_is_mesh && !cand_is_all_inner_mesh {
                        false
                    } else {
                        cand.total_rtt_ms + MULTIHOP_SPEEDUP_MARGIN_MS < d.total_rtt_ms
                    }
                }
            };
            if worth_trying && verify_multihop_route(cfg, &cand) {
                return Ok(cand);
            }
        }
    }

    if let Some(d) = direct_route {
        return Ok(d);
    }

    // Live 2-hop fallback when no edge cache exists yet: race configured relay peers in parallel
    let relays: Vec<String> = cfg
        .relay_aliases_for(alias)
        .into_iter()
        .filter(|r| !strict_inner || crate::mesh::verify_inner_mesh_active(cfg, r).is_ok())
        .collect();
    if !relays.is_empty()
        && let Some(route) = race_live_two_hop(cfg, alias, dev, &relays)
    {
        return Ok(route);
    }

    if strict_inner {
        if let Some(err) = direct_mesh_err {
            return Err(err);
        }
        bail!(
            "inner PSK mesh to '{alias}' ({}) is unreachable directly or via inner mesh relays, and security.require_inner_mesh=true refuses outer fallback (run `hop mesh status`)",
            effective_hosts.join(", ")
        );
    }

    bail!("no reachable 1..={max_hops} hop route to '{alias}' (run `hop probe` to map relay edges)")
}

fn verify_multihop_route(cfg: &HopConfig, route: &Route) -> bool {
    let Some(first) = route.steps.first() else {
        return false;
    };
    let port = cfg
        .devices
        .get(&first.alias)
        .map(Device::ssh_port)
        .unwrap_or(22);
    // Fast pre-check on first hop before running SSH jump verify
    if let Some(cf_host) = parse_cloudflare_host(&first.host) {
        if probe_cloudflare_host(cf_host, Duration::from_millis(1800)).is_none() {
            return false;
        }
    } else if measure_tcp_rtt_bound(
        &first.host,
        port,
        first.egress_binding.as_deref(),
        Duration::from_millis(700),
    )
    .is_none()
    {
        return false;
    }
    let Ok(mut cmd) = build_ssh_command(cfg, route, false, true) else {
        return false;
    };
    cmd.arg("true")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd.status().is_ok_and(|s| s.success())
}

fn race_live_two_hop(
    cfg: &HopConfig,
    target_alias: &str,
    target_dev: &Device,
    relays: &[String],
) -> Option<Route> {
    let mut handles = Vec::new();
    for relay_alias in relays {
        let Some(relay_dev) = cfg.devices.get(relay_alias).cloned() else {
            continue;
        };
        let cfg_clone = cfg.clone();
        let r_alias = relay_alias.clone();
        let t_alias = target_alias.to_string();
        let t_dev = target_dev.clone();

        handles.push(thread::spawn(move || {
            let r_hits =
                probe_device_hosts_detailed(&cfg_clone, &relay_dev, false, Duration::from_millis(700));
            let r_hit = r_hits.first()?.clone();
            let target_hosts = t_dev.effective_hosts(&cfg_clone, false);
            for t_host in &target_hosts {
                let start = Instant::now();
                let cand = Route {
                    target: t_alias.clone(),
                    steps: vec![
                        RouteStep {
                            alias: r_alias.clone(),
                            host: r_hit.host.clone(),
                            rtt_ms: r_hit.rtt_ms,
                            egress_binding: r_hit.egress_binding.clone(),
                        },
                        RouteStep {
                            alias: t_alias.clone(),
                            host: t_host.clone(),
                            rtt_ms: 0.0,
                            egress_binding: t_dev.bind_interface.clone(),
                        },
                    ],
                    total_rtt_ms: r_hit.rtt_ms,
                };
                if verify_multihop_route(&cfg_clone, &cand) {
                    let elapsed = (start.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;
                    let mut final_route = cand;
                    final_route.total_rtt_ms = elapsed;
                    return Some(final_route);
                }
            }
            None
        }));
    }

    let mut found: Vec<Route> = handles
        .into_iter()
        .filter_map(|h| h.join().ok().flatten())
        .collect();
    found.sort_by(|a, b| a.total_rtt_ms.total_cmp(&b.total_rtt_ms));
    found.into_iter().next()
}

pub fn cmd_ssh(
    cfg: &HopConfig,
    alias: &str,
    raw_ssh: bool,
    use_mosh: bool,
    no_tmux: bool,
    direct_only: bool,
) -> Result<()> {
    let dev = lookup(cfg, alias)?;
    let route = select_route(cfg, alias, direct_only)?;
    eprintln!("[hop] {alias} via {}", route.summary());

    // 1-hop fast paths: mosh or Eternal Terminal (`et`) when requested/available (not for cf:// tunnels)
    if route.hop_count() == 1 && parse_cloudflare_host(&route.steps[0].host).is_none() {
        let host = &route.steps[0].host;
        let target = dev.target_spec(host);

        if use_mosh && command_exists("mosh") {
            let is_inner = dev.is_inner(alias == cfg.self_label());
            let mut ssh_parts = vec!["ssh".to_string()];
            ssh_parts.extend(cfg.security.ssh_security_args(dev, is_inner)?);
            if let Some(p) = dev.port {
                ssh_parts.push("-p".to_string());
                ssh_parts.push(p.to_string());
            }
            if let Some(key) = dev.expanded_identity_file() {
                ssh_parts.push("-i".to_string());
                ssh_parts.push(key);
            }
            let ssh_cmd = ssh_parts
                .iter()
                .map(|a| sh_quote(a))
                .collect::<Vec<_>>()
                .join(" ");
            let mut cmd = Command::new("mosh");
            cmd.arg(format!("--ssh={ssh_cmd}"));
            cmd.arg(&target);
            if dev.tmux.unwrap_or(false) && !no_tmux {
                cmd.args(["--", "tmux", "new", "-As", "hop"]);
            }
            return run_interactive(cmd);
        }

        if !raw_ssh
            && cfg.security.allow_legacy_et
            && dev.use_et.unwrap_or(false)
            && command_exists("et")
            && measure_tcp_rtt(host, 2022, Duration::from_millis(350)).is_some()
        {
            let mut cmd = Command::new("et");
            cmd.arg(&target);
            if dev.tmux.unwrap_or(false) && !no_tmux {
                cmd.args([
                    "-c",
                    "if command -v tmux >/dev/null 2>&1; then exec tmux new -As hop; elif [ -x /opt/homebrew/bin/tmux ]; then exec /opt/homebrew/bin/tmux new -As hop; else exec ${SHELL:-/bin/sh} -l; fi",
                ]);
            }
            return run_interactive(cmd);
        }
    }

    let mut cmd = build_ssh_command(cfg, &route, true, false)?;
    if dev.tmux.unwrap_or(false) && !no_tmux {
        cmd.args([
            "-t",
            "if command -v tmux >/dev/null 2>&1; then exec tmux new -As hop; elif [ -x /opt/homebrew/bin/tmux ]; then exec /opt/homebrew/bin/tmux new -As hop; else exec ${SHELL:-/bin/sh} -l; fi",
        ]);
    }
    run_interactive(cmd)
}

pub fn cmd_run(cfg: &HopConfig, alias: &str, command: &[String], direct_only: bool) -> Result<()> {
    if command.is_empty() {
        bail!("missing remote command (usage: hop run <device> -- <command...>)");
    }
    let route = select_route(cfg, alias, direct_only)?;
    let batch = !std::io::stdin().is_terminal();
    let mut cmd = build_ssh_command(cfg, &route, true, batch)?;
    cmd.args(command);
    run_interactive(cmd)
}

pub(crate) fn run_remote_capture(
    cfg: &HopConfig,
    alias: &str,
    command: &[String],
    direct_only: bool,
) -> Result<String> {
    if command.is_empty() {
        bail!("missing remote command");
    }
    let route = select_route(cfg, alias, direct_only)?;
    let mut cmd = build_ssh_command(cfg, &route, true, true)?;
    cmd.args(command).stdin(Stdio::null());
    let output = cmd
        .output()
        .with_context(|| format!("failed spawning ssh to '{alias}'"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        bail!(
            "remote command on '{alias}' exited with {}: {}",
            output.status,
            if stderr.is_empty() {
                "no stderr"
            } else {
                &stderr
            }
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

pub fn cmd_tunnel(
    cfg: &HopConfig,
    first: &str,
    second: Option<&str>,
    local_port: Option<u16>,
    direct_only: bool,
) -> Result<()> {
    let (alias, remote_host, remote_port, label) = match second {
        Some(target) => {
            let (h, p, lbl) =
                crate::serve::resolve_remote_tunnel_target(cfg, first, target, direct_only)?;
            (first.to_string(), h, p, lbl)
        }
        None => {
            let loc = crate::hopnet::find_server_across_hopnet(cfg, first, None)?;
            if loc.is_local {
                println!(
                    "[hopnet] `{}` is already local at {}://127.0.0.1:{}",
                    loc.id, loc.scheme, loc.port
                );
                return Ok(());
            }
            (loc.device, loc.host, loc.port, loc.id)
        }
    };
    let bind_port = local_port.unwrap_or(remote_port);
    let route = select_route(cfg, &alias, direct_only)?;
    eprintln!(
        "[hopnet] tunnel http://127.0.0.1:{bind_port} -> {alias} ({label} @ {remote_host}:{remote_port}) via {}",
        route.summary()
    );
    eprintln!("[hopnet] press Ctrl-C to close tunnel");

    let forward_spec = format!("127.0.0.1:{bind_port}:{remote_host}:{remote_port}");
    let flags = vec![
        "-N".to_string(),
        "-o".to_string(),
        "ExitOnForwardFailure=yes".to_string(),
        "-L".to_string(),
        forward_spec,
    ];
    let cmd = build_ssh_command_with_flags(cfg, &route, false, false, &flags)?;
    run_interactive(cmd)
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn rsync_quote(s: &str) -> String {
    // rsync parses --rsh directly: single-quoted tokens escape embedded single quotes by doubling.
    format!("'{}'", s.replace('\'', "''"))
}

fn is_windows_drive_path(spec: &str) -> bool {
    let bytes = spec.as_bytes();
    bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || bytes[2] == b'\\' || bytes[2] == b'/')
}

/// Builds a single relay hop SSH ProxyCommand that opens either `-W %h:%p` (plain TCP)
/// or runs `cloudflared access ssh --hostname <cf_host>` on the relay (for downstream `cf://` legs).
#[cfg(not(unix))]
fn build_relay_hop_command(
    cfg: &HopConfig,
    step: &RouteStep,
    prev_proxy: Option<&str>,
    batch: bool,
    downstream_cf_host: Option<&str>,
) -> Result<String> {
    let self_lbl = cfg.self_label();
    let dev = lookup(cfg, &step.alias)?;
    let is_inner = dev.is_inner(step.alias == self_lbl);
    let mut args = vec!["ssh".to_string()];
    args.extend(cfg.security.ssh_security_args(dev, is_inner)?);
    if batch {
        args.push("-o".to_string());
        args.push("BatchMode=yes".to_string());
        args.push("-o".to_string());
        args.push("ConnectTimeout=4".to_string());
    } else {
        args.push("-o".to_string());
        args.push("ConnectTimeout=8".to_string());
    }
    if let Some(p) = dev.port {
        args.push("-p".to_string());
        args.push(p.to_string());
    }
    if let Some(key) = dev.expanded_identity_file() {
        args.push("-i".to_string());
        args.push(key);
    }
    let effective_host = if let Some(cf_host) = parse_cloudflare_host(&step.host) {
        if let Some(prev) = prev_proxy {
            // Hop k > 0 uses cf://: prev_proxy ALREADY ends by invoking remote cloudflared on hop k-1.
            args.push("-o".to_string());
            args.push(format!("ProxyCommand={prev}"));
        } else {
            // Hop 0 uses cf://: invoke local cloudflared directly.
            let cf_bin = find_cloudflared_bin()
                .context("cloudflared binary required for cf:// relay host")?;
            args.push("-o".to_string());
            args.push(format!(
                "ProxyCommand={} access ssh --hostname {}",
                sh_quote(&cf_bin),
                sh_quote(cf_host)
            ));
        }
        cf_host.to_string()
    } else {
        if let Some(prev) = prev_proxy {
            args.push("-o".to_string());
            args.push(format!("ProxyCommand={prev}"));
        }
        step.host.clone()
    };

    if let Some(next_cf) = downstream_cf_host {
        // Connect to next hop's cf:// hostname from THIS relay rather than dropping the relay chain
        args.push(dev.target_spec(&effective_host));
        args.push(format!(
            "cloudflared access ssh --hostname {}",
            sh_quote(next_cf)
        ));
    } else {
        args.push("-W".to_string());
        args.push("%h:%p".to_string());
        args.push(dev.target_spec(&effective_host));
    }

    Ok(args
        .iter()
        .map(|a| sh_quote(a))
        .collect::<Vec<_>>()
        .join(" "))
}

/// Builds the complete `ProxyCommand` for `route`.
/// For 1-hop `cf://`, runs `cloudflared` directly.
/// For 2..=64 hops on Unix, uses the linear `hop proxy-chain --hop ...` executor so quoting
/// depth stays constant (O(k) bytes, never exponential) even at 25+ hops.
fn build_proxy_command_chain(cfg: &HopConfig, route: &Route, batch: bool) -> Result<Option<String>> {
    if route.steps.is_empty() {
        return Ok(None);
    }
    if route.steps.len() == 1 {
        if let Some(cf_host) = parse_cloudflare_host(&route.steps[0].host) {
            let cf_bin = find_cloudflared_bin()
                .context("cloudflared binary required for cf:// host but not found in PATH")?;
            return Ok(Some(format!(
                "{} access ssh --hostname {}",
                sh_quote(&cf_bin),
                sh_quote(cf_host)
            )));
        }
        return Ok(None);
    }

    #[cfg(unix)]
    {
        let hop_bin = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("hop"));
        let mut parts = vec![sh_quote(&hop_bin.display().to_string()), "proxy-chain".to_string()];
        if batch {
            parts.push("--batch".to_string());
        }
        for step in &route.steps {
            let spec = crate::carrier::format_hop_spec(step)?;
            parts.push("--hop".to_string());
            parts.push(sh_quote(&spec));
        }
        let _ = cfg;
        Ok(Some(parts.join(" ")))
    }

    #[cfg(not(unix))]
    {
        let mut prev_proxy: Option<String> = None;
        for idx in 0..route.steps.len() - 1 {
            let step = &route.steps[idx];
            let next_step = &route.steps[idx + 1];
            let downstream_cf = parse_cloudflare_host(&next_step.host);
            let cmd =
                build_relay_hop_command(cfg, step, prev_proxy.as_deref(), batch, downstream_cf)?;
            prev_proxy = Some(cmd);
        }
        Ok(prev_proxy)
    }
}

pub fn cmd_cp(cfg: &HopConfig, src: &str, dst: &str, direct_only: bool) -> Result<()> {
    let mut ssh_transport: Option<String> = None;
    let batch = !std::io::stdin().is_terminal();

    let mut resolve_spec = |spec: &str| -> Result<String> {
        if !is_windows_drive_path(spec)
            && !std::path::Path::new(spec).exists()
            && let Some((alias, path)) = spec.split_once(':')
            && !alias.contains('/')
            && !alias.contains('\\')
        {
            let Some(dev) = cfg.devices.get(alias) else {
                bail!(
                    "unknown remote device '{alias}' in copy spec '{spec}' (refusing to bypass hop security policy)"
                );
            };
            let route = select_route(cfg, alias, direct_only)?;
            eprintln!("[hop] cp {alias} via {}", route.summary());
            let final_step = route.steps.last().context("empty route")?;
            let is_inner = dev.is_inner(alias == cfg.self_label());
            let mut ssh_parts = vec!["ssh".to_string()];
            ssh_parts.extend(cfg.security.ssh_security_args(dev, is_inner)?);
            if batch {
                ssh_parts.push("-o".to_string());
                ssh_parts.push("BatchMode=yes".to_string());
                ssh_parts.push("-o".to_string());
                ssh_parts.push("ConnectTimeout=5".to_string());
            }
            if let Some(p) = dev.port {
                ssh_parts.push("-p".to_string());
                ssh_parts.push(p.to_string());
            }
            if let Some(key) = dev.expanded_identity_file() {
                ssh_parts.push("-i".to_string());
                ssh_parts.push(key);
            }
            if route.hop_count() == 1
                && let Some(iface) = final_step
                    .egress_binding
                    .as_deref()
                    .or(dev.bind_interface.as_deref())
            {
                let clean = validate_interface_name(iface)?;
                ssh_parts.push("-o".to_string());
                ssh_parts.push(format!("BindInterface={clean}"));
            }
            let effective_host = parse_cloudflare_host(&final_step.host)
                .unwrap_or(&final_step.host)
                .to_string();
            if let Some(proxy_cmd) = build_proxy_command_chain(cfg, &route, batch)? {
                ssh_parts.push("-o".to_string());
                ssh_parts.push(format!("ProxyCommand={proxy_cmd}"));
            }
            ssh_transport = Some(
                ssh_parts
                    .iter()
                    .map(|a| rsync_quote(a))
                    .collect::<Vec<_>>()
                    .join(" "),
            );
            return Ok(dev.rsync_spec(&effective_host, path));
        }
        Ok(spec.to_string())
    };

    let resolved_src = resolve_spec(src)?;
    let resolved_dst = resolve_spec(dst)?;

    let mut cmd = Command::new("rsync");
    cmd.args(["-az", "--partial", "--info=progress2"]);
    if let Some(e) = ssh_transport {
        cmd.args(["-e", &e]);
    }
    cmd.arg(&resolved_src).arg(&resolved_dst);
    run_interactive(cmd)
}

pub fn cmd_wake(cfg: &HopConfig, alias: &str) -> Result<()> {
    let dev = lookup(cfg, alias)?;
    let mac = dev
        .wol_mac
        .as_deref()
        .context("device has no `wol_mac` configured in devices.toml")?;

    if let Some(relay_alias) = &dev.wol_via {
        let hex_only: String = mac
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .collect();
        if hex_only.len() != 12
            || !mac
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '-')
        {
            bail!("invalid MAC address '{mac}' for device '{alias}'");
        }
        let remote_py = format!(
            "python3 -c 'import socket; m=bytes.fromhex(\"{hex_only}\"); s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET,socket.SO_BROADCAST,1); s.sendto(b\"\\xff\"*6+m*16,(\"255.255.255.255\",9))'"
        );
        cmd_run(cfg, relay_alias, &[remote_py], false)?;
        println!("Sent Wake-on-LAN packet to {alias} ({mac}) via {relay_alias}");
        return Ok(());
    }

    send_magic_packet(mac)?;
    println!("Sent local Wake-on-LAN packet to {alias} ({mac})");
    Ok(())
}

pub fn cmd_boot(cfg: &HopConfig, alias: &str, target_os: &str) -> Result<()> {
    let dev = lookup(cfg, alias)?;
    let remote_cmd = dev.boot_commands.get(target_os).with_context(|| {
        let avail: Vec<&str> = dev.boot_commands.keys().map(String::as_str).collect();
        format!(
            "no boot_commands.{target_os} configured for {alias} (available: {})",
            if avail.is_empty() {
                "none".to_string()
            } else {
                avail.join(", ")
            }
        )
    })?;
    cmd_run(cfg, alias, std::slice::from_ref(remote_cmd), false)
}

pub(crate) fn build_ssh_command(
    cfg: &HopConfig,
    route: &Route,
    multiplex: bool,
    batch: bool,
) -> Result<Command> {
    build_ssh_command_with_flags(cfg, route, multiplex, batch, &[])
}

pub(crate) fn build_ssh_command_with_flags(
    cfg: &HopConfig,
    route: &Route,
    multiplex: bool,
    batch: bool,
    extra_flags: &[String],
) -> Result<Command> {
    let final_step = route.steps.last().context("empty route")?;
    let target_dev = lookup(cfg, &final_step.alias)?;
    let cf_target = parse_cloudflare_host(&final_step.host);
    let effective_host = cf_target.unwrap_or(&final_step.host);
    let target = target_dev.target_spec(effective_host);
    let is_inner = target_dev.is_inner(final_step.alias == cfg.self_label());

    let mut cmd = Command::new("ssh");
    // Route-bound ControlMaster: only multiplex 1-hop direct connections, hashing the exact
    // policy tag, target host, and egress interface so a cached socket can never reuse a stale route.
    if multiplex && route.hop_count() == 1 {
        let ctrl_dir: PathBuf = cache_dir()?.join("c");
        let _ = std::fs::create_dir_all(&ctrl_dir);
        let policy_tag = cfg.security.control_policy_tag(target_dev, is_inner);
        let bind_iface = final_step
            .egress_binding
            .as_deref()
            .or(target_dev.bind_interface.as_deref())
            .unwrap_or("auto");
        let route_key = format!("{policy_tag}|{}|{bind_iface}", final_step.host);
        let digest = crate::vault_crypto::sha256_bytes(route_key.as_bytes());
        let route_tag = crate::vault_crypto::hex_encode(&digest[..8]);
        cmd.args([
            "-o",
            "ControlMaster=auto",
            "-o",
            &format!(
                "ControlPath={}",
                ctrl_dir.join(format!("{route_tag}-%C")).display()
            ),
            "-o",
            "ControlPersist=10m",
        ]);
    }
    if route.hop_count() == 1
        && let Some(iface) = final_step
            .egress_binding
            .as_deref()
            .or(target_dev.bind_interface.as_deref())
    {
        let clean = validate_interface_name(iface)?;
        cmd.args(["-o", &format!("BindInterface={clean}")]);
    }
    let outer_timeout = ((if batch { 4usize } else { 8usize })
        + route.hop_count().saturating_sub(1) * 2)
    .min(60);
    if batch {
        cmd.args([
            "-o",
            "BatchMode=yes",
            "-o",
            &format!("ConnectTimeout={outer_timeout}"),
        ]);
        // Prevent OpenSSH ProxyCommand child processes from opening /dev/tty for passwords
        cmd.env("SSH_ASKPASS", "/usr/bin/false")
            .env("SSH_ASKPASS_REQUIRE", "force");
    } else {
        cmd.args(["-o", &format!("ConnectTimeout={outer_timeout}")]);
    }
    let sec_args = cfg.security.ssh_security_args(target_dev, is_inner)?;
    cmd.args(&sec_args);
    cmd.args([
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=3",
    ]);
    if let Some(proxy_cmd) = build_proxy_command_chain(cfg, route, batch)? {
        cmd.args(["-o", &format!("ProxyCommand={proxy_cmd}")]);
    }
    if let Some(p) = target_dev.port {
        cmd.args(["-p", &p.to_string()]);
    }
    if let Some(key) = target_dev.expanded_identity_file() {
        cmd.args(["-i", &key]);
    }
    cmd.args(extra_flags);
    cmd.arg(target);
    Ok(cmd)
}

fn run_interactive(mut cmd: Command) -> Result<()> {
    let status = cmd
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .context("failed spawning remote connection command")?;
    if !status.success() {
        std::process::exit(status.code().unwrap_or(1));
    }
    Ok(())
}

pub(crate) fn find_cloudflared_bin() -> Option<String> {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("cloudflared");
            if cand.is_file() {
                return Some(cand.display().to_string());
            }
            #[cfg(windows)]
            {
                let exe = dir.join("cloudflared.exe");
                if exe.is_file() {
                    return Some(exe.display().to_string());
                }
            }
        }
    }
    for fallback in [
        "/opt/homebrew/bin/cloudflared",
        "/usr/local/bin/cloudflared",
        "/usr/bin/cloudflared",
    ] {
        let p = PathBuf::from(fallback);
        if p.is_file() {
            return Some(fallback.to_string());
        }
    }
    None
}

pub(crate) fn command_exists(bin: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        if dir.join(bin).is_file() {
            return true;
        }
        #[cfg(windows)]
        for ext in [".exe", ".cmd", ".bat"] {
            if dir.join(format!("{bin}{ext}")).is_file() {
                return true;
            }
        }
    }
    false
}

fn send_magic_packet(mac_str: &str) -> Result<()> {
    let clean: String = mac_str.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if clean.len() != 12 {
        bail!("invalid MAC address '{mac_str}'");
    }
    let mut mac = [0u8; 6];
    for i in 0..6 {
        mac[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)?;
    }
    let mut packet = Vec::with_capacity(102);
    packet.extend_from_slice(&[0xff; 6]);
    for _ in 0..16 {
        packet.extend_from_slice(&mac);
    }
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_broadcast(true)?;
    sock.send_to(&packet, "255.255.255.255:9")?;
    Ok(())
}
