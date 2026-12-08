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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerAction {
    Shutdown,
    Reboot,
}

pub(crate) fn validate_mac_hex(mac: &str) -> Result<String> {
    let hex_only: String = mac.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex_only.len() != 12
        || !mac
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '-')
    {
        bail!("invalid MAC address '{mac}'");
    }
    Ok(hex_only.to_lowercase())
}

pub(crate) fn format_colon_mac(hex12: &str) -> String {
    (0..6)
        .map(|i| &hex12[i * 2..i * 2 + 2])
        .collect::<Vec<_>>()
        .join(":")
}

pub(crate) fn rfc1918_slash24_prefix(host: &str, mesh_subnet_prefix: Option<&str>) -> Option<String> {
    let ip: std::net::Ipv4Addr = host.trim().parse().ok()?;
    let [a, b, c, _] = ip.octets();
    let is_rfc1918 = a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168);
    if !is_rfc1918 {
        return None;
    }
    let prefix = format!("{a}.{b}.{c}");
    if mesh_subnet_prefix.is_some_and(|m| m == prefix) {
        return None;
    }
    Some(prefix)
}

pub(crate) fn shares_lan_subnet(cfg: &HopConfig, a: &Device, b: &Device) -> bool {
    let mesh_prefix = mesh_slash24_prefix(cfg);
    let a_prefixes: Vec<String> = a
        .hosts
        .iter()
        .filter_map(|h| rfc1918_slash24_prefix(h, mesh_prefix.as_deref()))
        .collect();
    if a_prefixes.is_empty() {
        return false;
    }
    b.hosts.iter().any(|h| {
        rfc1918_slash24_prefix(h, mesh_prefix.as_deref()).is_some_and(|p| a_prefixes.contains(&p))
    })
}

fn mesh_slash24_prefix(cfg: &HopConfig) -> Option<String> {
    let base = cfg.mesh.subnet.split('/').next()?.trim();
    let ip: std::net::Ipv4Addr = base.parse().ok()?;
    let [a, b, c, _] = ip.octets();
    Some(format!("{a}.{b}.{c}"))
}

pub(crate) fn lan_broadcast_targets(cfg: &HopConfig, dev: &Device) -> Vec<String> {
    let mesh_prefix = mesh_slash24_prefix(cfg);
    let mut targets = vec!["255.255.255.255".to_string()];
    for h in &dev.hosts {
        if let Some(p) = rfc1918_slash24_prefix(h, mesh_prefix.as_deref()) {
            let bcast = format!("{p}.255");
            if !targets.contains(&bcast) {
                targets.push(bcast);
            }
        }
    }
    targets
}

fn lan_peer_relays(cfg: &HopConfig, target_alias: &str, target_dev: &Device) -> Vec<String> {
    let mesh_prefix = mesh_slash24_prefix(cfg);
    let self_lbl = cfg.self_label();
    let target_prefixes: Vec<String> = target_dev
        .hosts
        .iter()
        .filter_map(|h| rfc1918_slash24_prefix(h, mesh_prefix.as_deref()))
        .collect();

    let mut primary_relays = Vec::new();
    let mut other_inner = Vec::new();
    for (alias, dev) in &cfg.devices {
        if alias == target_alias || alias == &self_lbl {
            continue;
        }
        if !dev.is_inner(false) {
            continue;
        }
        let shares_lan = if target_prefixes.is_empty() {
            dev.hosts
                .iter()
                .any(|h| rfc1918_slash24_prefix(h, mesh_prefix.as_deref()).is_some())
        } else {
            dev.hosts.iter().any(|h| {
                rfc1918_slash24_prefix(h, mesh_prefix.as_deref())
                    .is_some_and(|p| target_prefixes.contains(&p))
            })
        };
        if !shares_lan {
            continue;
        }
        if dev.relay.unwrap_or(false) {
            primary_relays.push(alias.clone());
        } else {
            other_inner.push(alias.clone());
        }
    }
    primary_relays.extend(other_inner);
    primary_relays
}

pub fn cmd_wake(
    cfg: &HopConfig,
    alias: &str,
    via_override: Option<&str>,
    cloud_only: bool,
) -> Result<()> {
    let dev = lookup(cfg, alias)?;
    let mac = dev
        .wol_mac
        .as_deref()
        .context("device has no `wol_mac` configured in devices.toml (run `hop wake --enroll <device>` while it is awake)")?;
    let hex_only = validate_mac_hex(mac)
        .with_context(|| format!("invalid MAC address '{mac}' for device '{alias}'"))?;
    let bcast_targets = lan_broadcast_targets(cfg, dev);

    if cloud_only {
        if via_override.is_some() {
            bail!("--cloud cannot be combined with --via");
        }
        match crate::waked::enqueue_cloud_wake(cfg, alias)? {
            crate::waked::CloudWakeOutcome::DeliveredBy(_)
            | crate::waked::CloudWakeOutcome::QueuedUnacked => return Ok(()),
            crate::waked::CloudWakeOutcome::NotConfigured => {
                bail!("cloud wake queue is not configured (set `[hopnet] wake_url` / `push_url` and `push_token_file` in devices.toml)");
            }
        }
    }

    let mut relay_candidates: Vec<String> = Vec::new();
    if let Some(forced) = via_override {
        let _ = lookup(cfg, forced)?;
        relay_candidates.push(forced.to_string());
    } else {
        if let Some(primary) = &dev.wol_via {
            relay_candidates.push(primary.clone());
        }
        for peer in lan_peer_relays(cfg, alias, dev) {
            if !relay_candidates.contains(&peer) {
                relay_candidates.push(peer);
            }
        }
    }

    let bcast_py_list = bcast_targets
        .iter()
        .map(|ip| format!("\"{ip}\""))
        .collect::<Vec<_>>()
        .join(",");
    let remote_py = format!(
        "python3 -c 'import socket,sys; m=bytes.fromhex(\"{hex_only}\"); pkt=b\"\\xff\"*6+m*16; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET,socket.SO_BROADCAST,1); sent=0\nfor dst in [{bcast_py_list}]:\n for port in (9,7):\n  try: s.sendto(pkt,(dst,port)); sent+=1\n  except OSError: pass\nif sent==0: sys.exit(1)'"
    );

    let mut relay_errors: Vec<String> = Vec::new();
    let primary_via = dev.wol_via.as_deref();
    for relay_alias in &relay_candidates {
        match run_remote_capture(cfg, relay_alias, std::slice::from_ref(&remote_py), false) {
            Ok(_) => {
                if via_override.is_none()
                    && primary_via.is_some_and(|p| p != relay_alias.as_str())
                {
                    println!(
                        "Sent Wake-on-LAN packet to {alias} ({mac}) via {relay_alias} (fallback from {})",
                        primary_via.unwrap_or_default()
                    );
                } else {
                    println!("Sent Wake-on-LAN packet to {alias} ({mac}) via {relay_alias}");
                }
                return Ok(());
            }
            Err(e) => {
                relay_errors.push(format!("{relay_alias}: {e}"));
            }
        }
    }

    if via_override.is_some() {
        bail!(
            "failed sending Wake-on-LAN via requested relay: {}",
            relay_errors.join("; ")
        );
    }

    // Fallback 2: ML-DSA-65 signed cloud wake queue (reaches any awake LAN `hop waked`, including LAN-only TrueNAS)
    let mut cloud_queued = false;
    match crate::waked::enqueue_cloud_wake(cfg, alias) {
        Ok(crate::waked::CloudWakeOutcome::DeliveredBy(_)) => return Ok(()),
        Ok(crate::waked::CloudWakeOutcome::QueuedUnacked) => {
            cloud_queued = true;
        }
        Ok(crate::waked::CloudWakeOutcome::NotConfigured) => {}
        Err(e) => {
            eprintln!("[hop wake] cloud wake queue fallback failed: {e}");
        }
    }

    // If cloud wake was not yet acked (e.g. caller is on LAN while relays are offline), also send local broadcast
    if let Err(e) = send_magic_packet_targets(mac, &bcast_targets) {
        if cloud_queued {
            return Ok(());
        }
        return Err(e);
    }
    if relay_errors.is_empty() && !cloud_queued {
        println!("Sent local Wake-on-LAN packet to {alias} ({mac})");
    } else if cloud_queued {
        println!("Also sent local Wake-on-LAN broadcast to {alias} ({mac})");
    } else {
        println!(
            "Sent local Wake-on-LAN packet to {alias} ({mac}) (relays unavailable: {})",
            relay_candidates.join(", ")
        );
    }
    Ok(())
}

pub fn cmd_wake_setup() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let script = linux_wol_setup_script();
        let status = Command::new("bash")
            .args(["-euo", "pipefail", "-c", script])
            .status()
            .context("failed running Linux Wake-on-LAN setup")?;
        if !status.success() {
            bail!("Wake-on-LAN setup exited with {status}");
        }
        return Ok(());
    }

    #[cfg(target_os = "windows")]
    {
        let script = windows_wol_setup_ps();
        let status = Command::new("powershell")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script])
            .status()
            .context("failed running Windows Wake-on-LAN setup")?;
        if !status.success() {
            bail!("Windows Wake-on-LAN setup exited with {status}");
        }
        return Ok(());
    }

    #[cfg(target_os = "macos")]
    {
        let pmset = Command::new("pmset").args(["-g"]).output().ok();
        let womp = pmset
            .as_ref()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .and_then(|s| {
                s.lines()
                    .find(|l| l.trim_start().starts_with("womp"))
                    .map(|l| l.trim().to_string())
            })
            .unwrap_or_else(|| "womp unknown".to_string());
        println!("[hop wake] macOS Wake for Network Access: {womp}");
        if womp.ends_with('0') {
            println!("  Tip: enable Wake for Network Access with: sudo pmset -a womp 1");
        }
        if let Ok(out) = Command::new("networksetup")
            .args(["-listallhardwareports"])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut port = String::new();
            let mut dev = String::new();
            for line in text.lines() {
                if let Some(p) = line.strip_prefix("Hardware Port: ") {
                    port = p.trim().to_string();
                } else if let Some(d) = line.strip_prefix("Device: ") {
                    dev = d.trim().to_string();
                } else if let Some(m) = line.strip_prefix("Ethernet Address: ") {
                    let mac = m.trim();
                    if mac.len() == 17 && mac.contains(':') && !port.contains("Thunderbolt Bridge") {
                        println!("  {dev} ({port}): {mac}");
                    }
                }
            }
        }
        return Ok(());
    }

    #[allow(unreachable_code)]
    {
        bail!("Wake-on-LAN setup is not implemented for this OS");
    }
}

fn linux_wol_setup_script() -> &'static str {
    r#"set -eo pipefail
PRIV=""
if [ "$(id -u)" -eq 0 ]; then
  PRIV=""
elif sudo -n true 2>/dev/null; then
  PRIV="sudo -n"
fi
run_priv() {
  if [ -n "$PRIV" ]; then
    $PRIV "$@"
  else
    "$@"
  fi
}

ETHTOOL="$(command -v ethtool || ([ -x /usr/sbin/ethtool ] && echo /usr/sbin/ethtool) || ([ -x /sbin/ethtool ] && echo /sbin/ethtool) || true)"
PERSISTED="no"
CAN_PRIV=0
if [ "$(id -u)" -eq 0 ] || [ -n "$PRIV" ]; then
  CAN_PRIV=1
fi

if [ -n "$ETHTOOL" ] && [ "$CAN_PRIV" -eq 1 ]; then
  for dev in /sys/class/net/*; do
    iface="$(basename "$dev")"
    [ -e "$dev/device" ] && [ ! -d "$dev/wireless" ] || continue
    run_priv "$ETHTOOL" -s "$iface" wol g 2>/dev/null || true
  done
  if run_priv tee /etc/udev/rules.d/81-hop-wol.rules >/dev/null 2>&1 <<'UDEVEOF'
ACTION=="add", SUBSYSTEM=="net", ATTR{type}=="1", TEST=="device", TEST!="wireless", RUN+="/usr/sbin/ethtool -s $name wol g"
UDEVEOF
  then
    run_priv udevadm control --reload-rules 2>/dev/null || true
    if run_priv tee /usr/local/sbin/hop-arm-wol.sh >/dev/null 2>&1 <<'ARMEOF'
#!/usr/bin/env bash
set -euo pipefail
ETHTOOL="$(command -v ethtool || echo /usr/sbin/ethtool)"
for dev in /sys/class/net/*; do
  iface="$(basename "$dev")"
  [[ -e "$dev/device" && ! -d "$dev/wireless" ]] || continue
  "$ETHTOOL" -s "$iface" wol g 2>/dev/null || true
done
ARMEOF
    then
      run_priv chmod 0755 /usr/local/sbin/hop-arm-wol.sh 2>/dev/null || true
      if [ -d /etc/systemd/system ]; then
        run_priv tee /etc/systemd/system/hop-wol.service >/dev/null 2>&1 <<'SVCEOF' || true
[Unit]
Description=Arm Wake-on-LAN (MagicPacket) on all physical Ethernet NICs for hop
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/hop-arm-wol.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
SVCEOF
        run_priv systemctl daemon-reload 2>/dev/null || true
        run_priv systemctl enable --now hop-wol.service >/dev/null 2>&1 || true
      fi
      PERSISTED="yes"
    else
      PERSISTED="udev-only"
    fi
  else
    PERSISTED="ro-rootfs"
  fi
fi

PRIMARY_MAC=""
FALLBACK_MAC=""
FOUND=0
for dev in /sys/class/net/*; do
  iface="$(basename "$dev")"
  [ -e "$dev/device" ] && [ ! -d "$dev/wireless" ] || continue
  FOUND=1
  mac="$(cat "$dev/address" 2>/dev/null || true)"
  oper="$(cat "$dev/operstate" 2>/dev/null || echo unknown)"
  wol_state="unknown"
  if [ -n "$ETHTOOL" ]; then
    wol_state="$(run_priv "$ETHTOOL" "$iface" 2>/dev/null | awk -F': ' '/^[[:space:]]*Wake-on:/ {print $2; exit}' || true)"
    [ -n "$wol_state" ] || wol_state="unknown"
  fi
  echo "[hop wake] ${iface} mac=${mac} state=${oper} wol=${wol_state} persisted=${PERSISTED}"
  if [ "$oper" = "up" ] && [ -z "$PRIMARY_MAC" ] && [ -n "$mac" ]; then
    PRIMARY_MAC="$mac"
  fi
  if [ -z "$FALLBACK_MAC" ] && [ -n "$mac" ]; then
    FALLBACK_MAC="$mac"
  fi
done
CHOSEN="${PRIMARY_MAC:-$FALLBACK_MAC}"
if [ -n "$CHOSEN" ]; then
  echo "HOP_WOL_MAC=${CHOSEN}"
  echo "HOP_WOL_PERSISTED=${PERSISTED}"
fi
if [ "$FOUND" -eq 0 ]; then
  echo "[hop wake] no physical wired Ethernet NIC found"
elif [ "$PERSISTED" = "no" ]; then
  echo "[hop wake] run 'sudo hop wake --setup' (with ethtool installed) to persist Wake-on-LAN across reboots"
fi
"#
}

fn windows_wol_setup_ps() -> &'static str {
    r#"$ErrorActionPreference='SilentlyContinue'; $primary=''; $fallback=''; Get-NetAdapter -Physical | Where-Object { $_.MediaType -like '*802.3*' -or $_.InterfaceDescription -notmatch 'Wi-Fi|Wireless|Bluetooth|Virtual|Tailscale' } | ForEach-Object { Set-NetAdapterAdvancedProperty -Name $_.Name -RegistryKeyword '*WakeOnMagicPacket' -RegistryValue 1; Set-NetAdapterAdvancedProperty -Name $_.Name -RegistryKeyword 'S5WakeOnLan' -RegistryValue 1; Set-NetAdapterAdvancedProperty -Name $_.Name -RegistryKeyword '*WakeOnMagicPacketFromS5' -RegistryValue 1; Set-NetAdapterPowerManagement -Name $_.Name -WakeOnMagicPacket Enabled; $mac = ($_.MacAddress -replace '-',':').ToLower(); Write-Output ("[hop wake] " + $_.Name + " mac=" + $mac + " state=" + $_.Status); if ($_.Status -eq 'Up' -and -not $primary) { $primary = $mac }; if (-not $fallback) { $fallback = $mac } }; $chosen = if ($primary) { $primary } else { $fallback }; if ($chosen) { Write-Output ("HOP_WOL_MAC=" + $chosen); Write-Output "HOP_WOL_PERSISTED=yes" }"#
}

pub fn cmd_wake_enroll(cfg: &HopConfig, alias: &str, via_override: Option<&str>) -> Result<()> {
    let dev = lookup(cfg, alias)?;
    if alias == cfg.self_label() {
        return cmd_wake_setup();
    }
    if let Some(v) = via_override {
        let _ = lookup(cfg, v)?;
    }

    let os_probe = run_remote_capture(cfg, alias, &["uname -s".to_string()], false)
        .ok()
        .map(|s| s.trim().to_string());

    let out = match os_probe.as_deref() {
        Some("Linux") => {
            let cmd = format!(
                "bash --noprofile --norc -eo pipefail -c {}",
                sh_quote(linux_wol_setup_script())
            );
            run_remote_capture(cfg, alias, &[cmd], false)?
        }
        Some("Darwin") => {
            bail!("'{alias}' is macOS; macOS Wake for Network Access uses `sudo pmset -a womp 1` locally")
        }
        _ => {
            let ps_cmd = format!(
                "powershell -NoProfile -ExecutionPolicy Bypass -Command \"{}\"",
                windows_wol_setup_ps().replace('"', "\\\"")
            );
            run_remote_capture(cfg, alias, &[ps_cmd], false)?
        }
    };

    let mut discovered_mac: Option<String> = None;
    let mut persisted = String::from("no");
    for line in out.lines() {
        if let Some(m) = line.strip_prefix("HOP_WOL_MAC=") {
            let hex = validate_mac_hex(m.trim())?;
            discovered_mac = Some(format_colon_mac(&hex));
        } else if let Some(p) = line.strip_prefix("HOP_WOL_PERSISTED=") {
            persisted = p.trim().to_string();
        } else if !line.trim().is_empty() {
            println!("{line}");
        }
    }

    let mac = discovered_mac.with_context(|| {
        format!("could not detect a physical wired Ethernet MAC on '{alias}'")
    })?;

    let chosen_via = via_override
        .map(str::to_string)
        .or_else(|| dev.wol_via.clone())
        .or_else(|| lan_peer_relays(cfg, alias, dev).into_iter().next());

    upsert_device_wol_in_config(alias, &mac, chosen_via.as_deref())?;
    let persist_note = match persisted.as_str() {
        "yes" => "yes",
        "ro-rootfs" => "ro-rootfs (appliance)",
        "udev-only" => "udev-only",
        _ => "no (run `sudo hop wake --setup` on target)",
    };
    println!(
        "Enrolled Wake-on-LAN for {alias}: wol_mac = \"{mac}\"{} (persisted={persist_note})",
        chosen_via
            .as_deref()
            .map(|v| format!(", wol_via = \"{v}\""))
            .unwrap_or_default(),
    );
    Ok(())
}

fn upsert_device_wol_in_config(alias: &str, mac: &str, wol_via: Option<&str>) -> Result<()> {
    let cfg_path = crate::config::config_path()?;
    if cfg_path.symlink_metadata()?.file_type().is_symlink() {
        bail!(
            "refusing to modify symlinked devices.toml at {}",
            cfg_path.display()
        );
    }
    let raw = std::fs::read_to_string(&cfg_path)
        .with_context(|| format!("failed reading {}", cfg_path.display()))?;
    let header = format!("[devices.{alias}]");
    let mut lines: Vec<String> = raw.lines().map(str::to_string).collect();

    let Some(start_idx) = lines.iter().position(|l| l.trim() == header) else {
        bail!("section `{header}` not found in {}", cfg_path.display());
    };
    let end_idx = lines
        .iter()
        .enumerate()
        .skip(start_idx + 1)
        .find(|(_, l)| {
            let t = l.trim();
            t.starts_with('[') && t.ends_with(']')
        })
        .map(|(i, _)| i)
        .unwrap_or(lines.len());

    let mut mac_idx = None;
    let mut via_idx = None;
    for (i, line) in lines.iter().enumerate().take(end_idx).skip(start_idx + 1) {
        let t = line.trim_start();
        if t.starts_with("wol_mac") && t.contains('=') {
            mac_idx = Some(i);
        } else if t.starts_with("wol_via") && t.contains('=') {
            via_idx = Some(i);
        }
    }

    let mac_line = format!("wol_mac = \"{mac}\"");
    if let Some(i) = mac_idx {
        lines[i] = mac_line;
    } else {
        let insert_at = via_idx.unwrap_or(end_idx);
        lines.insert(insert_at, mac_line);
        if let Some(v) = via_idx.as_mut()
            && *v >= insert_at
        {
            *v += 1;
        }
        mac_idx = Some(insert_at);
    }

    if let Some(via) = wol_via {
        let via_line = format!("wol_via = \"{via}\"");
        if let Some(i) = via_idx {
            lines[i] = via_line;
        } else {
            let insert_at = mac_idx.map(|i| i + 1).unwrap_or(end_idx);
            lines.insert(insert_at, via_line);
        }
    }

    let mut out = lines.join("\n");
    if raw.ends_with('\n') || !out.ends_with('\n') {
        out.push('\n');
    }

    // Validate resulting TOML parses cleanly before replacing devices.toml
    let _: HopConfig =
        toml::from_str(&out).context("updated devices.toml failed validation; aborting write")?;

    let parent = cfg_path
        .parent()
        .context("devices.toml has no parent directory")?;
    let tmp_path = parent.join(format!(".devices.toml.tmp.{}", std::process::id()));
    std::fs::write(&tmp_path, &out)
        .with_context(|| format!("failed writing temp config {}", tmp_path.display()))?;
    std::fs::rename(&tmp_path, &cfg_path)
        .with_context(|| format!("failed replacing {}", cfg_path.display()))?;
    Ok(())
}

pub fn cmd_power(
    cfg: &HopConfig,
    alias: &str,
    action: PowerAction,
    delay_mins: u32,
    force: bool,
) -> Result<()> {
    let dev = lookup(cfg, alias)?;
    let verb = match action {
        PowerAction::Shutdown => "shutdown",
        PowerAction::Reboot => "reboot",
    };
    if alias == cfg.self_label() && !force {
        bail!("refusing to {verb} local device '{alias}' without --force");
    }

    let os_probe = run_remote_capture(cfg, alias, &["uname -s".to_string()], false)
        .ok()
        .map(|s| s.trim().to_string());

    match os_probe.as_deref() {
        Some("Linux") => {
            let flag = match action {
                PowerAction::Shutdown => "-h",
                PowerAction::Reboot => "-r",
            };
            let fallback = match action {
                PowerAction::Shutdown => "/usr/bin/systemctl poweroff",
                PowerAction::Reboot => "/usr/bin/systemctl reboot",
            };
            let sudo_check = format!(
                "if [ \"$(id -u)\" -eq 0 ]; then P=\"\"; \
                 elif sudo -n true 2>/dev/null || sudo -nl /usr/sbin/shutdown >/dev/null 2>&1 || sudo -nl /sbin/shutdown >/dev/null 2>&1 || sudo -nl {fallback} >/dev/null 2>&1; then P=\"sudo -n\"; \
                 else echo \"passwordless sudo required for {verb}\" >&2; exit 1; fi"
            );
            let remote_cmd = if delay_mins > 0 {
                format!("sh -c '{sudo_check}; $P /usr/sbin/shutdown {flag} +{delay_mins}'")
            } else {
                format!(
                    "sh -c '{sudo_check}; nohup sh -c \"sleep 1; $P /usr/sbin/shutdown {flag} now 2>/dev/null || $P {fallback}\" >/dev/null 2>&1 </dev/null &'"
                )
            };
            run_remote_capture(cfg, alias, &[remote_cmd], false)?;
        }
        Some("Darwin") => {
            let flag = match action {
                PowerAction::Shutdown => "-h",
                PowerAction::Reboot => "-r",
            };
            let sudo_check = format!(
                "sudo -n true 2>/dev/null || sudo -nl /sbin/shutdown >/dev/null 2>&1 || {{ echo \"passwordless sudo required for {verb}\" >&2; exit 1; }}"
            );
            let remote_cmd = if delay_mins > 0 {
                format!("sh -c '{sudo_check}; sudo -n /sbin/shutdown {flag} +{delay_mins}'")
            } else {
                format!(
                    "sh -c '{sudo_check}; nohup sh -c \"sleep 1; sudo -n /sbin/shutdown {flag} now\" >/dev/null 2>&1 </dev/null &'"
                )
            };
            run_remote_capture(cfg, alias, &[remote_cmd], false)?;
        }
        _ => {
            let flag = match action {
                PowerAction::Shutdown => "/s",
                PowerAction::Reboot => "/r",
            };
            let delay_secs = if delay_mins == 0 { 1 } else { delay_mins * 60 };
            let remote_cmd = format!("shutdown.exe {flag} /f /t {delay_secs}");
            run_remote_capture(cfg, alias, &[remote_cmd], false)?;
        }
    }

    let timing = if delay_mins == 0 {
        "now".to_string()
    } else {
        format!("in {delay_mins} min")
    };
    match action {
        PowerAction::Shutdown => {
            println!("Shutting down {alias} ({timing})");
            if dev.wol_mac.is_some() {
                println!("  Wake later with: hop wake {alias}");
            }
        }
        PowerAction::Reboot => {
            println!("Rebooting {alias} ({timing})");
        }
    }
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

pub(crate) fn send_magic_packet_targets(mac_str: &str, targets: &[String]) -> Result<()> {
    let clean = validate_mac_hex(mac_str)?;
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
    let mut sent = 0usize;
    let mut last_err = None;
    for dst in targets {
        for port in [9u16, 7u16] {
            match sock.send_to(&packet, format!("{dst}:{port}")) {
                Ok(_) => sent += 1,
                Err(e) => last_err = Some(e),
            }
        }
    }
    if sent == 0 {
        if let Some(e) = last_err {
            return Err(e.into());
        }
        bail!("no Wake-on-LAN broadcast targets available");
    }
    Ok(())
}
