#![forbid(unsafe_code)]

mod carrier;
mod config;
mod connect;
mod graph;
mod hopnet;
mod lsa;
mod mesh;
mod mesh_daemon;
mod routed;
mod serve;
mod setup;
mod ui;
mod vault;
mod vault_agent;
mod vault_crypto;
mod vault_store;
mod waked;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};

use crate::config::{load_config, load_config_for_mesh_daemon};
use crate::serve::{FleetServerAddOptions, ServeUpOptions};

#[derive(Parser)]
#[command(
    name = "hop",
    version,
    about = "Trusted device network (hopnet) across LAN, Tailscale, ZeroTier, and custom VPNs: 1/2/3-hop SSH, tunnels, and automatic dev-server access"
)]
struct Cli {
    /// Emit machine-readable JSON
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Show hopnet status: transports, trusted devices, one-way relays, and declared dev servers
    #[command(alias = "hopnet")]
    Net {
        /// Also query awake trusted peers in parallel
        #[arg(long)]
        fleet: bool,
    },
    /// Open a declared dev server from anywhere on your hopnet over the fastest available route
    Open {
        /// Server id (e.g. project:name), unique name, or project name
        target: String,
        /// Restrict lookup to a specific trusted device alias
        #[arg(long)]
        device: Option<String>,
        /// Local bind port when tunneling a remote server (defaults to matching remote port)
        #[arg(long)]
        local_port: Option<u16>,
        /// Require direct 1-hop only (disable 2/3-hop relays)
        #[arg(long)]
        direct: bool,
        /// Print the local URL without launching a browser
        #[arg(long)]
        no_browser: bool,
    },
    /// List configured devices (with optional live 1-hop reachability probe)
    Devices {
        #[arg(long)]
        check: bool,
    },
    /// Probe LAN/Tailscale/ZeroTier/VPN edges across relays and compute fastest 1/2/3-hop acyclic routes
    Probe {
        /// Probe only direct edges from this host (used internally by relay queries)
        #[arg(long)]
        local: bool,
    },
    /// Interactive shell via fastest 1/2/3-hop path (et/mosh/ssh -J + tmux)
    Ssh {
        device: String,
        #[arg(long)]
        raw_ssh: bool,
        #[arg(long)]
        mosh: bool,
        #[arg(long)]
        no_tmux: bool,
        /// Require direct 1-hop only (disable 2/3-hop relays)
        #[arg(long)]
        direct: bool,
    },
    /// Run a non-interactive command via fastest 1/2/3-hop path
    Run {
        device: String,
        #[arg(long)]
        direct: bool,
        #[arg(trailing_var_arg = true, required = true)]
        command: Vec<String>,
    },
    /// Copy files via rsync over fastest 1/2/3-hop path (device:path)
    Cp {
        src: String,
        dst: String,
        #[arg(long)]
        direct: bool,
    },
    /// Forward a server or port locally over SSH (`hop tunnel <server>` or `hop tunnel <device> <target>`)
    Tunnel {
        /// Device alias (when passing 2 args) or server id/name across hopnet (when passing 1 arg)
        first: String,
        /// Remote port number or declared server id/name on `<first>`
        second: Option<String>,
        /// Local bind port (defaults to matching remote port)
        #[arg(long)]
        local_port: Option<u16>,
        /// Require direct 1-hop only (disable 2/3-hop relays)
        #[arg(long)]
        direct: bool,
    },
    /// Inspect, expose, sync, and watch hopnet dev servers across Tailscale, Cloudflare ingress, and direct VPN/ZeroTier/LAN transports
    Serve {
        /// Also query awake trusted peer devices in parallel
        #[arg(long)]
        fleet: bool,
        #[command(subcommand)]
        action: Option<ServeAction>,
    },
    /// Run unified, idempotent machine setup (bin, wol, power, mesh, routed, waked) — all at once or `--only <list>`
    Setup {
        /// Run only specific setup component(s) (comma-separated or repeated: bin, wol, power, mesh, routed, waked)
        #[arg(long, value_enum, value_delimiter = ',')]
        only: Vec<setup::SetupComponent>,
    },
    /// Send Wake-on-LAN (SSH relay -> signed cloud wake queue -> local), or arm/enroll WoL (`--setup`, `--enroll`)
    Wake {
        /// Target device alias (required unless `--setup` is used)
        device: Option<String>,
        /// Override relay alias for sending the magic packet
        #[arg(long)]
        via: Option<String>,
        /// Skip SSH relays and enqueue an ML-DSA-65 signed wake directly to `[hopnet] wake_url`
        #[arg(long)]
        cloud: bool,
        /// Arm persistent Wake-on-LAN on this local machine and print its wired MAC(s)
        #[arg(long)]
        setup: bool,
        /// Remotely arm persistent Wake-on-LAN on `<device>` and save `wol_mac` / `wol_via` to devices.toml
        #[arg(long)]
        enroll: bool,
    },
    /// Non-code-executing outbound signed Wake-on-LAN poller daemon (for LAN relays including TrueNAS)
    Waked {
        #[command(subcommand)]
        action: WakedAction,
    },
    /// Gracefully shut down a remote device over hop (Linux, macOS, Windows)
    Shutdown {
        /// Target device alias
        device: String,
        /// Delay shutdown by N minutes (default: immediate)
        #[arg(long, default_value_t = 0)]
        delay: u32,
        /// Allow targeting the local device (`self_name`)
        #[arg(long)]
        force: bool,
    },
    /// Reboot a remote device over hop (Linux, macOS, Windows)
    Reboot {
        /// Target device alias
        device: String,
        /// Delay reboot by N minutes (default: immediate)
        #[arg(long, default_value_t = 0)]
        delay: u32,
        /// Allow targeting the local device (`self_name`)
        #[arg(long)]
        force: bool,
    },
    /// Run a configured dual-boot/power target (e.g. `hop boot <device> <target>`)
    Boot { device: String, target: String },
    /// Inspect or stream the live weighted multigraph topology (hop.topology/v2)
    Graph {
        /// Stream live SSE updates as NDJSON from the local `hop routed` daemon
        #[arg(long)]
        watch: bool,
        /// Emit the allowlist-built redacted projection (safe for public/cloud dashboards)
        #[arg(long)]
        redacted: bool,
    },
    /// Unprivileged multigraph link-state routing daemon (ML-DSA-65 LSDB + live SSE dashboard)
    Routed {
        #[command(subcommand)]
        action: RoutedAction,
    },
    /// Blind UDP datagram carrier for inner WireGuard + Rosenpass over outer relays
    Carrier {
        #[command(subcommand)]
        action: CarrierAction,
    },
    /// Restricted enrolled-target TCP stream forwarder (used on relays for egress-bound legs)
    Stream {
        /// Enrolled target alias in this node's devices.toml
        #[arg(long)]
        target: String,
        /// Specific enrolled host for target (defaults to first enrolled host)
        #[arg(long)]
        host: Option<String>,
        /// Optional local OS egress interface to bind
        #[arg(long)]
        iface: Option<String>,
    },
    /// Internal linear 2..=64 hop SSH proxy-chain executor
    #[command(hide = true)]
    ProxyChain {
        #[arg(long = "hop", required = true)]
        hops: Vec<String>,
        #[arg(long)]
        batch: bool,
    },
    /// Internal flat Unix-socket stdio bridge for proxy-chain
    #[command(hide = true)]
    UnixCat {
        sock: std::path::PathBuf,
    },
    /// Manage the zero-trust inner WireGuard pairwise-PSK mesh (`inner` tier devices only)
    Mesh {
        #[command(subcommand)]
        action: MeshAction,
    },
    /// Inspect and pin verified Ed25519 SSH host keys into ~/.ssh/known_hosts
    Keys {
        #[command(subcommand)]
        action: KeysAction,
    },
    /// Audit zero-trust security posture (PQ KEX, pinned host keys, inner/outer tiers, pairwise PSKs)
    #[command(alias = "security")]
    Doctor,
    /// Manage the causal, event-driven inner-to-inner vault & deterministic HKDF-SHA-512 subkeys
    Vault {
        #[command(subcommand)]
        action: VaultAction,
    },
}

#[derive(Subcommand)]
enum VaultAction {
    /// Initialize a root vault workstation from the canonical Principia Shamir VMK (derives isolated hop PRK)
    Init {
        /// Read canonical 32-byte VMK from local macOS Keychain (`principia-vault-vmk`)
        #[arg(long)]
        from_principia: bool,
        /// Read canonical 32-byte base64url VMK from stdin
        #[arg(long)]
        vmk_stdin: bool,
        /// Allocate a fresh writer incarnation ID (only after restoring a cloned machine)
        #[arg(long)]
        new_incarnation: bool,
    },
    /// Enroll another `tier = "inner"` + `vault_role = "root"` workstation (provisions hop PRK, never raw Principia VMK)
    EnrollRoot { peer: String },
    /// Accept root enrollment bundle on stdin (manual offline/local bootstrap only; remote enrollment uses `hop vault rpc`)
    #[command(hide = true)]
    AcceptRoot {
        #[arg(long)]
        local_bootstrap: bool,
    },
    /// Enroll a read-only `tier = "inner"` + `vault_role = "leaf"` appliance with scoped item grant keys
    EnrollLeaf { peer: String },
    /// Accept leaf enrollment bundle on stdin (manual offline/local bootstrap only; remote enrollment uses `hop vault rpc`)
    #[command(hide = true)]
    AcceptLeaf {
        #[arg(long)]
        local_bootstrap: bool,
    },
    /// Deterministically derive a domain-separated 256-bit subkey via HKDF-SHA-512 and register/sync it
    Derive {
        /// Immutable scope identifier (e.g. `zfs`, `apfs`, `disk-image`, `luks2`, `client-backup`)
        scope: String,
        /// Immutable target identifier (e.g. `tank-data`, `acasis-bulk`, `acasis-vault`, `pc1-linux`)
        target: String,
        /// Generation number (starts at 1)
        #[arg(long = "gen", default_value_t = 1)]
        generation: u64,
        /// Output representation: `base64url` (43 chars), `hex` (64 chars), or `raw-base64`
        #[arg(long, default_value = "base64url")]
        format: String,
        /// Optional non-secret consumer hint stored in vault-registry.toml
        #[arg(long)]
        hint: Option<String>,
        /// Also save the derived credential to the local OS Keychain
        #[arg(long)]
        keychain: bool,
        /// Print the derived secret to stdout
        #[arg(long)]
        print: bool,
    },
    /// Staged key rotation (`rotate <scope> <target>` proposes gen+1; `--confirm` activates after consumer verification)
    Rotate {
        scope: String,
        target: String,
        #[arg(long)]
        confirm: bool,
        #[arg(long)]
        print: bool,
    },
    /// Store a secret value read from stdin (never CLI argv) and immediately push to eligible inner peers
    Set {
        item: String,
        #[arg(long)]
        note: Option<String>,
    },
    /// Retrieve a secret value (fails closed on Conflict, Quarantined, or Deleted)
    Get { item: String },
    /// Tombstone (delete) a vault item and immediately fan out to eligible inner peers
    Rm { item: String },
    /// Resolve a causal conflict by selecting one of the conflicting head revision prefixes
    Resolve {
        item: String,
        #[arg(long)]
        keep: String,
    },
    /// Event-driven bilateral sync across awake inner peers (optional `--peer <alias>`)
    Sync {
        #[arg(long)]
        peer: Option<String>,
    },
    /// One-shot wake-up / PostUp pull from an available root workstation
    Pull {
        #[arg(long)]
        from: Option<String>,
    },
    /// Export HMAC-SHA-512 authenticated non-secret `vault-registry.toml` for forever Shamir recovery
    ExportRegistry {
        #[arg(long)]
        out: Option<String>,
    },
    /// Verify HMAC-SHA-512 authenticity of a `vault-registry.toml` export
    VerifyRegistry {
        #[arg(long)]
        path: Option<String>,
    },
    /// Show local vault role, backend, causal items/conflicts, and inner/outer isolation
    Status,
    /// Manage the macOS Aqua Keychain broker LaunchAgent (enables incoming SSH vault RPCs)
    Agent {
        #[command(subcommand)]
        action: VaultAgentAction,
    },
    /// Fixed authenticated RPC entrypoint for inner vault sync/pull/enrollment (suitable for OpenSSH forced `command=...`)
    #[command(hide = true)]
    Rpc {
        #[arg(long)]
        peer: String,
        #[arg(long)]
        role: String,
    },
}

#[derive(Subcommand)]
enum VaultAgentAction {
    /// Install and start the macOS Aqua Keychain broker LaunchAgent (no sudo required; works over SSH)
    Install,
    /// Stop and remove the macOS Aqua Keychain broker LaunchAgent
    Uninstall,
    /// Show whether the macOS Aqua Keychain broker is installed and responding
    Status,
    /// Run the foreground Aqua Keychain broker loop (invoked by launchd)
    #[command(hide = true)]
    Run,
}

#[derive(Subcommand)]
enum MeshAction {
    /// Generate this device's WireGuard keypair under ~/.config/hop/mesh/ (0600)
    Init {
        /// Inner mesh IP address to suggest for devices.toml (e.g. 10.99.0.2)
        #[arg(long)]
        ip: Option<String>,
        /// Regenerate the local private key even if one already exists
        #[arg(long)]
        force: bool,
    },
    /// Generate a unique offline 256-bit pairwise PresharedKey for an inner-tier peer
    Psk {
        /// Inner-tier peer alias (outer nodes are rejected)
        peer: String,
        /// Replace an existing pairwise PSK with a fresh random 256-bit key
        #[arg(long)]
        rotate: bool,
        /// Print the generated base64 PSK to stdout for direct offline transfer
        #[arg(long)]
        print: bool,
    },
    /// Import a pairwise 256-bit PresharedKey for an inner-tier peer from stdin (never CLI argv)
    ImportPsk {
        /// Inner-tier peer alias (outer nodes are rejected)
        peer: String,
    },
    /// Render standard WireGuard wg-quick config (0600) for all PSK-paired inner peers (fails closed if any PSK is missing)
    Render {
        /// Optional output path (defaults to ~/.config/hop/mesh/<interface>.conf)
        #[arg(long)]
        out: Option<String>,
    },
    /// Show inner PSK mesh posture, live WireGuard handshakes, and excluded outer-tier nodes
    Status,
    /// Install, remove, or inspect the system daemon (macOS LaunchDaemon / Linux systemd) for `wg-hop` + Rosenpass
    Daemon {
        #[command(subcommand)]
        action: MeshDaemonAction,
    },
}

#[derive(Subcommand)]
enum MeshDaemonAction {
    /// Install & start a root-owned system daemon (LaunchDaemon on macOS, systemd on Linux) for `wg-hop` + Rosenpass
    Install,
    /// Stop and remove the installed `wg-hop` + Rosenpass system daemon (preserves ~/.config/hop/mesh keys)
    Uninstall,
    /// Show whether the system daemon is installed and running
    Status,
}

#[derive(Subcommand)]
enum KeysAction {
    /// Scan and pin Ed25519 SSH host keys into ~/.ssh/known_hosts (refuses to overwrite changed keys without --replace)
    Pin {
        /// Optional device alias (omitting pins all configured devices)
        device: Option<String>,
        /// Explicitly allow replacing an existing changed Ed25519 host key
        #[arg(long)]
        replace: bool,
    },
}

#[derive(Subcommand)]
enum ServeAction {
    /// List project servers, fleet servers, active hopnet routes, and access audit
    Ls {
        /// Also query awake trusted peer devices in parallel
        #[arg(long)]
        fleet: bool,
    },
    /// Expose a local server (or `--all` running declared servers) to trusted hopnet peers
    Up {
        /// Server id (e.g. project:name), unique name, or local port (omit when using `--all`)
        target: Option<String>,
        /// Expose all currently running declared servers (same as `hop serve sync --no-prune`)
        #[arg(long)]
        all: bool,
        /// Tailnet HTTPS port (defaults to server port, or 443 for local port 80/443)
        #[arg(long)]
        https_port: Option<u16>,
        /// Register an ad-hoc/ephemeral server with a clean label (auto-prunes when process exits)
        #[arg(long)]
        name: Option<String>,
        /// Optional project tag for a labeled ephemeral server
        #[arg(long)]
        project: Option<String>,
        /// Optional description for a labeled ephemeral server
        #[arg(long)]
        desc: Option<String>,
        /// Optional TTL duration for a labeled ephemeral server (e.g. 30m, 4h, 1d)
        #[arg(long)]
        ttl: Option<String>,
        /// Register/expose without requiring Tailscale Serve (useful with Cloudflare/direct watch)
        #[arg(long)]
        local_only: bool,
        /// Preview actions without changing routes (used with `--all`)
        #[arg(long)]
        dry_run: bool,
        /// Override fail-closed check when untrusted peers have inbound access
        #[arg(long)]
        allow_untrusted: bool,
    },
    /// Push a one-shot hopnet heartbeat (and optional snapshot) to `[hopnet] push_url`
    Push {
        /// Print payload without posting
        #[arg(long)]
        dry_run: bool,
        /// Also run `[hopnet] snapshot_cmd` and push to `snapshot_url`
        #[arg(long)]
        with_snapshot: bool,
    },
    /// Reconcile declared servers once: expose all running servers and prune dead routes
    Sync {
        /// Preview exposure and prune changes without modifying routes
        #[arg(long)]
        dry_run: bool,
        /// Skip pruning stopped upstreams
        #[arg(long)]
        no_prune: bool,
        /// Override fail-closed check when untrusted peers have inbound access
        #[arg(long)]
        allow_untrusted: bool,
    },
    /// Continuously expose running declared servers across Tailscale, Cloudflare ingress, and/or direct allowlisted VPN/ZeroTier/LAN IPs and push heartbeats
    Watch {
        /// Poll interval in seconds (overrides `[hopnet] poll_secs`, clamped 2..=60)
        #[arg(long)]
        interval: Option<u64>,
        /// Local VPN/ZeroTier/WireGuard/LAN interface IP(s) to bind direct allowlisted proxy (repeatable)
        #[arg(long = "bind")]
        bind_ips: Vec<String>,
        /// Override fail-closed check when untrusted peers have inbound access
        #[arg(long)]
        allow_untrusted: bool,
    },
    /// Install, inspect, or remove the background `hop serve watch` user service (launchd / systemd)
    Daemon {
        #[command(subcommand)]
        action: DaemonAction,
    },
    /// Stop serving a tailnet HTTPS route by server id/name/port (or `--all`)
    Down {
        /// Server id/name, upstream port, or exposed HTTPS port
        target: Option<String>,
        /// Reset all active tailscale serve routes on this device
        #[arg(long)]
        all: bool,
        /// Preview routes that would be stopped without changing Tailscale config
        #[arg(long)]
        dry_run: bool,
    },
    /// Remove active tailscale serve routes whose local upstream port is down
    Prune {
        /// Preview stale routes that would be removed without changing Tailscale config
        #[arg(long)]
        dry_run: bool,
    },
    /// Register a non-project fleet server in ~/.config/hop/servers.toml
    Add {
        /// Short server name (e.g. proxmox, grafana)
        name: String,
        #[arg(long)]
        port: u16,
        /// Owning device alias from devices.toml (defaults to this device)
        #[arg(long)]
        device: Option<String>,
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// Upstream scheme (`http` or `https`)
        #[arg(long, default_value = "http")]
        scheme: String,
        /// Optional mount path (e.g. `/ui`)
        #[arg(long)]
        path: Option<String>,
        #[arg(long)]
        description: Option<String>,
    },
    /// Remove a non-project fleet server from ~/.config/hop/servers.toml
    Rm {
        name: String,
        /// Restrict removal to a specific device alias
        #[arg(long)]
        device: Option<String>,
    },
}

#[derive(Subcommand)]
enum RoutedAction {
    /// Run the link-state routing daemon and local SSE topology dashboard in the foreground
    Run,
    /// Generate or print this node's ML-DSA-65 LSA signing public key for devices.toml
    Keygen {
        #[arg(long)]
        force: bool,
    },
    /// Install and start the unprivileged `hop routed` user service (LaunchAgent / systemd)
    Install,
    /// Stop and remove the `hop routed` user service
    Uninstall,
    /// Show whether `hop routed` is installed and serving live topology
    Status,
    /// Internal bidirectional LSA sync endpoint invoked over PQ-SSH
    #[command(hide = true)]
    PeerSync {
        #[arg(long, default_value = "outer")]
        scope: String,
    },
}

#[derive(Subcommand)]
enum CarrierAction {
    /// Serve an enrolled opaque carrier handle on a relay/ingress node (reads [carrier_handles])
    Serve {
        #[arg(long)]
        handle: String,
    },
    /// Dial an inner peer over a blind UDP carrier across 1..=64 relay hops (including outer relays)
    Dial {
        /// Inner peer alias
        peer: String,
        /// Opaque carrier handle enrolled on the destination relay/ingress
        #[arg(long)]
        handle: String,
        /// Ordered relay alias chain (comma-separated or repeated --via)
        #[arg(long, value_delimiter = ',', required = true)]
        via: Vec<String>,
        /// Local loopback UDP port for WireGuard traffic (0 = ephemeral)
        #[arg(long, default_value_t = 0)]
        wg_port: u16,
        /// Local loopback UDP port for Rosenpass traffic (0 = ephemeral)
        #[arg(long, default_value_t = 0)]
        rp_port: u16,
        /// Automatically apply `wg set ... endpoint 127.0.0.1:<wg_port>` (requires wg privileges)
        #[arg(long)]
        apply_wg: bool,
    },
    /// Show active local blind UDP carriers
    Status,
}

#[derive(Subcommand)]
enum WakedAction {
    /// Run the outbound signed Wake-on-LAN poller loop in the foreground
    Run {
        /// Poll interval in seconds (2..=60, default 5)
        #[arg(long, default_value_t = 5)]
        interval: u64,
        /// Poll once and exit (useful for testing or cron)
        #[arg(long)]
        once: bool,
        /// Allow http://127.0.0.1:<port> for local testing only
        #[arg(long, hide = true)]
        allow_insecure_http: bool,
    },
    /// Install and start the hardened user service for `hop waked`
    Install,
    /// Stop and remove the user service for `hop waked`
    Uninstall,
    /// Show `hop waked` service status
    Status,
    /// Generate a 256-bit symmetric key for optional HMAC-SHA-512 dashboard wakes
    KeygenHmac {
        /// Overwrite existing `~/.config/hop/wake-hmac.key`
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum DaemonAction {
    /// Install and start the user-level `hop serve watch` background service
    Install {
        #[arg(long)]
        dry_run: bool,
    },
    /// Stop and remove the user-level `hop serve watch` background service
    Uninstall {
        #[arg(long)]
        dry_run: bool,
    },
    /// Show whether the background `hop serve watch` user service is installed and running
    Status,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    // Scoped SUDO_USER config fallback ONLY for `hop mesh daemon` (never for arbitrary subcommands).
    if let Commands::Mesh {
        action: MeshAction::Daemon { action },
    } = cli.command
    {
        let (cfg, mesh_root) = load_config_for_mesh_daemon()?;
        return match action {
            MeshDaemonAction::Install => mesh_daemon::cmd_mesh_daemon_install(&cfg, &mesh_root),
            MeshDaemonAction::Uninstall => mesh_daemon::cmd_mesh_daemon_uninstall(&cfg),
            MeshDaemonAction::Status => mesh_daemon::cmd_mesh_daemon_status(&cfg, cli.json),
        };
    }

    // Allow `hop setup` and `hop wake --setup` before devices.toml exists (e.g. fresh machine install).
    if let Commands::Setup { only } = cli.command {
        return setup::cmd_setup(&only);
    }
    if let Commands::Wake { setup: true, .. } = cli.command {
        return connect::cmd_wake_setup();
    }

    // Dispatch `hop vault agent` BEFORE loading devices.toml so install/uninstall/run/status
    // still work even if devices.toml is missing or damaged.
    if let Commands::Vault {
        action: VaultAction::Agent { action },
    } = cli.command
    {
        return match action {
            VaultAgentAction::Install => vault_agent::cmd_agent_install(),
            VaultAgentAction::Uninstall => vault_agent::cmd_agent_uninstall(),
            VaultAgentAction::Status => vault_agent::cmd_agent_status(cli.json),
            VaultAgentAction::Run => vault_agent::cmd_agent_run(),
        };
    }

    // Fast path for internal unix-cat without loading devices.toml
    if let Commands::UnixCat { sock } = &cli.command {
        return carrier::cmd_unix_cat(sock);
    }

    let cfg = load_config()?;

    match cli.command {
        Commands::Net { fleet } => hopnet::cmd_net(&cfg, fleet, cli.json)?,
        Commands::Open {
            target,
            device,
            local_port,
            direct,
            no_browser,
        } => hopnet::cmd_open(
            &cfg,
            &target,
            device.as_deref(),
            local_port,
            direct,
            no_browser,
        )?,
        Commands::Devices { check } => connect::cmd_devices(&cfg, check, cli.json)?,
        Commands::Probe { local } => connect::cmd_probe(&cfg, local, cli.json)?,
        Commands::Ssh {
            device,
            raw_ssh,
            mosh,
            no_tmux,
            direct,
        } => connect::cmd_ssh(&cfg, &device, raw_ssh, mosh, no_tmux, direct)?,
        Commands::Run {
            device,
            direct,
            command,
        } => connect::cmd_run(&cfg, &device, &command, direct)?,
        Commands::Cp { src, dst, direct } => connect::cmd_cp(&cfg, &src, &dst, direct)?,
        Commands::Tunnel {
            first,
            second,
            local_port,
            direct,
        } => connect::cmd_tunnel(&cfg, &first, second.as_deref(), local_port, direct)?,
        Commands::Serve { fleet, action } => match action {
            None => serve::cmd_serve_ls(&cfg, fleet, cli.json)?,
            Some(ServeAction::Ls { fleet: sub_fleet }) => {
                serve::cmd_serve_ls(&cfg, fleet || sub_fleet, cli.json)?
            }
            Some(ServeAction::Up {
                target,
                all,
                https_port,
                name,
                project,
                desc,
                ttl,
                local_only,
                dry_run,
                allow_untrusted,
            }) => {
                if all {
                    hopnet::cmd_serve_sync(&cfg, dry_run, true, allow_untrusted)?;
                } else {
                    let Some(t) = target.as_deref() else {
                        bail!("missing <TARGET> (pass a server id/name/port, or `--all`)");
                    };
                    serve::cmd_serve_up(
                        &cfg,
                        ServeUpOptions {
                            target: t,
                            https_port,
                            allow_untrusted,
                            name: name.as_deref(),
                            project: project.as_deref(),
                            description: desc.as_deref(),
                            ttl: ttl.as_deref(),
                            local_only,
                        },
                    )?;
                }
            }
            Some(ServeAction::Push {
                dry_run,
                with_snapshot,
            }) => hopnet::cmd_serve_push(&cfg, dry_run, with_snapshot)?,
            Some(ServeAction::Sync {
                dry_run,
                no_prune,
                allow_untrusted,
            }) => hopnet::cmd_serve_sync(&cfg, dry_run, no_prune, allow_untrusted)?,
            Some(ServeAction::Watch {
                interval,
                bind_ips,
                allow_untrusted,
            }) => hopnet::cmd_serve_watch(&cfg, interval, &bind_ips, allow_untrusted)?,
            Some(ServeAction::Daemon { action }) => match action {
                DaemonAction::Install { dry_run } => hopnet::cmd_serve_daemon("install", dry_run)?,
                DaemonAction::Uninstall { dry_run } => {
                    hopnet::cmd_serve_daemon("uninstall", dry_run)?
                }
                DaemonAction::Status => hopnet::cmd_serve_daemon("status", false)?,
            },
            Some(ServeAction::Down {
                target,
                all,
                dry_run,
            }) => serve::cmd_serve_down(&cfg, target.as_deref(), all, dry_run)?,
            Some(ServeAction::Prune { dry_run }) => serve::cmd_serve_prune(&cfg, dry_run)?,
            Some(ServeAction::Add {
                name,
                port,
                device,
                host,
                scheme,
                path,
                description,
            }) => serve::cmd_serve_add(
                &cfg,
                FleetServerAddOptions {
                    name: &name,
                    port,
                    device: device.as_deref(),
                    host: &host,
                    scheme: &scheme,
                    path: path.as_deref(),
                    description: description.as_deref(),
                },
            )?,
            Some(ServeAction::Rm { name, device }) => {
                serve::cmd_serve_rm(&cfg, &name, device.as_deref())?
            }
        },
        Commands::Setup { .. } => unreachable!("handled before config load"),
        Commands::Wake {
            device,
            via,
            cloud,
            setup,
            enroll,
        } => {
            if setup {
                connect::cmd_wake_setup()?;
            } else if enroll {
                let target = device
                    .as_deref()
                    .context("missing <DEVICE> for `hop wake --enroll <device>`")?;
                connect::cmd_wake_enroll(&cfg, target, via.as_deref())?;
            } else {
                let target = device
                    .as_deref()
                    .context("missing <DEVICE> (pass `<device>`, `--setup`, or `--enroll <device>`)")?;
                connect::cmd_wake(&cfg, target, via.as_deref(), cloud)?;
            }
        }
        Commands::Waked { action } => match action {
            WakedAction::Run {
                interval,
                once,
                allow_insecure_http,
            } => waked::cmd_waked_run(&cfg, interval, once, allow_insecure_http)?,
            WakedAction::Install => waked::cmd_waked_service(&cfg, "install")?,
            WakedAction::Uninstall => waked::cmd_waked_service(&cfg, "uninstall")?,
            WakedAction::Status => waked::cmd_waked_service(&cfg, "status")?,
            WakedAction::KeygenHmac { force } => waked::cmd_waked_keygen_hmac(force)?,
        },
        Commands::Shutdown {
            device,
            delay,
            force,
        } => connect::cmd_power(&cfg, &device, connect::PowerAction::Shutdown, delay, force)?,
        Commands::Reboot {
            device,
            delay,
            force,
        } => connect::cmd_power(&cfg, &device, connect::PowerAction::Reboot, delay, force)?,
        Commands::Boot { device, target } => connect::cmd_boot(&cfg, &device, &target)?,
        Commands::Graph { watch, redacted } => {
            routed::cmd_graph(&cfg, cli.json, watch, redacted)?
        }
        Commands::Routed { action } => match action {
            RoutedAction::Run => routed::cmd_routed_run(&cfg)?,
            RoutedAction::Keygen { force } => routed::cmd_routed_keygen(force, cli.json)?,
            RoutedAction::Install => routed::cmd_routed_service(&cfg, "install")?,
            RoutedAction::Uninstall => routed::cmd_routed_service(&cfg, "uninstall")?,
            RoutedAction::Status => routed::cmd_routed_service(&cfg, "status")?,
            RoutedAction::PeerSync { scope } => routed::cmd_routed_peer_sync(&cfg, &scope)?,
        },
        Commands::Carrier { action } => match action {
            CarrierAction::Serve { handle } => carrier::cmd_carrier_serve(&cfg, &handle)?,
            CarrierAction::Dial {
                peer,
                handle,
                via,
                wg_port,
                rp_port,
                apply_wg,
            } => carrier::cmd_carrier_dial(&cfg, &peer, &handle, &via, wg_port, rp_port, apply_wg)?,
            CarrierAction::Status => carrier::cmd_carrier_status(cli.json)?,
        },
        Commands::Stream {
            target,
            host,
            iface,
        } => carrier::cmd_stream(&cfg, &target, host.as_deref(), iface.as_deref())?,
        Commands::ProxyChain { hops, batch } => carrier::cmd_proxy_chain(&cfg, &hops, batch)?,
        Commands::UnixCat { .. } => unreachable!("handled before config load"),
        Commands::Mesh { action } => match action {
            MeshAction::Init { ip, force } => mesh::cmd_mesh_init(&cfg, ip.as_deref(), force)?,
            MeshAction::Psk {
                peer,
                rotate,
                print,
            } => mesh::cmd_mesh_psk(&cfg, &peer, rotate, print)?,
            MeshAction::ImportPsk { peer } => mesh::cmd_mesh_import_psk(&cfg, &peer)?,
            MeshAction::Render { out } => mesh::cmd_mesh_render(&cfg, out.as_deref())?,
            MeshAction::Status => mesh::cmd_mesh_status(&cfg, cli.json)?,
            MeshAction::Daemon { .. } => unreachable!("handled before global config load"),
        },
        Commands::Keys { action } => match action {
            KeysAction::Pin { device, replace } => {
                mesh::cmd_keys_pin(&cfg, device.as_deref(), replace)?
            }
        },
        Commands::Doctor => mesh::cmd_doctor(&cfg, cli.json)?,
        Commands::Vault { action } => match action {
            VaultAction::Init {
                from_principia,
                vmk_stdin,
                new_incarnation,
            } => vault::cmd_vault_init(&cfg, from_principia, vmk_stdin, new_incarnation)?,
            VaultAction::EnrollRoot { peer } => vault::cmd_vault_enroll_root(&cfg, &peer)?,
            VaultAction::AcceptRoot { local_bootstrap } => {
                vault::cmd_vault_accept_root_local(&cfg, local_bootstrap)?
            }
            VaultAction::EnrollLeaf { peer } => vault::cmd_vault_enroll_leaf(&cfg, &peer)?,
            VaultAction::AcceptLeaf { local_bootstrap } => {
                vault::cmd_vault_accept_leaf_local(&cfg, local_bootstrap)?
            }
            VaultAction::Derive {
                scope,
                target,
                generation,
                format,
                hint,
                keychain,
                print,
            } => vault::cmd_vault_derive(
                &cfg,
                vault::DeriveArgs {
                    scope: &scope,
                    target: &target,
                    generation,
                    format_str: &format,
                    hint: hint.as_deref(),
                    save_keychain: keychain,
                    print_secret: print,
                },
            )?,
            VaultAction::Rotate {
                scope,
                target,
                confirm,
                print,
            } => vault::cmd_vault_rotate(&cfg, &scope, &target, confirm, print)?,
            VaultAction::Set { item, note } => vault::cmd_vault_set(&cfg, &item, note.as_deref())?,
            VaultAction::Get { item } => vault::cmd_vault_get(&cfg, &item)?,
            VaultAction::Rm { item } => vault::cmd_vault_rm(&cfg, &item)?,
            VaultAction::Resolve { item, keep } => vault::cmd_vault_resolve(&cfg, &item, &keep)?,
            VaultAction::Sync { peer } => vault::cmd_vault_sync(&cfg, peer.as_deref())?,
            VaultAction::Pull { from } => vault::cmd_vault_pull(&cfg, from.as_deref())?,
            VaultAction::ExportRegistry { out } => {
                vault::cmd_vault_export_registry(&cfg, out.as_deref())?
            }
            VaultAction::VerifyRegistry { path } => {
                vault::cmd_vault_verify_registry(&cfg, path.as_deref())?
            }
            VaultAction::Status => vault::cmd_vault_status(&cfg, cli.json)?,
            VaultAction::Agent { .. } => unreachable!("handled before config load"),
            VaultAction::Rpc { peer, role } => vault::cmd_vault_rpc(&cfg, &peer, &role)?,
        },
    }
    Ok(())
}
