# hop

**Zero-trust device network across any VPN and LAN. Fastest-route SSH and private dev servers accessible across your hopnet.**

`hop` is a single-binary Rust CLI that unifies your machines into a **hopnet** over any combination of LAN, Tailscale, WireGuard, or custom VPNs. It races every configured address and relay to find the fastest working 1/2/3-hop path for shells, commands, file copies, and port tunnels, and keeps your declared development servers automatically reachable across your trusted devices only.

Your own machines sit in an `inner` tier with a WireGuard + Rosenpass mesh (`wg-hop`) with post-quantum OpenSSH defaults, and secret sync. Untrusted `outer` relays are useable to connect between hopnet inner devices, but never see inner keys or private dev servers.

> **Caveats:** `hop` wraps standard audited building blocks (WireGuard, Rosenpass, OpenSSH, and `ring`) in `#![forbid(unsafe_code)]` Rust, **but the combined CLI has not had an independent third-party security audit.** Installing the `wg-hop` system daemon (`hop mesh daemon install`) also requires `sudo`.

---

## Why hop?

- **One network across every transport:** List each machine's LAN, Tailscale, WireGuard, or Cloudflare SSH tunnel addresses in `devices.toml`. `hop` probes them and picks the fastest working route, falling back through 2- or 3-hop relays when direct paths fail.
- **Dev servers reachable from your devices only:** Run `hop open <server>` from any computer to find where a dev server is running and tunnel straight to it. For phones and browsers, `hop serve` exposes running servers over Tailscale HTTPS, a direct VPN/LAN allowlist, or a Cloudflare Tunnel ingress, restricted to your trusted devices.
- **`inner` / `outer` separation:** Mark personal devices `tier = "inner"` and one-way relays or untrusted hosts `tier = "outer"` (`relay = true`, `trusted = false`) so you can jump through outer nodes without sharing inner WireGuard PSKs, vault keys, or private dev servers with them.
- **Zero-trust transport (`wg-hop` + Rosenpass + PQ SSH):** Inner traffic is wrapped in WireGuard with offline pairwise pre-shared keys before it touches Tailscale or your ISP. Rosenpass (optional) rotates those keys every 2 minutes for post-quantum secrecy, alongside post-quantum OpenSSH defaults.
- **Direct inner vault (`hop vault`):** Sync secrets and derived keys directly between your `inner` workstations, with no cloud server.

---

## Configuration & CLI

### `~/.config/hop/devices.toml`

```toml
self_name = "laptop"
max_hops = 3
server_sources = ["kern servers --all --json"]  # optional external JSON server registries
trusted_peers = ["ethvor-ipad", "ethvor-iphone"]  # optional non-SSH trusted devices (names or IPs)

[status_sources]
# Optional pluggable per-device status commands included in fleet JSON and heartbeats
caf = "caf status --json"

[security]
kex_policy = "pq-strict"    # "pq-strict" (ML-KEM-768 + sntrup761), "non-nist-pq", or "auto"
strict_host_keys = true     # fail closed on unpinned/changed SSH host keys
forward_agent = false
identities_only = true
require_inner_mesh = false  # flip to true once wg-hop is live to block outer fallback for inner peers
allow_legacy_et = false

[mesh]
interface = "wg-hop"
subnet = "10.99.0.0/24"
listen_port = 51822
keepalive_secs = 25
rosenpass = true            # Classic McEliece + Kyber 2-minute PSK rotation over UDP listen_port+1

[vault]
# vault_id = "<32-hex from hop vault init>"
sync_on_write = true
require_inner_mesh = false

[hopnet]
# Exposure backends: "tailscale" (fail-closed HTTPS), "cloudflare" (local ingress + heartbeat), and/or "direct"
transports = ["tailscale", "cloudflare"]
bind_ips = []        # optional local WireGuard/LAN IP(s) for direct allowlisted proxy
rewrite_host = true  # rewrite HTTP Host header to 127.0.0.1:<port> on direct/cloudflare ingress
poll_secs = 5
auto_prune = true

[devices.homelab]
tier = "inner"
mesh_ip = "10.99.0.1"
mesh_pubkey = "<wg-public-key>"
vault_role = "leaf"                  # read-only appliance: receives only granted item projections
vault_grants = ["zfs:tank-data"]
hosts = ["192.168.1.50", "ethvor-homelab.tail1234.ts.net"]
user = "ethvor"
identity_file = "~/.ssh/id_mldsa44_ed25519"
relay = true
tmux = true
use_et = false
trusted = true

[devices.workstation]
tier = "inner"
mesh_ip = "10.99.0.2"
mesh_pubkey = "<wg-public-key>"
vault_role = "root"                  # equal causal writer holding derived hop PRK
hosts = ["192.168.1.80", "ethvor-workstation.tail1234.ts.net"]
user = "ethvor"
tmux = true
use_et = false
trusted = true
wol_mac = "aa:bb:cc:dd:ee:ff"
wol_via = "homelab"

[devices.regional-relay]
tier = "outer"                       # strictly excluded from wg-hop PSKs, vault, and private dev servers
hosts = ["relay-node.tail1234.ts.net"]
user = "relay"
relay = true
trusted = false
```

Non-project fleet servers live in `~/.config/hop/servers.toml` (`hop serve add` / `rm`). Optional `server_sources` (such as [kern](https://github.com/ethvor/kern)) and `[status_sources]` (such as [caf](https://github.com/ethvor/caf)) accept any command that emits JSON. If you use Tailscale with shared or relay-only nodes, lock down inbound access in your Tailscale ACLs: `hop serve` checks your active Tailscale access rules before exposing anything and refuses to serve if any untrusted device could reach it. `[security]`, `[mesh]`, and `[vault]` are fail-closed: `outer` devices are strictly excluded from inner WireGuard PSKs, vault enrollment, and private dev servers.

### Commands

| Command | Description |
|---|---|
| `hop net [--fleet]` | Show hopnet transports, trusted devices, one-way relays, and declared servers (alias: `hop hopnet`) |
| `hop open <server> [--device <d>] [--local-port N]` | Find a running server across trusted devices, tunnel over the best route, and open locally |
| `hop devices [--check]` | List configured devices (with optional live 1-hop RTT probe) |
| `hop probe [--local]` | Probe edges across relays and cache fastest 1/2/3-hop acyclic routes |
| `hop ssh <device> [--raw-ssh \| --mosh \| --no-tmux \| --direct]` | Interactive shell via fastest path (`mosh`/`ssh -J` + optional `tmux`) |
| `hop run <device> [--direct] -- <cmd...>` | Run a non-interactive command on `<device>` |
| `hop cp <src> <dst> [--direct]` | Copy files via `rsync` (`device:path`) over fastest path |
| `hop tunnel <server>` / `hop tunnel <device> <target>` | Forward a hopnet server or remote port locally over SSH |
| `hop serve [ls] [--fleet]` | List project + fleet servers, active Tailscale and direct routes, and access audit |
| `hop serve up <target \| --all> [--name <slug> --project <p> --ttl 4h]` | Expose a declared server or register a labeled ephemeral preview (fail-closed) |
| `hop serve down` / `prune` | Stop serving routes or prune dead upstreams |
| `hop serve push [--dry-run] [--with-snapshot]` | Push a one-shot `hop.heartbeat/v1` update (and optional snapshot) to `push_url` |
| `hop serve sync [--dry-run]` | One-shot reconcile: expose running declared servers and prune dead routes |
| `hop serve watch [--bind <ip>]` | Continuously auto-expose running servers on Tailscale, Cloudflare ingress, and/or allowlisted direct VPN/LAN IPs and push heartbeats |
| `hop serve daemon install \| uninstall \| status` | Manage optional `launchd` / `systemd --user` background service for `hop serve watch` |
| `hop serve add \| rm <name> ...` | Manage non-project fleet servers in `~/.config/hop/servers.toml` |
| `hop wake <device>` / `hop boot <device> <target>` | Send Wake-on-LAN or run a configured dual-boot target |
| `hop mesh init \| psk \| import-psk \| render \| status` | Manage inner WireGuard keys, offline 256-bit pairwise PSKs, and `wg-hop` + Rosenpass configs |
| `sudo hop mesh daemon install \| uninstall \| status` | Install/manage root-owned macOS `LaunchDaemon` or Linux `systemd` service for `wg-hop` + Rosenpass |
| `hop keys pin [device] [--replace]` / `hop keys audit` | Pin Ed25519 + `ssh-mldsa44-ed25519` SSH host keys and audit client identities across devices |
| `hop doctor` | Audit SSH PQ KEX, host-key pinning, inner/outer isolation, and mesh posture |
| `hop vault init \| enroll-root \| enroll-leaf \| status` | Initialize root vault (derived `hop PRK`), enroll inner roots or read-only leaves, inspect status |
| `hop vault derive \| rotate <scope> <target>` | Derive deterministic `HKDF-SHA-512` 256-bit keys and run 2-phase staged rotation (`--confirm`) |
| `hop vault set \| get \| rm \| resolve \| sync \| pull` | Store/read/tombstone secrets, resolve causal conflicts, and sync across inner peers |
| `hop vault export-registry \| verify-registry` | Export and verify HMAC-SHA-512 authenticated non-secret recovery registry (`vault-registry.toml`) |

Global flag: `--json` (machine-readable output for `net`, `devices`, `probe`, `serve`, `mesh status`, `mesh daemon status`, `doctor`, and `vault status`).

---

## Setup

Requires Rust `1.89+` (`cargo`).

### Setup with an agent

Paste this prompt into any coding agent to handle installation and initial setup:

```text
Set up hop (https://github.com/ethvor/hop) on this machine:
1. Check that Rust 1.89+ (cargo) is installed.
2. Install the release binary using `cargo install --git https://github.com/ethvor/hop.git`, or clone https://github.com/ethvor/hop.git and run ./scripts/install.sh (macOS/Linux) or .\scripts\install.ps1 (Windows PowerShell).
3. Ask me for my device aliases, trust tiers (`inner` vs `outer`), hostnames/IPs (LAN, Tailscale, or custom VPN), SSH users, relay nodes, trusted peers, and any server registries (such as `kern servers --all --json`), then create `~/.config/hop/devices.toml` (and optionally `~/.config/hop/servers.toml`).
4. Ask whether I want running declared servers auto-synced (`hop serve daemon install`), an inner WireGuard + Rosenpass mesh (`hop mesh init`, `hop mesh psk`, `sudo hop mesh daemon install`), or inner vault sync (`hop vault init`).
5. Verify everything with `hop --version`, `hop probe`, `hop net`, `hop serve`, and `hop doctor`.
```

### Manual setup

#### 1. Install

**macOS / Linux:**

```bash
git clone https://github.com/ethvor/hop.git
cd hop && ./scripts/install.sh
```

**Windows (PowerShell):**

```powershell
git clone https://github.com/ethvor/hop.git
cd hop
.\scripts\install.ps1
```

**Any OS (Cargo):**

```bash
cargo install --git https://github.com/ethvor/hop.git
```

#### 2. Configure your hopnet and verify

Create `~/.config/hop/devices.toml` using the example above, then run:

```bash
hop probe
hop net
hop serve
```

Optional: enable automatic server exposure, install the root-owned `wg-hop` + Rosenpass mesh daemon, and verify security posture:

```bash
hop serve daemon install

# Optional: inner WireGuard pairwise-PSK mesh + Rosenpass (macOS LaunchDaemon / Linux systemd)
hop mesh init --ip 10.99.0.2
hop mesh psk <inner-peer> --print | hop run <inner-peer> 'hop mesh import-psk <self>'
sudo hop mesh daemon install
hop keys pin && hop doctor
```

---

## License

MIT. See [LICENSE](LICENSE).
