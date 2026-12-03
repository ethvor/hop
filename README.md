# hop

**Your zero-trust device network (hopnet): WireGuard pairwise-PSK inner mesh + post-quantum OpenSSH across every VPN and LAN you already have.**

`hop` is a single-binary Rust CLI that unifies your machines into a **hopnet** with explicit **inner** (full-trust personal devices) and **outer** (blind/one-way relays) tiers. It orchestrates audited **WireGuard** (with unique offline 256-bit pairwise `PresharedKey`s + optional Rosenpass) and **post-quantum OpenSSH** over untrusted outer transports (Tailscale, LAN, Cloudflare tunnels), finds the fastest working 1/2/3-hop route for shells, commands, file copies, and port tunnels, and keeps your declared development servers reachable from inner trusted devices only.

---

## Why hop?

- **Zero-trust defaults out of the box:** Every SSH invocation enforces hybrid post-quantum key exchange (`mlkem768x25519-sha256` / non-NIST `sntrup761x25519-sha512`), pinned host keys (`StrictHostKeyChecking=yes`), `ForwardAgent=no`, `ForwardX11=no`, and `IdentitiesOnly=yes` on outer nodes.
- **Explicit Inner vs. Outer Hopnet tiers:** Mark personal devices `tier = "inner"` (`trusted = true`) and blind/one-way jump hosts `tier = "outer"` (`trusted = false`). Outer nodes are strictly excluded from the inner WireGuard PSK mesh, blocked from private dev servers, and isolated from SSH agent key-spraying.
- **Native WireGuard pairwise-PSK mesh (`hop mesh`):** Treat Tailscale/LAN as untrusted reachability plumbing and layer a standard WireGuard mesh (`10.99.0.0/24`) with unique offline 256-bit pairwise `PresharedKey`s (plus optional Rosenpass Classic McEliece + Kyber rekeying). Flip `require_inner_mesh = true` to fail closed if the inner PSK tunnel is down.
- **Dev servers reachable from your inner devices only:** Run `hop open <server>` from any computer to tunnel straight to a running dev server, or `hop serve` to expose running servers fail-closed across Tailscale HTTPS, direct VPN/LAN allowlists, or Cloudflare Tunnel ingress.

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

[hopnet]
# Exposure backends: "tailscale" (fail-closed HTTPS), "cloudflare" (local ingress + heartbeat), and/or "direct"
transports = ["tailscale", "cloudflare"]
bind_ips = []        # optional local ZeroTier/WireGuard/LAN IP(s) for direct allowlisted proxy
rewrite_host = true  # rewrite HTTP Host header to 127.0.0.1:<port> on direct/cloudflare ingress
poll_secs = 5
auto_prune = true
# Optional Cloudflare Tunnel local ingress + dashboard heartbeat push:
# public_domain = "example.net"
# origin_host = "origin-laptop.example.net"
# ingress_port = 7780
# ingress_secret_file = "~/.config/hop/ingress.secret"
# push_url = "https://example.net/api/hop/heartbeat"
# push_token_file = "~/.config/hop/push.token"
# push_interval_secs = 15

[security]
# Zero-trust defaults (all fields optional; these are the built-in defaults):
kex_policy = "pq-strict"     # "pq-strict" (ML-KEM-768 + sntrup761), "non-nist-pq" (sntrup761 only), or "auto"
strict_host_keys = true      # StrictHostKeyChecking=yes (run `hop keys pin` to onboard hosts)
forward_agent = false        # Always disables ForwardAgent & ForwardX11
identities_only = true       # Prevents ssh-agent key spraying
require_inner_mesh = false   # Set true once `hop mesh` is live to fail closed onto inner WireGuard PSK IPs
allow_legacy_et = false      # Blocks classical Curve25519 Eternal Terminal unless explicitly opted in

[mesh]
interface = "wg-hop"
subnet = "10.99.0.0/24"
listen_port = 51820
keepalive_secs = 25
rosenpass = false            # Set true to also generate rosenpass.toml (Classic McEliece + Kyber + offline PSK)

[devices.homelab]
tier = "inner"
mesh_ip = "10.99.0.1"
# mesh_pubkey = "<from `hop mesh init` on homelab>"
hosts = ["192.168.1.50", "ethvor-homelab.tail1234.ts.net"]
user = "ethvor"
identity_file = "~/.ssh/id_ed25519"
relay = true
tmux = true
trusted = true

[devices.workstation]
tier = "inner"
mesh_ip = "10.99.0.2"
hosts = ["192.168.1.80"]
user = "ethvor"
tmux = true
trusted = true
wol_mac = "aa:bb:cc:dd:ee:ff"
wol_via = "homelab"

[devices.regional-relay]
tier = "outer"
hosts = ["relay-node.tail1234.ts.net"]
user = "relay"
relay = true
trusted = false
```

Non-project fleet servers live in `~/.config/hop/servers.toml` (`hop serve add` / `rm`). Optional `server_sources` (such as [kern](https://github.com/ethvor/kern)) and `[status_sources]` (such as [caf](https://github.com/ethvor/caf)) accept any command that emits JSON. If you use Tailscale with shared or relay-only nodes, lock down inbound access in your Tailscale ACLs: `hop serve` checks your active Tailscale access rules before exposing anything and refuses to serve if any untrusted device could reach it.

### Commands

| Command | Description |
|---|---|
| `hop net [--fleet]` | Show hopnet transports, trusted devices, one-way relays, and declared servers (alias: `hop hopnet`) |
| `hop open <server> [--device <d>] [--local-port N]` | Find a running server across trusted devices, tunnel over the best route, and open locally |
| `hop devices [--check]` | List configured devices (with optional live 1-hop RTT probe) |
| `hop probe [--local]` | Probe edges across relays and cache fastest 1/2/3-hop acyclic routes |
| `hop ssh <device> [--raw-ssh \| --mosh \| --no-tmux \| --direct]` | Interactive shell via fastest path (`et`/`mosh`/`ssh -J` + optional `tmux`) |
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
| `hop mesh init [--ip <10.99.0.x>]` | Generate local WireGuard keypair (`~/.config/hop/mesh/`, `0600`) |
| `hop mesh psk <peer> [--rotate] [--print]` | Generate a unique 256-bit pairwise `PresharedKey` for an `inner` peer (rejects `outer` peers) |
| `hop mesh import-psk <peer>` | Import a pairwise 256-bit PSK from stdin (never CLI argv) |
| `hop mesh render [--out <path>]` | Render standard `wg-quick` config (`0600`) for PSK-paired `inner` peers (fails closed if any PSK is missing) |
| `hop mesh status` | Show inner PSK mesh posture, live WireGuard handshakes, and excluded `outer` nodes |
| `hop keys pin [device]` | Scan and pin Ed25519 SSH host keys into `~/.ssh/known_hosts` |
| `hop doctor` | Zero-trust security audit (PQ KEX, pinned host keys, inner/outer tiers, pairwise PSKs) |

Global flag: `--json` (machine-readable output for `net`, `devices`, `probe`, `serve`, `mesh status`, and `doctor`).

---

## Setup

Requires Rust `1.88+` (`cargo`).

### Setup with an agent

Paste this prompt into any coding agent to handle installation and initial setup:

```text
Set up hop (https://github.com/ethvor/hop) on this machine:
1. Check that Rust 1.88+ (cargo) is installed.
2. Install the release binary using `cargo install --git https://github.com/ethvor/hop.git`, or clone https://github.com/ethvor/hop.git and run ./scripts/install.sh (macOS/Linux) or .\scripts\install.ps1 (Windows PowerShell).
3. Ask me for my device aliases, hostnames/IPs (LAN, Tailscale, ZeroTier, or custom VPN), SSH users, relay nodes, trusted peers, and any server registries (such as `kern servers --all --json`), then create `~/.config/hop/devices.toml` (and optionally `~/.config/hop/servers.toml`).
4. Ask whether I want running declared servers auto-synced to my hopnet via `hop serve daemon install`.
5. Verify everything with `hop --version`, `hop probe`, `hop net`, and `hop serve`.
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

Optional: enable automatic default exposure for running declared servers:

```bash
hop serve daemon install
```

---

## License

MIT. See [LICENSE](LICENSE).
