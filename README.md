<div align="center">

<img src="assets/logo.svg" alt="roat logo" width="112" />

# roat-node

**Self-hostable relay nodes and hub directory for [roat](https://github.com/TriponOSS/roat).**

Nodes store sealed mailboxes. Hubs list live nodes. Neither can read your messages.

![Rust](https://img.shields.io/badge/rust-1.87%2B-orange) ![Docker](https://img.shields.io/badge/docker-ready-blue) ![License](https://img.shields.io/badge/license-MIT-green)

</div>

> ## This repository is retired
>
> The relay node and hub now live in **[`TriponOSS/roat`](https://github.com/TriponOSS/roat)**, in [`node/`](https://github.com/TriponOSS/roat/tree/main/node). The full history of this repository is preserved there (imported with `git subtree`), so every commit, tag and issue reference still resolves.
>
> | Here | There |
> |---|---|
> | `src/` (`Cargo.toml`, binary `roat`) | [`node/`](https://github.com/TriponOSS/roat/tree/main/node) |
> | `Dockerfile`, `docker-compose.yml` | `node/Dockerfile`, `node/docker-compose.yml` (build context: repository root) |
> | `deploy/` | `node/deploy/` |
> | `scripts/` | `node/scripts/` |
> | `HOSTING.md` | `node/HOSTING.md` and [`docs/self-hosting/`](https://github.com/TriponOSS/roat/tree/main/docs/self-hosting) |
> | `crates/` | root [`crates/`](https://github.com/TriponOSS/roat/tree/main/crates) (one copy, shared with the desktop app) |
>
> Relay releases continue from the monorepo as `node-v*` tags: [releases](https://github.com/TriponOSS/roat/releases). The last release cut here (`v0.1.0`) is kept there as the tag `node-v0.1.0`.
>
> Please open issues and pull requests against [`TriponOSS/roat`](https://github.com/TriponOSS/roat/issues). Nothing below this notice is maintained; it is kept as a record of the pre-merge layout.

---

## Two modes, one binary

| Mode | Command | Job |
|---|---|---|
| **Node** | `roat --node` | Mailbox relay. Stores opaque xsro-sealed envelopes per user mailbox, serves them to owners on authenticated poll. |
| **Hub** | `roat --hub` | Directory only. Nodes register signed descriptors and heartbeat; clients fetch the live list. No mailboxes, no user data. |

```
   roat app (client)                roat app (client)
        |  deposit sealed               ^  poll mailbox
        v                               |
   +----------+   signed register   +--------+
   |  Node A  |-------------------->|  Hub   |  checks liveness,
   | mailbox  |<-- heartbeat ------ |directory|  hands descriptors
   +----------+                     +--------+
        ^                               ^
        |  deposit (2 more replicas)    |  fetch verified list
   +----------+                         |
   |  Node B  |-------------------------+
   +----------+
```

Messages never flow through the Hub. Clients discover Nodes from Hubs, verify every descriptor signature themselves, pick mailbox replicas by hashing the recipient ID, and deposit directly. The Hub only ever learns node addresses and heartbeats.

## Quick start

### Docker Compose (fastest)

```sh
git clone https://github.com/TriponOSS/roat-node.git
cd roat-node
docker compose up -d --build
docker logs roat-hub    # note the hub_id fingerprint
```

Then set `ROAT_HUBS` on the node service to `your-host:4002@<hub_id>` and recreate it. In the roat app: **Settings → Network → Hubs**, paste the same `addr@fingerprint`, save — discovered nodes merge into your relay list automatically.

### Systemd VPS

```sh
cargo build --release -p roat-node
sudo scripts/install-node.sh ./target/release/roat 0.0.0.0:4001
```

This installs `/usr/local/bin/roat`, a `roat` system user, data in `/var/lib/roat-node`, a hardened systemd unit, and a firewall rule if `ufw` is present. For a Hub instead, copy `deploy/roat-hub.service` the same way (port `4002`, data in `/var/lib/roat-hub`).

### Manual run

```sh
# node (mailbox relay)
ROAT_BIND=0.0.0.0:4001 ROAT_NODE_DIR=/var/lib/roat-node roat --node

# hub (directory)
ROAT_BIND=0.0.0.0:4002 ROAT_HUB_DIR=/var/lib/roat-hub roat --hub
```

Containers without systemd can use the watchdog: `scripts/run-node.sh` restarts the binary whenever it exits.

### Auto-updates (systemd installs)

`install-node.sh` also installs `roat-node-update.sh` and enables the
`roat-node-update.timer` (daily, randomized). Each run pulls the latest
**published** [TriponOSS/roat](https://github.com/TriponOSS/roat) release,
extracts the bare binary from the Linux AppImage, smoke-tests it on a
scratch port, swaps it in atomically (previous binary kept as
`roat.bak.<version>`), restarts the node, and rolls back if the health
check fails. Identical binaries are a no-op (SHA-256 compared).

Rollout gate: draft releases don't update anyone — publishing the draft
in the GitHub UI is the approval step.

```sh
sudo roat-node-update.sh --check   # latest vs installed, changes nothing
sudo roat-node-update.sh           # update now
sudo systemctl disable --now roat-node-update.timer   # opt out
journalctl -u roat-node-update -f  # update logs
```

Docker Compose installs aren't covered by the timer (no systemd inside
the container): update with `git pull && docker compose up -d --build`,
or run `scripts/update-node.sh` on the host with
`ROAT_LOCAL_APPIMAGE` pointing at a downloaded AppImage and
`ROAT_SKIP_RESTART=1`, then recreate the container.

## Configuration

Node:

| Variable | Default | Purpose |
|---|---|---|
| `ROAT_BIND` | `0.0.0.0:4001` | Listen address |
| `ROAT_NODE_DIR` | `/var/lib/roat-node` | Mailboxes, registry, node identity key |
| `ROAT_HUBS` | — | Comma separated `addr@fingerprint` hubs to register with |
| `ROAT_NODE_ADDR` | bind address | Advertised address clients dial (set behind NAT/proxies) |
| `ROAT_NODE_CAPACITY` | `1000` | Advertised mailbox slots |
| `ROAT_REGION` | — | Free-form region label shown in directories |

Hub:

| Variable | Default | Purpose |
|---|---|---|
| `ROAT_BIND` | `0.0.0.0:4002` | Listen address |
| `ROAT_HUB_DIR` | `/var/lib/roat-hub` | Registry + hub identity key |

Clients configure hubs the same way in the app (Settings → Network → Hubs). Manual relay addresses keep working exactly as before — hubs are discovery, not a requirement.

## How discovery works

1. A Node generates its identity key once (`node.key` in its data dir) and builds a signed descriptor: addresses, type, capacity, region, protocol version, expiry (24h).
2. Every 30 seconds it re-registers with each configured Hub. The Hub stores the descriptor only if the signature verifies and the registration is fresh.
3. Clients fetch the Hub list, verify the Hub's response signature against the pinned fingerprint, then verify every descriptor signature themselves. Expired or heartbeat-stale (>90s) entries are dropped.
4. Clients merge discovered Nodes with their manual relays and place each recipient's mailbox on up to 3 Nodes chosen deterministically by hashing the recipient ID — no user registry anywhere.

A Hub going down is not an outage: cached signed descriptors serve until expiry, and known Nodes keep working.

## Security notes

- **Nodes cannot read mail.** Mailboxes hold xsro-sealed envelopes (`0600` files indexed by hashed mailbox tokens). Poll/fetch/delete require the mailbox owner's Ed25519 signature.
- **Hubs cannot forge Nodes.** Every descriptor is signed by the Node's own key; the Hub's key only signs its responses, and clients pin it by fingerprint.
- **Protect the data directories.** `node.key` and `hub.key` are identities. Anyone holding them can impersonate that node/hub. Back them up with the data dir; losing them means a new node/hub ID.
- **Transport is plaintext TCP today.** Envelope contents are sealed end-to-end, but connection metadata (who connects, when, how much) is visible on the wire. Run nodes behind VPN/TLS termination for hostile networks until encrypted transport lands.
- **Abuse limits built in:** frame and envelope size caps, per-mailbox message/byte quotas, per-IP registration rate limits, connection handling per peer. Open public hubs still need operator monitoring.

Data lives in two small directories (`registry.json` + `mailboxes/*.jsonl` on nodes, `hub-registry.json` on hubs). Backup = copy the directory. Migration = copy it to the new host and serve the same address.

## Build from source

```sh
cargo build --release -p roat-node   # binary: target/release/roat
cargo test -p roat-core              # hub + relay + sealed-state tests
```

This repo is the slim deployment tree of the main [roat app repo](https://github.com/TriponOSS/roat): same `roat-core` and `xsro-rs` crates, no GUI/Tauri dependencies, so builds stay small and fast on cheap VPSs. The desktop app (including `--node`/`--hub` modes) lives in the app repo.

> **Core-copy contract:** `crates/roat-core/src` and `crates/xsro-rs/src` here are mirrors of the app repo's same files. The wire format (envelopes, descriptors, invite kinds) is a shared contract — clients and nodes must stay interoperable. Sync deliberately, file by file, and rebuild after syncing; run `scripts/check-node-core-sync.sh` in the app repo to detect drift. Known drift is tracked there, never silent.

## License

MIT — see [LICENSE](LICENSE).
