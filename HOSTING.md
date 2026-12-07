# Hosting a roat node

A roat node is a mailbox relay. It stores sealed xsro envelopes per user
mailbox and hands them to the owner on authenticated poll. It has **no
message keys**: it cannot read, forge, or decrypt anything. Anyone can
run one on a cheap VPS, a home server, or a container.

## What you need

- A Linux box (same CPU arch for a prebuilt binary, any arch if you build)
- One reachable TCP port (default `4001`)
- ~50 MB RAM idle, negligible CPU; disk grows with undelivered mail
  (capped per mailbox by the relay itself)

## Option A: systemd VPS (recommended)

Build the binary anywhere (build machine can differ from the host):

```sh
cargo build --release -p roat-backend   # on a machine with Rust + webkit2gtk-4.1 dev libs
sudo scripts/install-node.sh            # uses ./target/release/roat-backend
```

That installs `/usr/local/bin/roat`, a `roat` system user, data in
`/var/lib/roat-node`, a hardened systemd unit (`deploy/roat-node.service`),
and opens the firewall if `ufw` is present.

Verify:

```sh
journalctl -u roat-node -f
nc -vz <your-public-ip> 4001
```

## Option B: Docker

```sh
docker compose up -d --build
docker logs -f roat-node
```

Data persists in the `roat-node-data` volume. The image runs the same
binary with `--node` as an unprivileged user.

## Option C: container without systemd (e.g. Altare)

Containers still work, but two things are on you:

1. **Process supervision.** `scripts/install-node.sh` detects the lack of
   systemd and starts `scripts/run-node.sh` (a restart watchdog) detached
   instead. It does not survive a container restart; re-run the installer
   or your platform's start command after restart.
2. **Port forwarding.** Most sandbox/container providers forward only
   allocated ports to the internet. The relay listening on `0.0.0.0:4001`
   inside the container is not enough: add a TCP forward for port `4001`
   in the provider panel (e.g. Altare allocates ports next to the SSH
   port). Until then the node is reachable only from inside the box.

Our test node runs this way on Altare (see below).

The Altare test node binds `0.0.0.0:26171` (the allocated port) under the
watchdog script, started as:

```sh
ROAT_BIND=0.0.0.0:26171 ROAT_NODE_DIR=/var/lib/roat-node \
  /usr/local/bin/roat-node-watchdog.sh
```

If the panel offers a start command, point it at that. Clients use
`nl-ams03.altare.global:26171` as the relay address.

## Configure clients

In the roat app: **Settings -> Relay nodes**, enter `<host>:<port>`
(comma separated for several). Or write `nodes.json`, e.g.
`~/.config/app.roat.messenger/nodes.json`:

```json
["203.0.113.7:4001"]
```

Environment variable `ROAT_NODES=203.0.113.7:4001` takes precedence.

Clients register their mailbox with each configured relay on unlock and
poll every few seconds. A relay that is down does not break the app:
messages queue in the sealed outbox and retry.

## Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `ROAT_BIND` | `0.0.0.0:4001` | Listen address |
| `ROAT_NODE_DIR` | `/var/lib/roat-node` | Mailbox + registry storage |
| `ROAT_NODES` | — | Clients only: relay list override |

## Data, backup, migration

`/var/lib/roat-node` contains `registry.json` (mailbox token -> signer
pubkey) and `mailboxes/*.jsonl` (sealed envelopes). Back it up as-is.
Deleting `registry.json` only forces clients to re-register; deleting
mailboxes loses undelivered mail (senders retry from their outbox, but
pure mailbox loss means resend). Moving a node = copy the data dir to the
new host, serve the same address, done. Exception: in hub-registration
mode the dir also holds `node.key` (0600) — the node's raw signing key.
Treat it as a secret: back it up privately and never publish the dir.

## Updating

Rebuild the binary, re-run `scripts/install-node.sh` (systemd) or
rebuild the container (`docker compose up -d --build`). Mailbox files are
unchanged; the new binary reads them.

## Current test node

Hosted on Altare (Amsterdam) for testing, deployed by hand with the
watchdog script. Allocated external port: `26171`
(`nl-ams03.altare.global:26171`), relay binds `0.0.0.0:26171` inside.
The allocation forwarding must be applied by the panel (it applies on
server start); if the external port refuses connections, restart the
server from the Altare panel with the watchdog command above as its
start command. Internally (same box) it passes the live DM/group test.

## Roat Hub (directory, optional)

A Hub is a directory service only: it stores signed node descriptors,
checks liveness by heartbeat, and hands the list to clients. It stores
no mailboxes and never learns user->node mappings (clients place mail
by hashing the recipient ID over the verified directory).

Run one alongside a node (same binary, different port):

```sh
ROAT_BIND=0.0.0.0:4002 ROAT_HUB_DIR=/var/lib/roat-hub roat --hub
# prints: roat-hub listening on ... hub_id=<fingerprint>
```

Or with systemd: `deploy/roat-hub.service` (copy to
`/etc/systemd/system/`, adjust `User=`/dirs, `systemctl enable --now roat-hub`).
The Hub needs its own reachable port (forward it like the node port).

Tell a Node to register with Hubs (registers once, then 30s heartbeat):

```sh
ROAT_HUBS="hub.example:4002@<hub fingerprint>" \
ROAT_NODE_ADDR="203.0.113.7:26171" \
ROAT_NODE_DIR=/var/lib/roat-node \
roat --node
```

The fingerprint is the Hub's Ed25519 pubkey (`hub_id` in its log). Nodes
verify Hub acks against it; descriptors themselves are signed by each
Node so a rogue Hub cannot forge Node entries. Clients add a Hub under
Settings -> Network -> Hubs (same `addr@fingerprint` format) and the app
merges discovered Nodes with manually configured relays.

No Hub is required: manual relay lists keep working exactly as before.
Ship-of-theseus note: a Hub is a discovery seed, not a default traffic
path — when every Hub is down, cached signed descriptors serve until
expiry (24h) and known Nodes keep working.
