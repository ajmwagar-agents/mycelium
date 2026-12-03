# Installing Mycelium on a Muse agent VM

`install-muse.sh` is the Muse profile of the workstation installer.
Use it when the target is a Muse agent VM, not a human workstation.
For a Mac or Linux workstation, use `install.sh` — see
[install.md](install.md).

## One command

Mint a claim on an already-enrolled authority host first. The claim
redeems over Iroh with public relays on by default:

```sh
mycelium pair --kind peer --iroh --qr --name muse-sandbox --site beachhead --ttl 15m
```

The authority also exports its Iroh rendezvous — the relay URL and
peer id live inside this one JSON file:

```sh
mycelium sync export > rendezvous.json
```

Then, on the Muse VM:

```sh
./install-muse.sh --code MYC1-... --sync-seed rendezvous.json
```

A claim is one-use and TTL-bound (default 15 minutes). Never paste
one in chat, a log, or a screenshot. `--claim-file PATH` keeps it out
of the process list; `--code` is moved into a 0600 temp file and
removed after setup, success or not.

## The seed is Iroh over a public relay, not Tailnet

Decided 2026-12-02, superseding the earlier Tailnet plan and the
`tailscale up` / forwarder fix: no `tailscale up` approval is needed.
Relay support already exists in code — `mycelium-iroh-discovery`
takes `relay_urls` (credential-free HTTPS, published as `relay=`
hints, max 4, lease max 300 s), and `unibus-iroh` has the
`iroh-relay` service kind. Relays carry encrypted packets, not
authorization.

What this changes in practice:

- The mint command is `pair --kind peer --iroh --qr`, not
  `--peer <tailnet-ip>:7443 --listen … --advertise …`.
- The seed is the rendezvous JSON (`--sync-seed`), installed with
  `mycelium sync join <file> --write` and public relays enabled
  with `sync relays enable --write`. It is stored in
  `~/.mycelium/iroh-sync.json`.
- `--relay <https-url>` and `--peer-id <64-hex>` are optional
  checks: the script verifies the seed file contains them, and
  refuses a seed that does not. They cannot build a seed on their
  own — server name, ALPN, and lease times live in the exported
  JSON, and the script will not invent them.

Missing, do not invent: the fleet's actual relay URL(s) and the
seed peer's endpoint id. Get them from `mycelium sync export` on
an authority host, not from this doc.

## What it does differently from install.sh

The workstation installer assumes a terminal, sudo, a systemd user
bus (or launchd), root DNS/VPN services, and direct network to the
seed peer. A Muse VM reliably has none of those, so `install-muse.sh`
is a thin wrapper, not a fork:

- Binaries come from `install.sh --release latest` with every
  privileged component off: `--no-enroll --no-start --no-vpn --no-dns
  --no-frontdoor --no-vfs --no-soil --no-bob --no-operator --no-geode
  --no-enable-updates`. No cargo build, no sudo prompt.
- Enrollment redeems the Iroh claim via the HTTP gateway path
  (public HTTPS). The pair exchange goes over the relay named in
  the claim. No tunnel proxy, no Tailnet.
- The daemon is started unmanaged (`mycelium daemon start`), because
  there is no systemd user bus to own it.
- If `~/.mycelium/pki/node.pem` already exists, it repairs instead
  of re-enrolling. `setup` refuses to replace an existing identity,
  and a fresh claim does not fix a connectivity problem.
- It verifies with `mycelium peers --json` and `mycelium doctor`,
  and writes `~/.mycelium/muse-install-receipt.json` (peer name,
  site, seed kind, cert expiry, peers seen, timestamp; no secrets).

## Already enrolled

```sh
./install-muse.sh --repair
./install-muse.sh --repair --sync-seed rendezvous.json
./install-muse.sh --check-only
```

`--repair` runs `setup --repair`, restarts the daemon unmanaged,
and verifies. It needs no claim. With `--sync-seed` it also
re-installs the Iroh seed and enables public relays. `--check-only`
reports enrollment, Iroh seed state, and daemon state, and changes
nothing. It also warns if `node.env` still seeds from a Tailnet
address — that seed is superseded; export a rendezvous and re-seed.

## If the peer is enrolled but isolated

Certs present, topology empty, and the daemon log repeating
unreachable-seed errors means a network problem, not an enrollment
problem. Do not mint a second claim. In v2 the check is: does
`~/.mycelium/iroh-sync.json` exist, are public relays on, and does
the rendezvous lease still hold (leases are short — export a fresh
one if it expired)? See the fleet runbook for the full ordered list.

## What it does not do

- No VPN, DNS, frontdoor, VFS, Soil, bob, operator, or geode.
  Those need root services, FUSE, or a user service manager.
- No MCP connector setup. That is a separate OAuth flow to
  `mcp.fpl.dev`.
- No OIDC peer enrollment yet. `mycelium access oidc gateway` +
  `join` issues short-lived SSH certificates only, not peer mesh
  enrollment. `./install-muse.sh --oidc` exits 2 and says so.
  OIDC peer enrollment is the next feature: the gateway mints a
  one-use peer invitation after OIDC verification, and the script
  redeems it exactly as it redeems `--code` today.

## Tests

```sh
scripts/test-install-muse.sh
```

Dry-run only: help, check-only, repair, a fresh peer with a
temporary `MYCELIUM_HOME`, no-claim, no-seed, and the `--oidc` stub.
A real fresh enrollment needs a fresh claim and a fresh rendezvous,
and is tested in a clean VM, not in the author's own sandbox.
