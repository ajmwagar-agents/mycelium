# One-command workstation install

`install.sh` is the single entry point for a Mycelium workstation. It installs
from a published release by default, enrolls the node, and then asks which
optional components to install:

```sh
curl -fsSL https://raw.githubusercontent.com/mycelium-linux/mycelium/master/install.sh | bash
```

A piped installer has no source tree to build from, so it downloads the newest
published release; a checkout keeps the source build, and `--release`, `--source`
and `--bin-dir` always pick explicitly. Only the source and `--bin-dir` paths
need a Rust toolchain.

Use `--yes` for the recommended defaults, or answer the component prompts. The
prompts run in this order: IPv6 VPN (then sudo), VFS, Soil + `fungOS.app`, build
offload, operator surface, optional geode broker, enrollment. Every prompt can be
answered up front with the flags below. With no terminal, pass `--yes` or every
component flag; the installer stops rather than silently assuming defaults. The
exception is a join code: a piped installer with `--code`/`--claim` uses the
same defaults, so a one-line join needs no other flags.

## Automatic updates

A release install enables automatic updates on the channel the release was
published on (read from `release-metadata.json`), so a member's host keeps
moving to newer signed releases without anyone running the installer again. A
source or `--bin-dir` build leaves them off: it has no release to update to,
and the signed channel may be older than the build it replaced. `--enable-updates`
and `--no-enable-updates` override either default.

Updates verify before they download: a release carries signed manifests, and the
installer records the base and the keys it is allowed to trust in
`release-source.json` when `--release-key HEX` is passed (repeatable, or
`MYCELIUM_RELEASE_KEYS`). Without a pinned key the source is not written and the
host only applies artifacts that are already on it. See
[releases.md](releases.md#where-an-artifact-comes-from).

## What a release install does and does not build

The release archive carries `mycelium`, `myceliumd`, `mycelium-frontdoor`,
`mycelium-ingress`, `mycelium-dns-resolver`, `geoded` and `iroh-tun`.
`fungos-vfs`, Soil and `fpl-bob` are built from their own repositories, so a
release install defaults them **off** instead of reaching for a compiler; an
explicit `--vfs`, `--soil` or `--bob` still builds them, which needs Rust.
Until those components ship in the release, a member machine gets the overlay,
the DNS resolver, the frontdoor, and `geode` from one command.

## Platform support

| | macOS | Linux |
|---|---|---|
| User services | LaunchAgents | `systemd --user` units |
| Root tunnel / DNS | LaunchDaemons | systemd system units |
| DNS suffix routing | `/etc/resolver/<suffix>` | systemd-resolved 258+ delegate; older hosts use a root stub and rewrite `/etc/resolv.conf` after backing it up |
| VFS mount | macFUSE | `/dev/fuse` |
| `fungOS.app` | Installed from an app bundle | macOS-only; skipped, while the Soil CLI/runtime still install |
| `Mycelium.app` | Menu bar app; installed from `dist/macos` or `--menubar-app` | macOS-only; no menu bar surface on Linux |

The Linux path assumes a systemd host. Without a user systemd session, VFS,
Soil, and the user DNS listener still write their units, but startup can fail;
the installer reports the component. The privileged tunnel and DNS wiring still
use system units. User units start at login; run `loginctl enable-linger <user>`
if they must start before a login session exists.

## Components

| Component | What it does |
|---|---|
| Core (always) | Installs `mycelium`, `myceliumd`, the frontdoor, the DNS resolver and `geoded` from the release (or builds them), under `~/.mycelium/bin` and `~/.local/bin`; enrolls or repairs the node. |
| Operator (default) | Installs the loopback HTTPS frontdoor, its socket-activated `:443` and `:80` ingress, and CA trust, plus agent skills and shell completion. |
| VPN (default) | Installs `iroh-tun` from the release (or builds it), assigns an IPv6 overlay prefix, and installs a root-owned LaunchDaemon (macOS) or systemd unit (Linux). |
| VFS (default for a source build) | Builds `fungos-vfs` and its provider/fetch/FUSE binaries, creates the content root and mount point, and installs user services when their prerequisites exist. Off in a release install until the release carries these binaries. |
| Soil (default for a source build) | Builds the `soil` CLI, creates the fungOS data directories, installs `fungOS.app` on macOS when a bundle is supplied or present, and installs `soil-home`/`soil-store` as LaunchAgents or systemd user units when the runtime binaries are available. Off in a release install until the release carries these binaries. |
| Geode (opt-in) | Installs the `geoded` broker and a user service with a private store under `~/.geode`. Re-run with `--geode` to upgrade it; omitting the flag leaves an existing service alone. |
| Build offload (default) | Builds `fpl-bob`, writes the sccache client configuration, and records the optional sccache-dist scheduler and remote build hosts. |
| Tray (macOS default) | Installs a per-user tray bundle and a session-scoped LaunchAgent (`LimitLoadToSessionType=Aqua`, no `KeepAlive`) with a stable or canary label, app path, log and `MYCELIUM_HOME`. It never starts a root daemon. |
| Loam (default when available) | Installs the `loam` Spore runtime CLI from the release, `--loam-bin`, or an existing user install. No compiler is needed. |

`home.myc` is the built-in Mycelium dashboard ([dashboard.md](dashboard.md)), not
the retired soil-home launcher; the installer stops any old `dev.fungos.soil-home`
service it finds.

## Prebuilt releases

`--release` installs a published release archive instead of building the
workspace:

```sh
./install.sh --release latest
./install.sh --release 0.2.0
./install.sh --release 0.2.0 --release-base https://mirror.example/mycelium
```

The installer reads `release-metadata.json` from the release, selects the
archive for this platform (musl or gnu on Linux), and requires the archive to
match both the metadata `sha256` and the aggregate `SHA256SUMS` before unpacking
anything. `--release` cannot be combined with `--source` or `--bin-dir`; if the
release or the platform archive is missing, the install stops instead of
silently falling back to a source build. `--release latest` follows the newest
published release; pin a version for reproducible installs.

## Joining a principal or fleet

A join code is minted by an authority and redeemed by the installer. The code
carries the claim lifetime and the credential lifetime; the joining machine
cannot extend either.

```sh
# Authority: SSH access for a principal (15 minute code, 8 hour certificate)
mycelium pair --name buddy --unix-user operator --ttl 15m --credential-ttl 8h

# Authority: peer membership in a site (no SSH access by itself)
mycelium pair --kind peer --name sandbox-7 --site lab \
  --peer 100.120.101.5:7443 --ttl 10m --credential-ttl 2h

# Joining machine: one line, no prompts
curl -fsSL https://raw.githubusercontent.com/mycelium-linux/mycelium/master/install.sh \
  | bash -s -- --code "MYC1-..."
```

`--code` is an alias for `--claim`; use `--claim-file PATH` to keep the code out
of process arguments in unattended provisioning. `--ttl` (default `15m`, max
7 days) bounds how long the code can be redeemed, while `--credential-ttl`
(default `8h`, max 30 days) bounds the certificate or peer identity the joiner
receives. Use a short pair for a sandbox.

The installer still installs the DNS resolver service, which needs root: run as
root, pre-authorize sudo, or it stops at that step. `--no-vpn` drops the IPv6
tunnel but does not remove the DNS service's root requirement.

## The privileged tunnel

The user daemon owns the tunnel identity, the endpoint id, and the published
`iroh-tun` observation. It does **not** create the utun itself: macOS requires
root for that. Instead, the installer writes an `external: true` tunnel config
and installs a root-owned service:

- `/usr/local/libexec/mycelium/iroh-tun-root` runs the tunnel as root.
- Root-owned copies of `mycelium` and `iroh-tun` are used; root never executes a
  binary from the user's home.
- The status file lives in a root-owned directory (`/var/run/mycelium` on macOS,
  `/run/mycelium` on Linux), so a user-created symlink cannot redirect a root
  write. The user daemon reads the file and publishes the observation.
- The tunnel key remains user-owned at `~/.mycelium/iroh-tun.key`; the root
  wrapper reads it at runtime, so it is not embedded in a world-readable plist.

The installer asks for sudo immediately after you accept the VPN prompt, before
the long core build, and reuses that authorization for the DNS resolver service.
If you decline the VPN, the DNS resolver still needs root when its component
runs. Decline the VPN prompt (`--no-vpn`) if you do not want a tunnel root
service; that does not remove the DNS service's root requirement.

The tunnel assigns only this node's identity `/128` to the interface. The child
installs learned peer prefixes into the host route table and removes them when
they leave the catalog, so the overlay is a routed network without hand-edited
routes (see [iroh-tun.md](iroh-tun.md)). On macOS the root wrapper assigns the
address with `ifconfig`; on Linux it uses `ip -6 addr replace`.

If `iroh-tun` is already installed but the root service is missing or broken, the
service can be managed without re-running the whole installer:

```sh
sudo mycelium iroh-tun install --overlay "$(mycelium iroh-tun address)" --tun utun220
sudo mycelium iroh-tun repair
sudo mycelium iroh-tun uninstall          # add --purge to disable the tunnel config
```

All three are idempotent, refuse to run without root, and accept `--dry-run` to
print the wrapper, plist/unit and config they would write.

To remove the root service later:

```sh
# macOS
sudo launchctl bootout system/dev.fpl.iroh-tun
sudo rm -f /Library/LaunchDaemons/dev.fpl.iroh-tun.plist
# Linux
sudo systemctl disable --now mycelium-iroh-tun
sudo rm -f /etc/systemd/system/mycelium-iroh-tun.service

mycelium iroh-tun config --enabled false --write
```

The root copies and status directory can then be removed:

```sh
sudo rm -rf /usr/local/libexec/mycelium /var/run/mycelium
```

## Useful invocations

```sh
# One line for a member: newest release, recommended components
curl -fsSL https://raw.githubusercontent.com/mycelium-linux/mycelium/master/install.sh | bash -s -- --yes

# Recommended defaults from a checkout (builds from source)
./install.sh --yes --source .

# Install from a release without a checkout
./install.sh --release latest --yes

# Use prebuilt binaries instead of building
./install.sh --bin-dir target/release

# Core and DNS only, no enrollment
./install.sh --no-enroll --no-vpn --no-vfs --no-soil --no-bob --no-operator

# Existing node: update/repair binaries and restart the daemon, no enrollment
# The installer reports the existing version/channel first and keeps the other
# channel, VFS, identity, settings and launch services intact.
./install.sh --no-enroll --no-vpn

# Keep the signed update channel enabled for a local build
./install.sh --yes --enable-updates

# Enable or upgrade the optional geode broker later
./install.sh --geode

# Non-interactive join with a code
curl -fsSL https://raw.githubusercontent.com/mycelium-linux/mycelium/master/install.sh \
  | bash -s -- --code MYC1-...

# See the plan without changing the machine
./install.sh --dry-run --yes --source .
```

`--dry-run` prints the component plan and the commands it would run. It does
not write files, start services, or ask for sudo.

## Component prerequisites

- **VPN**: this node's IPv6 identity address (`/128`). The installer derives it
  with `mycelium iroh-tun address`; otherwise pass `--overlay`. Site subnets are
  learned routes, not interface addresses.
- **DNS**: `dnsmasq` at a known path (`/usr/sbin`, `/usr/bin`, or the Homebrew
  paths). `mycelium dns resolver init` refuses to create a policy without it.
  The installer retires legacy `mycelium-dns-resolver` user agents before it
  applies the current resolver; the current root service/unit is persistent.
- **VFS FUSE**: macFUSE on macOS, `/dev/fuse` on Linux. Without it the VFS
  binaries are installed but the mount service is skipped.
- **Linux services**: a systemd host with a user session for the VFS, Soil, and
  user DNS units. A host without a user bus keeps the written units but cannot
  start them.
- **Linux DNS**: systemd-resolved 258+ provides suffix delegation without
  changing the default resolver. Older hosts use the root stub, which backs up
  `/etc/resolv.conf` and points it at `127.0.0.1`. That stub runs the CLI from
  `~/.mycelium/bin` so it inherits the user's mesh home; prefer 258+ where
  available.
- **VFS content provider**: a Unibus client config; pass `--vfs-config`. Without
  it the provider service is skipped.
- **Soil runtime services**: `--soil-runtime DIR` containing `soil-home`,
  `soil-store`, `soil-spore`, and `files-serve`. The `soil` CLI is built from
  source; the runtime binaries are a separate deployment artifact.
- **fungOS.app**: macOS only; pass `--app PATH` or `--app-url URL` (a `.zip`).
  The app is an ad-hoc-signed development build, so Gatekeeper may reject it
  even when the bundle is complete. Linux installs the Soil runtime without the
  app.
- **Mycelium menu bar**: macOS only. Build `apps/macos/MyceliumMenuBar/build.sh`
  and pass `--menubar-app dist/macos/Mycelium.app` to install it and its
  login item; `docs/macos-menubar.md` describes the surface. Skipped silently
  when no bundle is present.
- **Geode**: optional. `--geode` creates `~/.geode`, starts `geoded` as a user
  service, and leaves the key/store in that directory. The installer does not
  remove an existing broker when the flag is omitted.
- **bob**: the source repository may require credentials; `--bob-src` or a local
  `~/Documents/src/bob` checkout avoids a clone. Scheduler URL/token are optional
  and prompt only when the component is selected.

## Canary channel

A second install can run beside the stable one, so a development build is tested
against real state without touching the machine's stable install:

```sh
./install.sh --channel canary --release latest --yes   # or --source .
mycelium-canary doctor
mycelium-canary daemon status
```

| | stable | canary |
|---|---|---|
| State | `~/.mycelium` | `~/.mycelium-canary` |
| Binaries | `~/.local/bin` | `~/.local/canary/bin`, plus `~/.local/bin/mycelium-canary` |
| Service label | `dev.fpl.mycelium` | `dev.fpl.mycelium-canary` |
| Installs | overlay, DNS, frontdoor, operator, geode, tray, Loam | daemon, CLI, isolated tray and Loam |

The split is not cosmetic. The system-wide pieces are single-owner by nature:
the DNS resolver owns `127.0.0.1:53` and `/etc/resolver/myc`, the ingress owns
`127.0.0.1:443` and `:80`, and the tunnel needs root. A canary install leaves
all of them to stable, so switching channels can never take the machine's name
resolution or its ingress away from the install that people depend on. Canary
is for iterating on the daemon, the CLI and the protocol. The canary tray uses its
own `dev.fpl.mycelium-canary-menubar` LaunchAgent, `Mycelium Canary.app`, log and
`MYCELIUM_HOME`; a canary frontdoor or tunnel is a follow-up that needs the
service labels in the CLI itself to become channel-aware.

Canary installs are updated by running the installer again. Automatic updates
stay off for canary: the updater agent carries no `MYCELIUM_HOME`, so an enabled
canary updater would replace the stable binary.

Remove just that channel with `./uninstall.sh --channel canary` (add `--purge` to
drop its state as well).

## Removing an install

`uninstall.sh` stops and removes what the installer and the CLI put on the
machine, in ownership order: each component is asked to remove itself through
its own CLI while that CLI still exists, then the script sweeps what is left.
A component that is already broken or missing falls through to the sweep, so an
uninstaller never needs the thing it is uninstalling.

```sh
./uninstall.sh --dry-run    # print the plan, change nothing
./uninstall.sh              # services, binaries, shell integration; state kept
./uninstall.sh --purge      # also remove state and application data
```

State is kept unless `--purge` is passed: the tunnel key, the enrolled identity,
the CA and the DNS policy are not reproducible from a release. `--purge`
archives `~/.mycelium` to `~/mycelium-uninstall-<timestamp>.tar.gz` with mode
`0700` before removing anything (that archive holds the node key, so it is
written private), and `--no-backup` skips the archive.

What it removes:

| | |
|---|---|
| User services | LaunchAgents or `systemd --user` units for the daemon, frontdoor, ingress, updater, DNS, geode, VFS and Soil |
| Root services | `iroh-tun` and the DNS daemon (LaunchDaemons or system units), `/etc/resolver/myc`, the root copy of the binary and its runtime directory |
| Trust | the frontdoor CA in the login keychain (macOS) |
| Shell | the `mycelium installer` block in `.zshrc`/`.bashrc` (the original file is backed up) |
| Skills | the bundled Mycelium skill directories, and nothing else under `skills/` |
| Binaries | the installed binaries and their `.pre-<timestamp>` backups |

Root steps need sudo. Without it, the run continues, removes everything
user-owned, and names what it left behind; `--dry-run` needs no sudo at all.
A `--home` other than the default is treated as a sandbox or a second channel:
system-wide DNS and tunnel wiring is left alone, because that wiring belongs to
the install that claimed the machine.

The script refuses to delete a directory it cannot recognise, including `$HOME`
itself, so a mistyped `--home` cannot become an `rm -rf`.

## Rollback

Every replaced binary is backed up beside itself as `<name>.pre-<timestamp>`,
and the source tree/target artifacts are not removed. If a new binary is bad,
restore the previous file and restart the daemon:

```sh
mv ~/.mycelium/bin/mycelium.pre-20260101T000000 ~/.mycelium/bin/mycelium
mycelium daemon stop && mycelium daemon start
```
