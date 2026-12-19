# root

A host's root actor, on plain [Theater](https://github.com/colinrozzi/theater):
the one actor on a machine with runtime rights. It starts and stops the
machine's services, each from a manifest in one root-owned directory, records
how they end, and reports the machine. It runs no app itself.
[colinrozzi/host](https://github.com/colinrozzi/host) runs it on server2, as
the only thing its one Theater process starts (doc/one-daemon).

A Rust actor (packr-guest) using only the `theater:simple` interfaces, so
`theater spawn` runs it without theater-repl or any extra handler.

## Running it

```sh
nix build github:colinrozzi/root#root      # root.wasm, root.wasm.sha256, manifest.toml
nix build github:colinrozzi/root#client    # the client: bin/root
```

Copy `manifest.toml` and fill in `@ROOT_WASM@` (where `root.wasm` is) and
`@HOST_NAME@` (the host's name, as clients will call it). Its `initial_state`
names the rest:

```
listen=[::]:7900                          its one listener (TLS; IPv6 and IPv4)
host=@HOST_NAME@
manifests=/etc/host/manifests             start NAME runs <manifests>/NAME.toml
allowlist=/etc/host/root/allowlist        the keys that may connect
cert=/var/lib/host/tls/cert.pem           the certificate it serves
packages=/var/lib/host/deployer/packages  where deploy NAME SHA256 reads <SHA256>.wasm (0354)
autostart=field-node,...                  children it starts at its own start
```

**Autostart:** root keeps its children in memory, so after a restart or a
deploy they'd stay stopped. The names in `autostart` it starts itself once,
at its own start, each resolved in the manifest directory exactly as
`start NAME` is, so autostart grants nothing `start` couldn't. Each is logged
(`root: autostart NAME -> ok <id>`); one that fails is reported
(`root: autostart NAME failed: ...`) and left, not retried, and root comes up
regardless; `start NAME` can try again.

The host provides, before `theater spawn manifest.toml`:

- **a certificate and its key**, at the paths in the tcp handler's
  `server_tls` (`cert` must match `cert=` above), the server's own certificate
  first in the file. The key is readable only by the user theater runs as;
  root's own filesystem grant covers the certificate, never the key. Either a
  CA's (Let's Encrypt's, for the host's DNS name), which clients verify by CA
  and name, or one the host makes itself, which clients pin by its sha256
  (`root fingerprint cert.pem`). For example:
  `openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes
  -days 3650 -subj /CN=server2 -keyout key.pem -out cert.pem`.
- **the allowlist**, root-owned and changed only by a reviewed deploy (below).
- **the port** open in the firewall, and the manifest directory, root-owned
  and read-only to the theater user.

Root reads the allowlist and the certificate once, at start; a change takes a
restart. The tcp handler loads `server_tls` at start too, so after a
certificate is renewed, restart theater: root then signs challenges against
the certificate it serves. Without the restart both keep the old one, which is
consistent but expires. A missing or malformed allowlist, or no certificate, and root
doesn't start: no allowlist, no way in. Keep `allowed_listen` and
`allowed_paths` in step with `initial_state`.

## The runner (0364, off unless a host turns it on)

Root in its runner mode is root and the deployer merged (field-node's docs/NODE.md 6): besides its
host's manifests and autostart, which stay the host's core (the node, its peer and gate), it runs
the node's **apps** from signed run events in the node's own scope, `node/<name>/run`. The node
judges them (field-node's `runs.wisp`, with its blessings: a code run takes `run:NAME`, a run that
gives the app's grants takes `admin`), and root reads the result from the node's loopback door.
Nothing polls GitHub.

`initial_state` turns it on with `node=` and `runner=`, both or neither (root refuses one alone):

```
node=127.0.0.1:7800              the node's door (plain TCP, loopback)
runner=/var/lib/host/runner      its state: state, packages/, grants/, apps/<NAME>/
settle_s=300                     how long a new build must live to be good (default 300)
runner_poll_ms=5000              how often it reads runs (default 5000)
runner_listen=ADDR,...           the bound: the listens an app's grants may name (default none)
runner_connect=ADDR,...          the connects (default none)
runner_keys=NAME,...             the keys (default none)
```

### What it takes from the node (lux 467020d8)

The node is internet-facing through its gate, and root holds the union of its children's grants,
so root doesn't take the node's word for more than it must:

- **It reads the events itself.** For each `runs` line it fetches the run (or stop) event and the
  grants event by id (`get`), hashes each event's text against its id, and checks its scope
  (`node/<name>/run`), kind, app, `sha256` and `parts` against the line. So the node can't invent a
  run or swap an app's grants. It doesn't check signatures or blessings yet: that is the node's
  judgement, to be pinned in root later.
- **It never spawns a manifest from the field.** An admin's run carries a **grant list**, and root
  writes the app's manifest itself from a fixed template, viewer-private's shape: every handler
  type and policy stated (a type left out would be inherited from root), no runtime, no process,
  no http-client, no TLS, no messages in, files only in the app's own directory:

  ```
  init <text>        a line of initial_state (printable ASCII, no " or \, at most 256; up to 64 lines)
  listen <addr>      only if in runner_listen
  connect <addr>     only if in runner_connect
  key <name>         only if in runner_keys
  files              read-write <runner>/apps/<NAME>, nothing else
  connections <n>    max_connections, 1 to 256
  ```

  Anything else, or anything outside the bound, refuses the run (logged once) and the app runs on.
  So a bad node, or a bug in its judge, can run bad code only inside the box the host reviewed:
  never with a host child's keys, ports or files. An app that needs TLS, http-client or more is a
  host child (a manifest in `manifests=`) until the template grows, by a reviewed root PR.

**Before a host turns it on** (lux 30dc16b8): a runner app is any package an admin chooses, so its
imports aren't ours to limit, and the template can't yet close two gaps in the pinned theater:

1. **podman, loop and terminal** have neither a policy nor a config, so a runner app inherits
   root's. Once theater #294 is in the pinned theater, the template states `deny = true` for all
   three.
2. **store, random and message_server:** their `disallow` policies are inert until experiment 0353,
   so an app importing store gets root's store handler. Wait for 0353, or deny the three with deny
   blocks once #294 is in.

The host PR that turns the runner on pins a theater with #294 (and 0353, or the deny blocks), and
the template here moves with it.

### What it does

On a `runs` line it hasn't acted on (`app <name> <sha256> <run-id> <grants-id> <parts|->`, or
`stopped ...`; `ignored <id> <why>` lines are logged once):

- **The package** is the blob `<sha256>` from the node, or its `parts` in order (a package over the
  node's 2 MiB blob cap); each part is checked against its sha256 and the whole against
  `<sha256>`, at most 16 MiB, before anything stops. It keeps it in `<runner>/packages`. A wrong sha
  or a missing blob is refused (logged once) and the app runs on. Root spawns the manifest it wrote
  on exactly the bytes it checked.
- **Rollback only on death** (colin 113ef86e), as the deployer: a start that fails, or an exit
  within `settle_s`, puts the last good build back under its grants, from the state directory, and
  the failed build (or, when the good build died under new grants, those grants) is off for that
  app. With no good build yet the app stays stopped. A rollback that fails holds the app until root
  restarts. A death after `settle_s` is recorded as any child's, and not acted on.
- **No downgrade:** a build that settled replaces the good one, which goes off with every bad one;
  a run naming a build that is off is refused, so a run takes an app only to a build it has never
  run, or keeps the one it runs. Its own rollback is the one way back.
- **One deploy settles at a time**; a newer run waits for the next round, and only the newest line
  counts.
- **Stops:** an `app.stop` stops it. A person's `stop NAME` here holds whatever the node says until
  that person (or another with the right) runs `start NAME`, which answers `ok runner` and lets the
  runner run it as the node says on its next round.
- **The host's names stay the host's:** a run for a name with a manifest in `manifests=` is refused.

`list` shows a runner app as `<id> <name> run:<grants-id> <state> package=<sha256>`, and the log
says each step (`root: runner: deploy`, `is good`, `rollback`, `refused`). The state
(`<runner>/state`, rewritten whole) is `good <name> <sha256> <grants-id>` and `off <name>
<sha256|grants-id>` lines; the good grants are in `<runner>/grants/<grants-id>`, and their manifest
is written again from them, within the bound root has then. At root's start every app is gone with
it, and the first round starts each again: its good build at once from the state directory (no
blob fetched), a newer run as a new deploy.

Root's own connects are plain (`client_tls.auto_handshake = false`, which applies to root alone):
the runner's is the only one, to the node on loopback. A host child that connects with TLS states
its own `client_tls` (every one on server2 does).

## The way in (v1, 0298)

One listener, TLS only (Theater's tcp handler does the handshake, with a 10 s
deadline in the connection's own task, before root hears of it). Every
connection authenticates first:

```
root     root 1 challenge <nonce: 32 random bytes, 64 hex>
client   auth <name> <signature: 128 hex>
root     ok <name> <rights>          or  err denied, and it closes
```

The signature is the key's ed25519 signature over

```
root-auth-v1\n<host>\n<certificate sha256, 64 hex>\n<nonce>
```

so it holds only for this host, this certificate and this one connection.
Before a good `auth` any other line gets `err protocol` and the connection
closes; an unknown name and a bad signature both get `err denied`. After it,
one command per line, each checked against the key's rights:

```
status        ok uptime_s=.. load=1m,5m,15m mem_total_kb=.. mem_available_kb=.. disk_total_kb=.. disk_used_kb=.. disk_avail_kb=..
list          ok <n>, then n lines: <id> <name> <manifest> <state> package=<sha256|manifest>
              (state: running, stopped or died; package: the bytes it runs)
logs          ok <n>, then root's last n log lines (up to 200)
grants NAME   ok <json>   the running child NAME's handler types and effective permissions, as
              theater records them (get-actor-grants, theater #295): {"handlers": [...],
              "permissions": {...}}, each of the ten policies named, null where not granted
start NAME    ok <id>   runs <manifests>/NAME.toml; NAME is [a-z0-9-]{1,32}
stop NAME     ok        stops the running child NAME
deploy NAME SHA256|manifest [WHY...]
              ok <id>   restarts NAME from <manifests>/NAME.toml on other bytes (below)
```

A command the key isn't granted gets `err not allowed`; anything that fails
answers `err <why>` on one line.

**The allowlist**, one key per line, `#` comments:

```
# name     public key (ed25519, 64 hex, from `root keygen`)   rights
colin      <64 hex>                                            admin
deploy     <64 hex>                                            read
```

Rights: `read` (status, list, logs, grants), `start:NAME` or `start:*`, `stop:NAME`
or `stop:*`, `deploy:NAME` (one child each; an allowlist with `deploy:*` stops
root from starting), `admin` (everything). Anything not granted is refused.

**Deploy** (host's docs/0354-deployer.md): the way a deployer ships a merge
without a host PR, while the manifest, and so every grant, stays the host's.
`deploy NAME SHA256` builds the path `<packages>/<SHA256>.wasm` itself from the
checked 64-hex sha (never a path from the request), checks its size (at most
16 MiB, before it reads a byte), reads it, hashes it, and refuses unless the hash matches; then it reads and checks
NAME's manifest exactly as `start` does, stops NAME if it runs, and spawns the
manifest's text with **the bytes it hashed** (theater's `spawn` takes them
before the manifest's `package`), so a file changed after the check changes
nothing. `deploy NAME manifest` does the same on the manifest's own package
(the host's pin). A child stopped by `stop`, a person's choice, stays
stopped: `deploy` on a sha answers `err NAME is stopped`, and only `start` or
`deploy NAME manifest` starts it again. A missing or incomplete manifest, a missing file or a
mismatch leaves the running child as it was; a spawn that fails leaves it
stopped, and putting something back is the caller's next `deploy`: root keeps
no state on disk. WHY is free text, logged (`root: deploy NAME SHA256 asked by
deployer (WHY)`) and never parsed. A package's bytes pass through packr values
in root and in theater, a value per byte, so a deploy costs memory well beyond
its size, and root's memory keeps that high-water mark (wasm memory doesn't
shrink); the 16 MiB cap bounds it.

**Limits:** 10 s from the handshake to a good `auth` (`auth_timeout_ms`),
300 s idle after it (`idle_timeout_ms`), 16 connections at once, lines of
1 KiB, and 5 failed `auth`s a minute from one source (an IPv4 address, or
an IPv6 /64, since a host is usually given a whole /64), after which every
connection from it gets `err limited` until the minute is up. At most 1024
sources are tracked at once; while that many have failed within the minute,
every new connection is limited.

**Logs:** every connection and its address, the key it authenticated as (its
name, never the key), each command and its outcome, each refusal, in fixed
words: `root: connection 7 from 1.2.3.4:5678 authenticated as colin`,
`root: colin: start hello -> ok <id>`, `root: connection 9 ... closed: denied (name x)`.

## The client

```sh
root keygen ~/.config/root/colin.key          # prints the public key for the allowlist
root --host server2 --server-name server2.colinrozzi.com --key ~/.config/root/colin.key --as colin status
root --host server2 --pin <sha256> --key ~/.config/root/colin.key --as colin status
```

It trusts the server's certificate one of two ways (0325):

- **by CA:** `--ca FILE` (PEM roots) or `--ca public` (the Mozilla roots built
  in, Let's Encrypt's among them) verifies the chain and that it names
  `--server-name` (default `--host`), as a browser does;
- **by pin:** `--pin SHA256`, exactly the certificate with that hash.

With neither it verifies by the public CAs; with both, either passes, the
bridge while a host moves from a pinned certificate to a CA's. There is no
"accept any certificate" and no plain fallback. `--connect ADDR:PORT`
overrides where it connects (default `<host>:7900`); `ROOT_HOST`, `ROOT_CA`,
`ROOT_SERVER_NAME`, `ROOT_PIN`, `ROOT_KEY`, `ROOT_AS` and `ROOT_CONNECT` set
the same from the environment. It exits 0 on an `ok` answer, 1 on an `err`,
2 if it couldn't ask.

## Threats, and what stops them

- **Someone on the network:** TLS, and a certificate the client verifies (by
  its CA and the server's name, or by pin), so a man in the middle without
  the server's key fails the handshake. A stolen server key would let one
  impersonate the server to a client, but not use a client's signature
  anywhere else; revoke or rotate the certificate (and any pins) if it leaks.
- **A relayed or replayed signature:** each is over a fresh nonce, the host's
  name and the hash of the certificate the client was presented, which root
  checks against the one it serves. A relay presents its own certificate, so
  a signature made through it fails at root, even one the relay's CA vouches
  for. Theater exposes no TLS exporter to bind it to the TLS session itself;
  the certificate's hash covers that gap.
- **Guessing or flooding:** 5 failed auths a minute per address, 16
  connections, short deadlines, small lines; the handshake runs in each
  connection's own task, so a silent client stalls only itself.
- **A key with too much:** rights are per key and explicit; give automation
  its own narrow key (status only for a deploy check).
- **Where the keys live decides who holds this way in.** A key on the desktop
  under colin's account is usable by every agent there (as colin's ssh key is
  today). colin's admin key belongs off the desktop (a laptop or a hardware
  key); agents that need access get their own narrow keys, named for them, so
  the log says who acted.
- **TLS library:** the client uses rustls with the ring provider, which has no
  post-quantum key exchange; aws-lc-rs would add it at the cost of a C
  toolchain in every build. The server side is Theater's rustls.

ssh stays as the break-glass while this proves itself.

## Its grants (manifest.toml)

What root itself needs:

- the runtime `children` capability: spawn, and stop or inspect only what it
  spawned; never another actor, never the runtime;
- the filesystem read-only on /proc, the manifest directory, the allowlist,
  the certificate (not its key) and /nix/store (on NixOS an /etc file is a
  symlink into the store);
- `df` as its one program (/proc has no statvfs);
- its one listen ([::]:7900, so IPv6 and IPv4), TLS;
- randomness (the nonces) and a timer (the deadlines);
- lifecycle monitors for its children.

### Held for 0307 and 0308, removed by 0310

A child can't exceed its spawner, so until 0310 lets root hand each child
exactly its reviewed grants (docs/0310-reviewed-grants.md), root holds the
server2 field node's, peer's and gate's grants itself (lux, under his option
(b)). **Root can use these**, not only hand them on: under the key handler a
block both uses and delegates. They're marked "0307" (node and peer) and
"0308" (gate) in manifest.toml, and 0310's PRs delete exactly this list:

- **tcp:** listen on 127.0.0.1:7800 (the node's door, loopback only); connect
  to 127.0.0.1:7800 and to new.colinrozzi.com:7443 (server3's gate), with
  `client_tls` verifying its Let's Encrypt certificate by its CA, never
  `skip_verify`;
- **filesystem:** read-write /var/lib/host/field-node (the node's store) and
  /var/lib/host/field-peer (the peer's cursors), the only writable paths;
  neither holds /var/lib/host/keys;
- **keys:** `server2-node` (field.seen only) and `server2-peer` (the gate's
  challenge only), neither server3's nor the desktop's;
- **message-server:** `senders = ["children"]`, only for the node's door and
  forwarders to narrow; root exports no message handler, so nothing sent to it
  changes it (`checks.default` asserts it);
- **process:** `df`, already root's own (the node's store runs it too).
- **0308, the gate:** listen on 0.0.0.0:7443, its public port, which the
  host's firewall keeps closed until colin approves (it connects only to the
  node, 127.0.0.1:7800, already above); the key `server2-gate` (its nonces
  only); read /var/lib/host/field-gate (gate-keys, which the host installs and
  the gate can't write) and write only /var/lib/host/field-gate/gate; and
  `field-gate` in autostart. It serves root's certificate and key, as theater
  requires of a child's `server_tls`, with `auto_handshake` off (it upgrades
  each connection itself).

### Held for 0348: server2's web node

The front, colin's login and the two field viewers (host's 0348), and the
field node's read-only listeners. Marked "0348" in manifest.toml; root holds
them because a child can't exceed its spawner, and **root can use them**:

- **tcp:** listen on 0.0.0.0:443 (the front, TLS with root's certificate and
  key, as theater requires of a child's `server_tls`) and 0.0.0.0:80 (the
  front's redirect to https, nothing else), both behind the host's firewall
  until colin opens them; on loopback 127.0.0.1:8090 (the login),
  127.0.0.1:8095 and 127.0.0.1:8096 (the public and private viewers) and
  127.0.0.1:8097 (the tree, tree-view; experiment 0350), which the front
  connects to, and 127.0.0.1:7801 and 127.0.0.1:7802 (the field
  node's read-only listeners: the public scopes, and every scope but
  private/), which the viewers connect to, never the node's door on 7800; and connect to
  127.0.0.1:8402, the ACME client's HTTP-01 listener, where the redirect
  sends `/.well-known/acme-challenge/` requests (renewals while the front
  holds :80);
- **filesystem:** read-write /var/lib/host/login (the password hash and last
  TOTP step), /var/lib/host/viewer-public and /var/lib/host/viewer-private;
  none holds /var/lib/host/keys;
- **keys:** `front-session` (signs session cookies) and `front-totp` (the TOTP
  secret, checked by the key handler);
- **autostart:** `login`, `front`, `front-redirect`, `viewer-public`,
  `viewer-private`.

The node, the login and the viewers listen on loopback only. The public
listeners besides root's own are the gate's and the front's, behind the host's
firewall until colin opens them.

### Held for 0354: the deployer

The deployer's grants (host's docs/0354-deployer.md), marked "0354" in
manifest.toml, held as above, and **root can use them**:

- **http-client:** `allowed_hosts` github.com and
  release-assets.githubusercontent.com (release downloads redirect there).
  Root imports no http-client; every other child's manifest disallows
  `http_client`;
- **tcp:** connect to 127.0.0.1:7900, root's own way in (the deployer upgrades
  to TLS itself and authenticates like any client);
- **filesystem:** read-write /var/lib/host/deployer (its packages and state).
  So root could write a package itself; `deploy` only reads and hashes;
- **keys:** `deployer-root`, which signs only root's challenges;
- **autostart:** `deployer`, last.

Root's own new grant is read on /var/lib/host/deployer/packages, for `deploy`.

### The runner's (0364)

Read-write /var/lib/host/runner, its state directory, used only when `runner=` is set; its connect
to the node's door (127.0.0.1:7800) is already held for 0307. A host turns the runner on with
`node=` and `runner=` in initial_state; until then root never writes there. What a runner app may
have is the host's `runner_listen`, `runner_connect` and `runner_keys` (each held by root too, as
any child's grant), files only under /var/lib/host/runner/apps/NAME, and nothing else.

**What it keeps:** the children, in memory. After a restart the list is
empty, and children it started earlier are out of its reach (Theater's
`children` grant, 0284). Under `theater spawn`, root ending ends the process,
so a host restarting the process restarts everything.

## A child's manifest states every grant

Theater narrows a child from its spawner's set, and a block the child leaves
out keeps root's: it could run `df`, read root's paths, and listen where
root does. So each manifest says what it gets of each, empty where it
needs none:

```toml
[[handler]]
type = "tcp"
allowed_listen = []     # or the ports it serves, within root's
allowed_connect = []

[[handler]]
type = "process"
allowed_programs = []

[permission_policy.file_system]
type = "disallow"       # or a restrict within root's paths

[permission_policy.runtime]
type = "disallow"
```

Root itself denies podman, loop and terminal (`deny = true`, theater #294;
they have no policy and nothing to narrow), so no child has them whatever its
manifest says.

Root refuses to start a manifest without a runtime policy, or without a tcp
handler that names its `allowed_listen`, as insurance against an omission. It
checks the text and then spawns that text, not a re-read.

**Root holds the union of its children's grants** (to revisit). A child can
never exceed its spawner (Theater's subset rule), so with root holding only
what it needs itself, no service under it can dial out or serve a port. When
real services arrive (a front on :443, say), root's manifest must hold each of
their grants first, and root becomes the widest power on the machine. One
shape to consider then: root grants per-child ports and paths from a reviewed
list, rather than holding everything up front.

## Tests

`nix build .#checks.x86_64-linux.default` runs `test.sh` against the pinned
Theater (flake.lock), with a throwaway certificate and allowlist, the client
(`client/`), and `test-child/` as the child:

- **the way in:** a good key gets in with its rights; an unknown key, a wrong
  signature and a wrong pin are refused; plain TCP gets no answer; a line
  before `auth` gets `err protocol` and a silent client `err timeout`, both
  closed; after 5 failed auths from one address even a good key gets
  `err limited`;
- **rights:** `read` can status, list and logs but not start;
  `start:hello stop:hello` can do just that; `admin` everything;
- **deploy:** a deploy on bytes from the packages directory, and again on a
  running child (stopped, then a new one); `package=` in `list`; a missing
  file, a hash mismatch, a bad sha and an incomplete manifest refused with the
  running child untouched; a spawn failure leaving it stopped; `manifest` as
  the source; a file over 16 MiB refused before it's read; a child stopped by
  `stop` not started by a deploy on a sha, but by `manifest`; `deploy:NAME`
  allowing only that child; `deploy:*` in an
  allowlist stopping root;
- **the children:** start, list, a second start refused, stop; a child that
  ends at once and one that ends a second later (its monitor reports it) both
  list as died; bad names, missing manifests, and manifests without a tcp or
  runtime block are refused;
- **autostart:** a listed child starts with root, and a missing one is
  reported while root comes up anyway;
- **the log:** each connection's key, each command and its outcome, refusals.

`test-runner.sh` runs root with the runner on against a fake node door (`test-door.py`, files
the test writes): a run started on the blob's bytes under a manifest written from its grants, and
settled as good; what it won't take from the node (a run line no event backs, an event whose text
doesn't hash to its id, a line naming another package than its event, grants naming front-session,
a listen or a connect outside the bound, an init line with a quote, a grant it doesn't know,
another app's grants); a host's name refused; the node's ignored lines logged; a wrong sha refused
with the app running on; a package in parts; a run naming a replaced build refused (no downgrade);
a build whose start fails rolled back and never run again; an admin's grants change that dies
within settle rolled back to the good build and its grants; a grants change that lives made good;
a stop; a person's stop holding until their start; and after a restart the good build started from
the state directory, no blob fetched.
Who may run what is the node's to judge, and field-node's tests cover it (tests/test-runs).

Before it, the check asserts root's wasm exports no message-server handler.
CI runs it on every PR and on main.

## Releases

A tag `vX.Y.Z` makes a GitHub release with `root.wasm`, `root.wasm.sha256`
and `manifest.toml`, built by nix from the tagged commit. The build is pinned
by flake.lock, so `nix build github:colinrozzi/root/vX.Y.Z#root` gives the
same bytes: a deploy names a sha anyone can rebuild.

A host takes root as a flake input pinned in its lock: `packages.root-wasm`
is the bare build (its store path changes only when the wasm's sources or
toolchain do), and `manifest.toml` is in the input's source.
