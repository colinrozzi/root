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
```

Copy `manifest.toml`, set `package` to where `root.wasm` is (it ships as
`@ROOT_WASM@`), and run `theater spawn manifest.toml`. Its `initial_state`
names the control port and the manifest directory:

```
listen=127.0.0.1:7900
manifests=/etc/host/manifests
```

Keep `allowed_listen` and `allowed_paths` in the manifest in step with them.
Releases (below) carry the same three files.

## The control port

One command per line on 127.0.0.1:7900:

```
status        ok uptime_s=.. load=1m,5m,15m mem_total_kb=.. mem_available_kb=.. disk_total_kb=.. disk_used_kb=.. disk_avail_kb=..
list          ok <n>, then n lines: <id> <name> <manifest> <state>   (running, stopped or died)
start NAME    ok <id>   runs <manifests>/NAME.toml; NAME is [a-z0-9-]{1,32}
stop NAME     ok        stops the running child NAME
```

Anything that fails answers `err <why>` on one line. For example, from a
desktop through ssh: `ssh -L 7900:127.0.0.1:7900 server2`, then
`printf 'status\n' | nc -q 1 127.0.0.1 7900`.

- **Who may ask:** no signing yet (an authenticated way in is ticket 0298).
  The port is loopback only, and the host fences it to the admin's uid (on
  server2, an nftables rule in host). Every start and stop is logged with the
  connection it came from.
- **What it may run:** a start names a child by NAME only, resolved in the
  manifest directory, which is root-owned and read-only to the Theater user,
  so a request never names a path.
- **What it keeps:** the children, in memory. After a restart the list is
  empty, and children it started earlier are out of its reach (Theater's
  `children` grant, 0284). Under `theater spawn`, root ending ends the process,
  so a host restarting the process restarts everything.

## Its grants (manifest.toml)

- the runtime `children` capability: spawn, and stop or inspect only what it
  spawned; never another actor, never the runtime;
- the filesystem read-only, and only /proc, the manifest directory and
  /nix/store (on NixOS an /etc file is a symlink into the store);
- `df` as its one program (/proc has no statvfs);
- a listen on the control port only, and no outgoing tcp;
- lifecycle monitors for its children.

## A child's manifest states every grant

Theater narrows a child from its spawner's set, and a block the child leaves
out keeps root's: it could run `df`, read root's paths, and listen on the
control port. So each manifest says what it gets of each, empty where it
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
Theater (flake.lock), with `test-child/` as the child:

- `status` answers in full;
- a child starts, lists as running, refuses a second start, stops, and lists
  as stopped;
- a child that ends at once and one that ends a second later (its monitor
  reports it) both list as died;
- bad names, missing manifests, and manifests without a tcp or runtime block
  are refused;
- starts and stops are logged with their connection.

CI runs it on every PR and on main.

## Releases

A tag `vX.Y.Z` makes a GitHub release with `root.wasm`, `root.wasm.sha256`
and `manifest.toml`, built by nix from the tagged commit. The build is pinned
by flake.lock, so `nix build github:colinrozzi/root/vX.Y.Z#root` gives the
same bytes: a deploy names a sha anyone can rebuild.

A host takes root as a flake input pinned in its lock: `packages.root-wasm`
is the bare build (its store path changes only when the wasm's sources or
toolchain do), and `manifest.toml` is in the input's source.
