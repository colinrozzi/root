# Each child gets exactly its reviewed grants (0310)

A design for lux and colin, before any public listener (the gate, the front)
starts under root. Status: lux agreed (354562da), with his answers and
conditions folded in below; colin to approve.

## The problem

Theater narrows a spawned actor from its spawner: a child's permissions are
its spawner's effective set, restricted by the child's manifest policy, and
its `[[handler]]` configs must sit inside the spawner's (theater
`crates/theater/src/theater_runtime.rs`, `spawn_actor`: a host-started actor
narrows from `HandlerPermission::root()`, a spawned one from
`spawner.permissions` and `spawner.child_handlers`, through
`create_handler_registry_for_manifest`). That is the right default, but for
root it means root's own manifest must hold the union of every service's
grants: the front's :443 and :80, the gate's ports, the field node's data
directory and its key, each outgoing host. Every new service widens root, and root ends
up the widest power on the machine (root README, "Root holds the union").

What we want: root starts each service with exactly the grants in that
service's reviewed manifest, from a list fixed by the host (root-owned,
changed only by a reviewed deploy), so root's own grant stays what root
itself needs.

## What Theater offers today

Nothing that does this. A child can never exceed its spawner; there is no
grant table and no way for a spawner to hand on more than it has. So it takes
a Theater change, or one of the alternatives below.

## Options

1. **Keep the union** (today). No change, but root widens with every service,
   and a flaw in root's own code (it faces the network now, 0298) exposes the
   union. Rejected: the point of 0310.

2. **Theater trusts root's choice.** Let root spawn any manifest as if the
   host started it. Root's code already picks only manifests from the
   root-owned directory, so in practice children get their reviewed grants;
   but the guarantee is root's code, and a compromised root gets everything
   (more than the union). Rejected.

3. **A grant table the host fixes and Theater enforces** (proposed, below).
   Root names the table in its manifest; Theater, not root, checks each spawn
   against it. A compromised root can start only the reviewed manifests in
   the table, each with exactly its reviewed grants, and nothing else.

4. **Services as top-level actors, outside root.** The host starts each
   service itself (one `theater spawn` per service, or a Theater that takes
   several manifests). Each gets exactly its manifest's grants, but root can
   no longer start, stop or watch them, and one-machine-one-process becomes
   one process per service, or a new CLI. Rejected: it gives up what root is
   for.

## The proposal

### The table comes from the host, for root alone

```sh
theater spawn --grants /etc/host/root/grants /etc/host/root/manifest.toml
```

The host gives the table to the Theater process, and it applies only to the
actor that command starts: root. No manifest can name a table, so no child
can ever hold one (lux: one less rule for review to miss). Root's manifest
keeps `runtime` with `children = true` as today.

### The table

One line per reviewed manifest:

```
<sha256 of the manifest's exact bytes, 64 hex>  <name>
```

The host generates it from the manifests it installs in /etc/host/manifests
(nix: `builtins.hashString "sha256"` of each file's text) in the same deploy.
Removing a line stops future starts of that manifest (a running child runs on
until stopped).

- **It must be root's.** Theater reads it at each spawn and refuses a
  reviewed spawn unless the file is owned by uid 0 and not group- or
  other-writable, checked with lstat, and not a symlink, so the host user (and
  anything running as it, root the actor included) can't edit it (lux). On
  NixOS an /etc file is normally a symlink into the store, so host installs
  the table as a copy (`environment.etc` with `mode = "0444"`).
- **It pins the code too.** A reviewed manifest's `package` must be an
  immutable /nix/store path; Theater refuses a reviewed spawn whose package is
  outside the store, so the hash pins both the grants and the code that gets
  them (lux).

### At spawn

The runtime handler already resolves the manifest's text before it spawns
(`load_manifest` in `theater-handler-runtime`). It:

1. computes the sha256 of those exact bytes, the same buffer it then parses,
   never a second read (a path or `inline:` text alike; root spawns the
   inline text it checked, so the bytes are the file's);
2. if the spawner is the actor the table was given to and the hash is in the
   table (read at each spawn, so a deploy needs no restart of root), and the
   table and package pass the checks above, marks the spawn **reviewed**;
3. otherwise spawns as today, narrowed from the spawner.

A reviewed child is built the way a host-started actor is, from the host's
handlers rather than the spawner's, and keeps its lineage: it is still root's
child (the `children` set, stop, kill, monitors, `list`).

### What a reviewed child gets: exactly what its manifest states

Narrowing from root's own set would mean "anything it leaves out it
inherits". For a reviewed child the base is empty instead: every capability
it doesn't grant itself in its manifest, it doesn't get.

- **Permission policies:** `restrict` gives exactly the stated set; an
  omitted or `inherit` policy gives nothing (Disallow), runtime included.
- **Handler configs and grants that mean "absent = wide"** (tcp's and udp's
  `allowed_listen` and `allowed_connect`, process's `allowed_programs`, the
  store, message-server senders, and the keys a key handler may use, Theater
  #277): omitted means none, not any (lux; ilse, for the field node's key).

So the explicit-block rule (each child manifest states every grant) becomes a
property Theater enforces for reviewed children, not only a review check;
root keeps its own check too.

### What root keeps

Only what root itself uses: its one listen (7900, TLS), the filesystem read
of /proc, the manifests, the allowlist and its certificate, `df`, random, a
timer, lifecycle monitors, and `runtime` with `children`. No service's grant
ever appears in root's manifest.

## Threats

- **A compromised root** (a flaw on its public port): it can spawn only
  what's in the table, each with its reviewed grants and its pinned package;
  anything else is narrowed from root's small set. It can't edit the table
  (uid 0's, checked at each spawn) or name another (the host passes it).
- **A changed manifest file:** its hash no longer matches, so it starts
  narrowed from root, not with its old grants.
- **A compromised child:** it never holds a table, and it can't exceed its
  reviewed grants; its own children narrow from it as today.
- **The table itself** is as trusted as the host repo's review: a reviewed
  manifest with too much is a review failure, as it is today.

## The work

1. **Theater PR (colin):** `theater spawn --grants FILE`, given to the actor
   it starts; the runtime handler hashes the buffer it parses, checks the
   table (uid 0, not writable by others, no symlink) and the package (in the
   store); `spawn_actor` builds a reviewed child from an empty base with the
   host's handlers and keeps its lineage; for a reviewed child, omitted
   tcp/udp/process lists, store, message-server senders and keys mean none. Tests:
   a listed manifest gets exactly its grants, including one its spawner lacks,
   and loses it when one byte of the manifest changes; an unlisted one is
   narrowed as today; an omitted grant is none; a child of a reviewed child is
   narrowed from its parent; a table owned by the host user is refused; a
   package outside the store is refused. (The uid-0 check takes a test seam,
   since CI can't make a uid-0 file.)
2. **root PR:** `grants` in root's manifest, root's grants trimmed to its own
   needs, README.
3. **host PR:** generate the table from the installed manifests, install it
   as a uid-0 copy (not a store symlink), pass `--grants` in the unit, and a
   VM test that a reviewed child gets a port root doesn't hold and an
   unreviewed one doesn't.

## Decided (lux, 354562da)

- **Hash the manifest's bytes:** it binds the grant to the reviewed text.
- **An empty base** for reviewed children, covering every "absent = wide"
  grant.
- **The table from the host process** (`--grants`), for root alone.

Left for colin: approve the design and the Theater change it needs.
