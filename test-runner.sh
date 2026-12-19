#!/usr/bin/env bash
# test-runner.sh THEATER ROOT_WASM CHILD_WASM CLIENT [PORT [MANIFEST]] — root's runner mode (experiment
# 0364, src/runner.rs) under plain `theater spawn`, reading runs from a fake node door (test-door.py)
# whose answers the test writes. What the node judges (who may run what) is field-node's and tested
# there; here the runner is given the judged lines and checked on what it does with them:
# - a run starts the app on the blob's bytes under the run's manifest, and after settle_s it is good;
# - a wrong sha (the blob's bytes hash to another) is refused and the app runs on;
# - a package in parts, each checked, then the whole;
# - no downgrade: a run naming the build it replaced is refused;
# - rollback on death: a build whose start fails, and a grants change (an admin's new manifest) that
#   exits within settle_s, each put the good build back and are off from then on;
# - a manifest asking more than root holds doesn't start (rolled back);
# - an admin's grants change that lives becomes good; a stop stops the app;
# - a name with a host manifest is refused; the node's ignored lines are logged;
# - after a restart, the good build starts from the state directory, nothing fetched.
set -euo pipefail
theater=$1 root_wasm=$2 child_wasm=$3 client=$4 port=${5:-7910}
manifest=${6:-$(cd "$(dirname "$0")" && pwd)/manifest.toml}
here=$(cd "$(dirname "$0")" && pwd)
dir=$(mktemp -d)
pid= dpid=
trap '[ -n "$pid" ] && kill "$pid" 2>/dev/null; [ -n "$dpid" ] && kill "$dpid" 2>/dev/null; rm -rf "$dir"' EXIT
fail() { echo "FAIL: $*"; echo "--- theater log:"; cat "$dir/log"; exit 1; }

mkdir -p "$dir/manifests" "$dir/tls" "$dir/door"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=testhost \
  -addext subjectAltName=DNS:testhost -keyout "$dir/tls/key.pem" -out "$dir/tls/cert.pem" 2>/dev/null
pin=$("$client" fingerprint "$dir/tls/cert.pem")
"$client" keygen "$dir/admin.key" > "$dir/admin.pub"
echo "admin $(cat "$dir/admin.pub") admin" > "$dir/allowlist"
door=$((port + 50))
python3 -I "$here/test-door.py" "$dir/door" "$door" & dpid=$!
for _ in $(seq 1 40); do [ -e "$dir/door/listening" ] && break; sleep 0.25; done

# root, its runner on: the committed manifest, the paths and ports filled in, a quick round and settle
sed -e "s|@ROOT_WASM@|$root_wasm|" -e "s|@HOST_NAME@|testhost|" \
  -e "s|/etc/host/manifests|$dir/manifests|" -e "s|/etc/host/root/allowlist|$dir/allowlist|" \
  -e "s|/var/lib/host/|$dir/|g" -e "s|\[::\]:7900|127.0.0.1:$port|g" -e "s|127.0.0.1:7800|127.0.0.1:$door|g" \
  -e "s|^autostart=.*|autostart=|" \
  -e "/^manifests=/a node=127.0.0.1:$door\nrunner=$dir/runner\nsettle_s=3\nrunner_poll_ms=300" "$manifest" > "$dir/root.toml"

# an app's manifest, as an admin's run carries it: every grant stated, the package any path (the
# runner spawns the blob's bytes); LISTEN its allowed_listen
app_manifest() { # NAME STATE [LISTEN]
  printf 'name = "%s"\nversion = "0.1.0"\npackage = "%s"\ninitial_state = "%s"\n\n' "$1" "$child_wasm" "$2"
  printf '[[handler]]\ntype = "self"\n\n[[handler]]\ntype = "timer"\n\n'
  printf '[[handler]]\ntype = "tcp"\nallowed_listen = [%s]\nallowed_connect = []\n\n' "${3:-}"
  printf '[[handler]]\ntype = "process"\nallowed_programs = []\n\n'
  printf '[permission_policy.file_system]\ntype = "disallow"\n\n[permission_policy.runtime]\ntype = "disallow"\n'
}
printf 'name = "hello"\npackage = "%s"\n' "$child_wasm" > "$dir/manifests/hello.toml"   # the host's
id() { printf %s "$1" | sha256sum | cut -c1-64; }
sha() { sha256sum "$1" | cut -c1-64; }
# builds: the child with a custom section naming the build, so each has its own sha256
build() { python3 -I -c 'import sys
w = open(sys.argv[1], "rb").read(); tag = sys.argv[2].encode()
leb = lambda n: bytes([n]) if n < 128 else bytes([(n & 127) | 128]) + leb(n >> 7)
body = leb(5) + b"build" + tag
open(sys.argv[3], "wb").write(w + b"\x00" + leb(len(body)) + body)' "$child_wasm" "$1" "$dir/$1.wasm"; sha "$dir/$1.wasm"; }
A=$(build a); B=$(build b); C=$(build c); D=$(build d)
BAD=$(sha "$root_wasm")   # a wasm whose init fails as a child
blob() { cp "$1" "$dir/door/blob-$2"; }
blob "$dir/a.wasm" "$A"; blob "$root_wasm" "$BAD"; blob "$dir/c.wasm" "$C"; blob "$dir/d.wasm" "$D"
runs() { printf '%s\n' "$@" > "$dir/door/runs"; }
man() { { echo "$2"; app_manifest "$1" "$3" "${4:-}"; } > "$dir/door/manifest-$1"; }
M1=$(id m1); M2=$(id m2); M3=$(id m3); MW=$(id mw)

askroot() { "$client" --host testhost --connect "127.0.0.1:$port" --pin "$pin" --key "$dir/admin.key" --as admin "$@" 2>&1 || true; }
waitlog() { # REGEX [SECONDS]
  for _ in $(seq 1 $((${2:-15} * 4))); do grep -qE "$1" "$dir/log" && return 0; sleep 0.25; done
  fail "the log never said /$1/"
}
expect_list() { # REGEX
  local got
  for _ in $(seq 1 20); do got=$(askroot list); [[ $got =~ $1 ]] && { echo "ok: list has /$1/"; return; }; sleep 0.25; done
  fail "list answered '$got', wanted /$1/"
}
up() {
  "$theater" spawn "$dir/root.toml" >> "$dir/log" 2>&1 & pid=$!
  waitlog "root: listening on 127.0.0.1:$port"
}
: > "$dir/log"
man app "$M1" stay
runs "app app $A $(id r1) $M1 -" "app hello $A $(id r0) $M1 -" "ignored $(id x1) the signer may not run app (the node key, run:app or admin)"
up
waitlog "root: runner on: runs from the node at 127.0.0.1:$door every 300 ms"
waitlog "root: runner: started app as [0-9a-f-]+ \(package $A\)"
expect_list " app run:$M1 running package=$A"
waitlog "root: runner: app $A is good"
grep -q "^good app $A $M1$" "$dir/runner/state" || fail "the good build isn't in the state"
echo "ok: a run starts the app on the blob's bytes under its manifest, and it settles as good"
waitlog "root: runner: hello is the host's"
grep -q " hello run:" <<<"$(askroot list)" && fail "a run started a name with a host manifest"
echo "ok: a run for a name with a host manifest is refused"
waitlog "root: runner: the node ignored run event $(id x1): the signer may not run app"
echo "ok: the node's ignored runs are logged"

# a wrong sha: the blob named B holds A's bytes
cp "$dir/a.wasm" "$dir/door/blob-$B"
runs "app app $B $(id r2) $M1 -"
waitlog "root: runner: app $B refused: the blob $B hashes to $A"
expect_list " app run:$M1 running package=$A"
echo "ok: a wrong sha is refused, and the app runs on"

# B in two parts, each checked, then the whole
head -c 1000 "$dir/b.wasm" > "$dir/b1"; tail -c +1001 "$dir/b.wasm" > "$dir/b2"
P1=$(sha "$dir/b1"); P2=$(sha "$dir/b2"); blob "$dir/b1" "$P1"; blob "$dir/b2" "$P2"; rm "$dir/door/blob-$B"
runs "app app $B $(id r3) $M1 $P1,$P2"
waitlog "root: runner: started app as [0-9a-f-]+ \(package $B\)"
waitlog "root: runner: app $B is good"
expect_list " app run:$M1 running package=$B"
grep -q "^off app $A$" "$dir/runner/state" || fail "the replaced build isn't off"
echo "ok: a package in parts runs, settles, and the build it replaced is off"

# no downgrade
runs "app app $A $(id r4) $M1 -"
waitlog "root: runner: run $(id r4) refused, no downgrade: app ran $A before and moved off it"
expect_list " app run:$M1 running package=$B"
echo "ok: a run naming a replaced build is refused"

# rollback: a build whose start fails
runs "app app $BAD $(id r5) $M1 -"
waitlog "root: runner: rollback app to $B: $BAD its start failed"
expect_list " app run:$M1 running package=$B"
grep -q "^off app $BAD$" "$dir/runner/state" || fail "the bad build isn't off"
runs "app app $BAD $(id r5b) $M1 -"
waitlog "root: runner: run $(id r5b) refused, no downgrade"
echo "ok: a build whose start fails is rolled back, and is never run again"

# rollback: an admin's grants change (same build) that dies within settle
man app "$M2" later
runs "app app $B $(id r6) $M2 -"
waitlog "root: runner: deploy app $B under manifest $M2"
waitlog "root: runner: rollback app to $B: $B died [0-9]+ s after its start \(its manifest\)"
expect_list " app run:$M1 running package=$B"
grep -q "^off app $M2$" "$dir/runner/state" || fail "the manifest that died isn't off"
grep -q "^off app $B$" "$dir/runner/state" && fail "the good build was marked off for its manifest's death"
echo "ok: a grants change that dies within settle is rolled back to the good build and its manifest"

# a manifest asking more than root holds
man app "$MW" stay '"0.0.0.0:1"'
runs "app app $C $(id r7) $MW -"
waitlog "root: runner: rollback app to $B: $C its start failed"
expect_list " app run:$M1 running package=$B"
echo "ok: a manifest asking more than root holds doesn't start"

# an admin's grants change that lives, on a new build
man app "$M3" stay
runs "app app $D $(id r8) $M3 -"
waitlog "root: runner: app $D is good"
expect_list " app run:$M3 running package=$D"
echo "ok: a grants change that lives becomes good"

# a stop
runs "stopped app $D $(id s1) $M3 -"
waitlog "root: runner: stopped app \([0-9a-f-]+\) by run event $(id s1)"
expect_list " app run:$M3 stopped package=$D"
echo "ok: a stop stops it"

# a restart: the good build from the state directory, nothing fetched
runs "app app $D $(id r9) $M3 -"
kill "$pid"; wait "$pid" 2>/dev/null || true; pid=
: > "$dir/door/asked"; : > "$dir/log"
up
waitlog "root: runner: start app $D under manifest $M3 \(restore: its good build\)"
expect_list " app run:$M3 running package=$D"
grep -q "^blob\|^run-manifest" "$dir/door/asked" && fail "a restore fetched from the node: $(cat "$dir/door/asked")"
echo "ok: after a restart the good build starts from the state directory"
echo "runner: all checks passed"
