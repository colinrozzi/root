#!/usr/bin/env bash
# test-runner.sh THEATER ROOT_WASM CHILD_WASM CLIENT [PORT [MANIFEST]] — root's runner mode (experiment
# 0364, src/runner.rs) under plain `theater spawn`, reading runs and events from a fake node door
# (test-door.py) whose answers the test writes. Who may run what is the node's to judge, and
# field-node's tests cover it; here the runner is given the judged lines and checked on what it
# takes from them and what it does:
# - a run starts the app on the blob's bytes under a manifest root writes from the run's grants, and
#   after settle_s it is good;
# - what it won't take from the node (lux 467020d8): a run line no event backs, an event whose text
#   doesn't hash to its id, grants naming a key, a listen or a connect outside the host's bound, an
#   init line with a quote, a grant it doesn't know;
# - a wrong sha (the blob's bytes hash to another) is refused and the app runs on;
# - a package in parts, each checked, then the whole;
# - no downgrade: a run naming the build it replaced is refused;
# - rollback on death: a build whose start fails, and a grants change that exits within settle_s,
#   each put the good build back and are off from then on;
# - a grants change that lives becomes good; a stop stops the app; a person's stop holds until
#   their start;
# - a name with a host manifest is refused; the node's ignored lines are logged;
# - after a restart, the good build starts from the state directory, no blob fetched.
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
door=$((port + 50)); applisten=127.0.0.1:$((port + 51))
python3 -I "$here/test-door.py" "$dir/door" "$door" & dpid=$!
for _ in $(seq 1 40); do [ -e "$dir/door/listening" ] && break; sleep 0.25; done

# root, its runner on: the committed manifest, the paths and ports filled in, a quick round and
# settle, and a bound of one listen (the app's) and no key or connect
sed -e "s|@ROOT_WASM@|$root_wasm|" -e "s|@HOST_NAME@|testhost|" \
  -e "s|/etc/host/manifests|$dir/manifests|" -e "s|/etc/host/root/allowlist|$dir/allowlist|" \
  -e "s|/var/lib/host/|$dir/|g" -e "s|\[::\]:7900|127.0.0.1:$port|g" -e "s|127.0.0.1:7800|127.0.0.1:$door|g" \
  -e "s|\"127.0.0.1:8097\"|\"127.0.0.1:8097\", \"$applisten\"|" -e "s|^autostart=.*|autostart=|" \
  -e "/^manifests=/a node=127.0.0.1:$door\nrunner=$dir/runner\nsettle_s=3\nrunner_poll_ms=300\nrunner_listen=$applisten" \
  "$manifest" > "$dir/root.toml"
printf 'name = "hello"\npackage = "%s"\n' "$child_wasm" > "$dir/manifests/hello.toml"   # the host's
id() { printf %s "$1" | sha256sum | cut -c1-64; }
sha() { sha256sum "$1" | cut -c1-64; }
# an event in node/n/run, served by the door as the node serves it -> its id
ev() { python3 -I -c 'import hashlib, sys, time
kind, body, d = sys.argv[1], sys.argv[2].encode().decode("unicode_escape"), sys.argv[3]
text = f"field 1\nauthor {"0" * 64}\nscope node/n/run\nkind {kind}\ntime {time.time_ns()}\nbody {len(body.encode())}\n{body}"
eid = hashlib.sha256(text.encode()).hexdigest()
open(f"{d}/event-{eid}", "w").write("sig " + "0" * 128 + "\n" + text)
print(eid)' "$1" "$2" "$dir/door"; }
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
code() { ev app.run "app $1\\nsha256 $2\\nwhy merge\\n"; }   # NAME SHA -> a code run's id
grants() { ev app.run "app $1\\nsha256 $2\\nwhy grants\\n\\n$3"; }   # NAME SHA GRANTS -> an admin run's id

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
G1=$(grants app "$A" "init stay\\nlisten $applisten\\nfiles\\nconnections 8")
runs "app app $A $G1 $G1 -" "app hello $A $G1 $G1 -" "ignored $(id x1) the signer may not run app (the node key, run:app or admin)"
up
waitlog "root: runner on: runs from the node at 127.0.0.1:$door every 300 ms"
waitlog "root: runner: started app as [0-9a-f-]+ \(package $A\)"
expect_list " app run:$G1 running package=$A"
waitlog "root: runner: app $A is good"
grep -q "^good app $A $G1$" "$dir/runner/state" || fail "the good build isn't in the state"
grep -q "^listen $applisten$" "$dir/runner/grants/$G1" || fail "the grants aren't kept"
[ -d "$dir/runner/apps/app" ] || fail "the app's directory wasn't made"
echo "ok: a run starts the app on the blob's bytes under a manifest written from its grants, and it settles as good"
waitlog "root: runner: hello is the host's"
grep -q " hello run:" <<<"$(askroot list)" && fail "a run started a name with a host manifest"
echo "ok: a run for a name with a host manifest is refused"
waitlog "root: runner: the node ignored run event $(id x1): the signer may not run app"
echo "ok: the node's ignored runs are logged"

# what it won't take from the node; each leaves the app running on A
nope() { # WHY-REGEX RUNS-LINE
  runs "$2"; waitlog "$1"; expect_list " app run:$G1 running package=$A"
}
nope "run $(id r1) refused: get $(id r1): no such event" "app app $C $(id r1) $G1 -"
echo "ok: a run line no event backs is refused"
R=$(code app "$C"); cp "$dir/door/event-$R" "$dir/door/event-$(id r2)"
nope "run $(id r2) refused: the event the node gave for $(id r2) hashes to another id" "app app $C $(id r2) $G1 -"
echo "ok: an event whose text doesn't hash to its id is refused"
nope "run $R refused: the event names another package" "app app $D $R $G1 -"
echo "ok: a run line naming another package than its event is refused"
G=$(grants app "$C" "init stay\\nkey front-session")
nope "app $C refused: key front-session is outside the host's bound \(runner_keys\)" "app app $C $G $G -"
echo "ok: grants naming a key outside the host's bound are refused (front-session)"
G=$(grants app "$C" "init stay\\nlisten 0.0.0.0:443")
nope "app $C refused: listen 0.0.0.0:443 is outside the host's bound \(runner_listen\)" "app app $C $G $G -"
G=$(grants app "$C" "init stay\\nconnect 127.0.0.1:7802")
nope "app $C refused: connect 127.0.0.1:7802 is outside the host's bound \(runner_connect\)" "app app $C $G $G -"
echo "ok: a listen or a connect outside the host's bound is refused"
G=$(grants app "$C" 'init stay"\n[[handler]]')
nope "app $C refused: an init line isn't printable ASCII" "app app $C $G $G -"
G=$(grants app "$C" "init stay\\nruntime")
nope "app $C refused: a grant the runner doesn't take: runtime" "app app $C $G $G -"
echo "ok: an init line with a quote, and a grant it doesn't take, are refused"
G=$(ev app.run "app other\\nsha256 $C\\nwhy grants\\n\\ninit stay")
nope "app $C refused: the grants event $G isn't an app.run for app" "app app $C $R $G -"
echo "ok: another app's grants are refused"

# a wrong sha: the blob named B holds A's bytes
cp "$dir/a.wasm" "$dir/door/blob-$B"
R=$(code app "$B")
runs "app app $B $R $G1 -"
waitlog "root: runner: app $B refused: the blob $B hashes to $A"
expect_list " app run:$G1 running package=$A"
echo "ok: a wrong sha is refused, and the app runs on"

# B in two parts, each checked, then the whole
head -c 1000 "$dir/b.wasm" > "$dir/b1"; tail -c +1001 "$dir/b.wasm" > "$dir/b2"
P1=$(sha "$dir/b1"); P2=$(sha "$dir/b2"); blob "$dir/b1" "$P1"; blob "$dir/b2" "$P2"; rm "$dir/door/blob-$B"
R=$(ev app.run "app app\\nsha256 $B\\nparts $P1 $P2\\nwhy merge\\n")
runs "app app $B $R $G1 $P1,$P2"
waitlog "root: runner: started app as [0-9a-f-]+ \(package $B\)"
waitlog "root: runner: app $B is good"
expect_list " app run:$G1 running package=$B"
grep -q "^off app $A$" "$dir/runner/state" || fail "the replaced build isn't off"
echo "ok: a package in parts runs, settles, and the build it replaced is off"

# no downgrade
R=$(code app "$A")
runs "app app $A $R $G1 -"
waitlog "root: runner: run $R refused, no downgrade: app ran $A before and moved off it"
expect_list " app run:$G1 running package=$B"
echo "ok: a run naming a replaced build is refused"

# rollback: a build whose start fails
R=$(code app "$BAD")
runs "app app $BAD $R $G1 -"
waitlog "root: runner: rollback app to $B: $BAD its start failed"
expect_list " app run:$G1 running package=$B"
grep -q "^off app $BAD$" "$dir/runner/state" || fail "the bad build isn't off"
R=$(code app "$BAD")
runs "app app $BAD $R $G1 -"
waitlog "root: runner: run $R refused, no downgrade"
echo "ok: a build whose start fails is rolled back, and is never run again"

# rollback: an admin's grants change (same build) that dies within settle
G2=$(grants app "$B" "init later")
runs "app app $B $G2 $G2 -"
waitlog "root: runner: deploy app $B under manifest $G2"
waitlog "root: runner: rollback app to $B: $B died [0-9]+ s after its start \(its manifest\)"
expect_list " app run:$G1 running package=$B"
grep -q "^off app $G2$" "$dir/runner/state" || fail "the grants that died aren't off"
grep -q "^off app $B$" "$dir/runner/state" && fail "the good build was marked off for its grants' death"
echo "ok: a grants change that dies within settle is rolled back to the good build and its grants"

# an admin's grants change that lives, on a new build
G3=$(grants app "$D" "init stay")
runs "app app $D $G3 $G3 -"
waitlog "root: runner: app $D is good"
expect_list " app run:$G3 running package=$D"
echo "ok: a grants change that lives becomes good"

# a stop, then a run
S=$(ev app.stop "app app\\nwhy a person's choice\\n")
runs "stopped app $D $S $G3 -"
waitlog "root: runner: stopped app \([0-9a-f-]+\) by run event $S"
expect_list " app run:$G3 stopped package=$D"
echo "ok: a stop stops it"
R=$(code app "$D")
runs "app app $D $R $G3 -"
waitlog "root: runner: start app $D under manifest $G3 \(restore: its good build\)"
expect_list " app run:$G3 running package=$D"

# a person's stop holds until their start
[[ $(askroot stop app) == ok ]] || fail "a person's stop of app"
R=$(code app "$D")
runs "app app $D $R $G3 -"
waitlog "root: runner: app was stopped by a person: run $R waits for their start app"
expect_list " app run:$G3 stopped package=$D"
[[ $(askroot start app) == "ok runner" ]] || fail "a person's start of app"
waitlog "root: runner: start app $D under manifest $G3"
expect_list " app run:$G3 running package=$D"
echo "ok: a person's stop holds against the node's next run, until their start"

# a restart: the good build from the state directory, no blob fetched
kill "$pid"; wait "$pid" 2>/dev/null || true; pid=
: > "$dir/door/asked"; : > "$dir/log"
up
waitlog "root: runner: start app $D under manifest $G3 \(restore: its good build\)"
expect_list " app run:$G3 running package=$D"
grep -q "^blob" "$dir/door/asked" && fail "a restore fetched a blob: $(cat "$dir/door/asked")"
echo "ok: after a restart the good build starts from the state directory"
echo "runner: all checks passed"
