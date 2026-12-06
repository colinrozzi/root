#!/usr/bin/env bash
# test.sh THEATER ROOT_WASM CHILD_WASM [PORT [MANIFEST]] — run the root actor under
# plain `theater spawn` and drive its control port: status answers; a child
# (test-child) starts, lists as running and stops; a child that ends by itself
# lists as died; a bad name or a missing manifest is refused; starts and stops
# are logged with their connection. Exits non-zero on the first thing wrong.
set -euo pipefail
theater=$1 root_wasm=$2 child_wasm=$3 port=${4:-7900}
manifest=${5:-$(cd "$(dirname "$0")" && pwd)/manifest.toml}
dir=$(mktemp -d)
pid=
trap '[ -n "$pid" ] && kill "$pid" 2>/dev/null; rm -rf "$dir"' EXIT
fail() { echo "FAIL: $*"; echo "--- theater log:"; cat "$dir/log"; exit 1; }

# The committed manifest, with the wasm, a scratch manifest dir and the port filled in.
mkdir "$dir/manifests"
sed -e "s|@ROOT_WASM@|$root_wasm|" -e "s|/etc/host/manifests|$dir/manifests|" \
  -e "s|127.0.0.1:7900|127.0.0.1:$port|g" "$manifest" > "$dir/root.toml"
# Each child says every grant it gets, as the README asks (a block left out keeps root's).
child() { # child NAME STATE [SKIP]: a manifest; SKIP leaves out its tcp or runtime block
  {
    printf 'name = "%s"\nversion = "0.1.0"\npackage = "%s"\ninitial_state = "%s"\n\n' "$1" "$child_wasm" "$2"
    printf '[[handler]]\ntype = "self"\n\n[[handler]]\ntype = "timer"\n\n'
    [ "${3:-}" = tcp ] || printf '[[handler]]\ntype = "tcp"\nallowed_listen = []\nallowed_connect = []\n\n'
    printf '[[handler]]\ntype = "process"\nallowed_programs = []\n\n'
    printf '[permission_policy.file_system]\ntype = "disallow"\n\n'
    [ "${3:-}" = runtime ] || printf '[permission_policy.runtime]\ntype = "disallow"\n'
  } > "$dir/manifests/$1.toml"
}
child hello stay
child early exit
child late later
child notcp stay tcp
child noruntime stay runtime

"$theater" spawn "$dir/root.toml" > "$dir/log" 2>&1 &
pid=$!
for _ in $(seq 1 60); do
  grep -q "root: listening on 127.0.0.1:$port" "$dir/log" && break
  kill -0 "$pid" 2>/dev/null || fail "theater exited before the root listened"
  sleep 0.5
done
grep -q "root: listening" "$dir/log" || fail "the root never listened"

# ask CMD: send one line, print the answer (an "ok N" from list is followed by N lines).
ask() {
  exec 3<>"/dev/tcp/127.0.0.1/$port"
  printf '%s\n' "$1" >&3
  local first line n
  IFS= read -r -t 15 first <&3 || fail "no answer to '$1'"
  echo "$first"
  if [ "$1" = list ] && [[ $first =~ ^ok\ ([0-9]+)$ ]]; then
    n=${BASH_REMATCH[1]}
    for _ in $(seq 1 "$n"); do IFS= read -r -t 15 line <&3 || fail "short list"; echo "$line"; done
  fi
  exec 3>&-
}
expect() { # expect CMD REGEX
  local got
  got=$(ask "$1")
  [[ $got =~ $2 ]] || fail "'$1' answered '$got', wanted /$2/"
  echo "ok: $1 -> $(head -1 <<<"$got")"
}

expect status '^ok uptime_s=[0-9.]+ load=[0-9.]+,[0-9.]+,[0-9.]+ mem_total_kb=[0-9]+ mem_available_kb=[0-9]+ disk_total_kb=[0-9]+ disk_used_kb=[0-9]+ disk_avail_kb=[0-9]+$'
expect list '^ok 0$'
expect 'start hello' '^ok [0-9a-f-]+$'
expect list $'^ok 1\n[0-9a-f-]+ hello [^ ]+/hello\\.toml running$'
expect 'start hello' '^err hello is already running'
expect 'stop hello' '^ok$'
expect list $'^ok 1\n[0-9a-f-]+ hello [^ ]+ stopped$'
expect 'stop hello' '^err no running child named hello$'
expect 'start early' '^ok [0-9a-f-]+$'
for _ in $(seq 1 20); do ask list | grep -q ' early .* died$' && break; sleep 0.5; done
expect list $'^ok 2\n.* hello .* stopped\n[0-9a-f-]+ early [^ ]+ died$'
grep -q "root: child early .* died" "$dir/log" || fail "a death isn't logged"
# one that ends a second after it started: the monitor reports it
expect 'start late' '^ok [0-9a-f-]+$'
expect list $'^ok 3\n.*\n.*\n[0-9a-f-]+ late [^ ]+ running$'
for _ in $(seq 1 20); do ask list | grep -q ' late .* died$' && break; sleep 0.5; done
expect list $'^ok 3\n.*\n.*\n[0-9a-f-]+ late [^ ]+ died$'
grep -q "root: child late (.*) died$" "$dir/log" || fail "a monitored death isn't logged"
expect 'start ../etc' '^err a name is'
expect 'start Hello' '^err a name is'
expect 'start nothere' '^err no manifest for nothere'
expect 'start notcp' '^err the manifest must say where it may listen'
expect 'start noruntime' '^err the manifest must say its runtime grant'
expect list $'^ok 3\n'   # the refused ones never started
expect 'restart' '^err unknown command'
grep -q "root: start hello .* asked by 127.0.0.1:" "$dir/log" || fail "a start isn't logged with its connection"
grep -q "root: stop hello .* asked by 127.0.0.1:" "$dir/log" || fail "a stop isn't logged with its connection"
echo "root: all checks passed"
