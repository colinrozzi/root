#!/usr/bin/env bash
# test.sh THEATER ROOT_WASM CHILD_WASM CLIENT [PORT [MANIFEST]] — run the root actor
# under plain `theater spawn` with a throwaway certificate and allowlist, and
# drive it with the root client (and openssl s_client for what the client won't
# do):
# - the way in: a good key gets in with its rights; an unknown key, a wrong
#   signature, a wrong pin, plain TCP, a line before auth, and a silent client
#   are all refused or closed; failed auths from one address get limited;
# - trust by CA (0325): the client verifies by --ca and the server's name, a
#   wrong name or another CA is refused, the built-in public roots refuse a
#   private CA, and with a pin and a CA either one passes;
# - rights: read can status, list, logs and grants but not start; start:hello and
#   stop:hello can do just that; deploy:hello only deploy hello; admin can do everything;
# - deploy (0354): a child restarted on bytes from the packages directory, which
#   root hashes and spawns itself, or on its manifest's package; a missing file,
#   a hash mismatch, a bad sha, a spawn failure (left stopped) and an incomplete
#   manifest (the running child untouched) are refused; deploy:* in an allowlist
#   stops root from starting;
# - the children (as v0): start, list, stop, deaths, refusals of bad names,
#   missing manifests, and manifests without a tcp or runtime block;
# - the log names each connection's key and each command's outcome.
# Exits non-zero on the first thing wrong. Needs openssl on PATH.
set -euo pipefail
theater=$1 root_wasm=$2 child_wasm=$3 client=$4 port=${5:-7900}
manifest=${6:-$(cd "$(dirname "$0")" && pwd)/manifest.toml}
dir=$(mktemp -d)
pid=
trap '[ -n "$pid" ] && kill "$pid" 2>/dev/null; rm -rf "$dir"' EXIT
fail() { echo "FAIL: $*"; echo "--- theater log:"; cat "$dir/log"; exit 1; }

# A certificate for testhost from a throwaway CA, so the client can trust it by
# pin or by CA (a host's is Let's Encrypt's, or one it makes itself), another CA
# for the refusals, and keys.
mkdir -p "$dir/manifests" "$dir/tls" "$dir/field-node" "$dir/field-peer" "$dir/deployer/packages"
for ca in ca other-ca; do
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=$ca" \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign \
    -keyout "$dir/$ca.key" -out "$dir/$ca.pem" 2>/dev/null
done
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=testhost \
  -keyout "$dir/tls/key.pem" -out "$dir/tls/cert.csr" 2>/dev/null
printf 'subjectAltName=DNS:testhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' > "$dir/tls/ext"
openssl x509 -req -in "$dir/tls/cert.csr" -CA "$dir/ca.pem" -CAkey "$dir/ca.key" -CAcreateserial -days 2 \
  -extfile "$dir/tls/ext" -out "$dir/tls/cert.pem" 2>/dev/null
pin=$("$client" fingerprint "$dir/tls/cert.pem")
[ "$pin" = "$(openssl x509 -in "$dir/tls/cert.pem" -outform DER | sha256sum | cut -d' ' -f1)" ] \
  || { echo "FAIL: root fingerprint disagrees with openssl"; exit 1; }
for k in admin reader operator deployer stranger; do "$client" keygen "$dir/$k.key" > "$dir/$k.pub"; done
cat > "$dir/allowlist" <<EOF
# name public-key rights...
admin $(cat "$dir/admin.pub") admin
reader $(cat "$dir/reader.pub") read
operator $(cat "$dir/operator.pub") start:hello stop:hello
deployer $(cat "$dir/deployer.pub") read deploy:hello
EOF

# The committed manifest, with the paths, the name and the port filled in, and
# a short auth deadline so the timeout check is quick.
sed -e "s|@ROOT_WASM@|$root_wasm|" -e "s|@HOST_NAME@|testhost|" \
  -e "s|/etc/host/manifests|$dir/manifests|" -e "s|/etc/host/root/allowlist|$dir/allowlist|" \
  -e "s|/var/lib/host/|$dir/|g" -e "s|\[::\]:7900|127.0.0.1:$port|g" \
  -e "s|^autostart=.*|autostart=auto,missing|" \
  -e "/^manifests=/a auth_timeout_ms=2000" "$manifest" > "$dir/root.toml"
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
child auto stay
# auto denies podman (theater #294): gone from its running set, which `grants` reads back
printf '\n[[handler]]\ntype = "podman"\ndeny = true\n' >> "$dir/manifests/auto.toml"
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
grep -q "root: listening on 127.0.0.1:$port (TLS) as host testhost, cert sha256 $pin, keys: admin reader operator deployer" "$dir/log" \
  || fail "the root never listened, or doesn't say its pin and keys"
# autostart: each started at root's start, a missing one reported, root up regardless
grep -q "root: autostart auto -> ok " "$dir/log" || fail "autostart didn't start auto"
grep -q "root: autostart missing failed: err no manifest for missing" "$dir/log" || fail "a failed autostart isn't reported"

# askas KEY [CLIENT-FLAGS...] -- CMD...: one command as KEY; prints the answer, never fails
askas() {
  local key=$1; shift
  local flags=()
  while [ "$1" != -- ]; do flags+=("$1"); shift; done; shift
  "$client" --host testhost --connect "127.0.0.1:$port" --pin "$pin" --key "$dir/$key.key" --as "$key" "${flags[@]}" "$@" 2>&1 || true
}
ask() { askas admin -- "$@"; }
expect_as() { # expect_as KEY CMD REGEX
  local got
  got=$(askas "$1" -- $2)
  [[ $got =~ $3 ]] || fail "'$2' as $1 answered '$got', wanted /$3/"
  echo "ok: $2 as $1 -> $(head -1 <<<"$got")"
}
expect() { expect_as admin "$1" "$2"; }

# --- rights
expect status '^ok uptime_s=[0-9.]+ load=[0-9.]+,[0-9.]+,[0-9.]+ mem_total_kb=[0-9]+ mem_available_kb=[0-9]+ disk_total_kb=[0-9]+ disk_used_kb=[0-9]+ disk_avail_kb=[0-9]+$'
expect_as reader status '^ok uptime_s='
expect_as reader list $'^ok 1\n[0-9a-f-]+ auto [^ ]+/auto\\.toml running package=manifest$'
expect_as reader logs $'^ok [0-9]+\n.*root: listening'
expect_as reader 'start hello' '^err not allowed$'
# grants (0366): what theater records for a running child, its handlers and its effective policies
expect_as reader 'grants auto' '^ok \{"handlers":\[[^]]*"tcp"[^]]*\],"permissions":\{.*"file_system":null.*\}\}$'
got=$(askas reader -- grants auto)
grep -q '"podman"' <<<"$got" && fail "grants auto lists the denied podman: $got"
grep -q '"runtime":null' <<<"$got" || fail "grants auto: runtime isn't null: $got"
grep -q '"timer"' <<<"$got" || fail "grants auto: no timer: $got"
expect_as reader 'grants hello' '^err no running child named hello$'
expect_as reader 'grants ../x' '^err a name is'
expect_as reader 'grants' '^err usage: grants NAME$'
expect_as operator 'grants auto' '^err not allowed$'
expect_as operator status '^err not allowed$'
expect_as operator 'start late' '^err not allowed$'
expect_as operator 'start hello' '^ok [0-9a-f-]+$'
expect_as operator 'stop hello' '^ok$'

# --- children, as admin (v0's checks)
expect list $'^ok 2\n.* auto .* running package=manifest\n[0-9a-f-]+ hello [^ ]+/hello\\.toml stopped package=manifest$'
expect 'start hello' '^ok [0-9a-f-]+$'
expect list $'^ok 2\n.* auto .* running package=manifest\n[0-9a-f-]+ hello [^ ]+/hello\\.toml running package=manifest$'
expect 'start hello' '^err hello is already running'
expect 'stop hello' '^ok$'
expect 'stop hello' '^err no running child named hello$'
expect 'start early' '^ok [0-9a-f-]+$'
for _ in $(seq 1 20); do ask list | grep -q ' early .* died package=manifest$' && break; sleep 0.5; done
expect list $'^ok 3\n.* auto .*\n.* hello .* stopped package=manifest\n[0-9a-f-]+ early [^ ]+ died package=manifest$'
grep -q "root: child early .* died" "$dir/log" || fail "a death isn't logged"
# one that ends a second after it started: the monitor reports it
expect 'start late' '^ok [0-9a-f-]+$'
expect list $'^ok 4\n.*\n.*\n.*\n[0-9a-f-]+ late [^ ]+ running package=manifest$'
for _ in $(seq 1 20); do ask list | grep -q ' late .* died package=manifest$' && break; sleep 0.5; done
expect list $'^ok 4\n.*\n.*\n.*\n[0-9a-f-]+ late [^ ]+ died package=manifest$'
grep -q "root: child late (.*) died$" "$dir/log" || fail "a monitored death isn't logged"
expect 'start ../etc' '^err a name is'
expect 'start Hello' '^err a name is'
expect 'start nothere' '^err no manifest for nothere'
expect 'start notcp' '^err the manifest must say where it may listen'
expect 'start noruntime' '^err the manifest must say its runtime grant'
expect list $'^ok 4\n'   # the refused ones never started
expect 'restart' '^err unknown command'
grep -q "root: start hello .* asked by operator$" "$dir/log" || fail "a start isn't logged with its key"
grep -q "root: stop hello .* asked by admin$" "$dir/log" || fail "a stop isn't logged with its key"
grep -q "root: reader: start hello -> err not allowed$" "$dir/log" || fail "a refused command isn't logged"
grep -q "root: connection .* authenticated as reader$" "$dir/log" || fail "an auth isn't logged with its key"

# --- deploy (0354): the bytes from the packages directory, hashed by root
pkgs=$dir/deployer/packages
sha() { sha256sum "$1" | cut -d' ' -f1; }
good=$(sha "$child_wasm"); cp "$child_wasm" "$pkgs/$good.wasm"
bad=$(sha "$root_wasm"); cp "$root_wasm" "$pkgs/$bad.wasm"   # a wasm whose init fails as a child
liar=$(printf 'x' | sha256sum | cut -d' ' -f1); cp "$child_wasm" "$pkgs/$liar.wasm"   # named for other bytes
missing=$(printf 'y' | sha256sum | cut -d' ' -f1)
expect_as deployer "deploy late $good" '^err not allowed$'
expect_as deployer 'start hello' '^err not allowed$'
expect_as operator "deploy hello $good" '^err not allowed$'
# hello was stopped by a stop above: a deploy on a sha leaves it stopped, so start it first
expect_as deployer "deploy hello $good merge 1234abcd" '^err hello is stopped$'
expect 'start hello' '^ok [0-9a-f-]+$'
expect_as deployer "deploy hello $good merge 1234abcd" '^ok [0-9a-f-]+$'
expect list "hello [^ ]+/hello\\.toml running package=$good"
grep -q "root: deploy hello $good asked by deployer (merge 1234abcd)$" "$dir/log" || fail "a deploy isn't logged with its key and why"
first=$(ask list | grep ' hello ' | cut -d' ' -f1)
expect_as deployer "deploy hello $good again" '^ok [0-9a-f-]+$'
second=$(ask list | grep ' hello ' | cut -d' ' -f1)
[ "$first" != "$second" ] || fail "a deploy of a running child didn't restart it"
grep -q "root: stopped hello ($first) for the deploy" "$dir/log" || fail "the replaced child's stop isn't logged"
echo "ok: a deploy of a running child stops it and starts a new one"
expect_as deployer "deploy hello $missing" '^err no package '
expect_as deployer "deploy hello $liar" "^err the package's sha256 is $good, not $liar$"
expect_as deployer 'deploy hello ../../etc/passwd' '^err the package is 64 lowercase hex'
expect_as deployer 'deploy hello' '^err usage: deploy NAME'
expect list "hello [^ ]+ running package=$good"   # the refusals left it running
expect_as deployer 'deploy hello manifest rollback: test' '^ok [0-9a-f-]+$'
expect list "hello [^ ]+ running package=manifest"
expect "deploy notcp $good" '^err the manifest must say where it may listen'
expect_as deployer "deploy hello $bad" '^err '
expect list "hello [^ ]+ stopped package=manifest"   # a failed spawn leaves it stopped
grep -q "root: start hello failed: " "$dir/log" || fail "a failed deploy spawn isn't logged"
echo "ok: a deploy whose spawn fails leaves the child stopped"
expect_as deployer "deploy hello $good" '^ok [0-9a-f-]+$'
# its size is checked before its bytes are read: a file over 16 MiB never lands in root's memory
big=$(printf 'big' | sha256sum | cut -d' ' -f1); truncate -s 17M "$pkgs/$big.wasm"
expect_as deployer "deploy hello $big" '^err the package is over 16777216 bytes$'
expect list "hello [^ ]+ running package=$good"
# a child a person stopped stays stopped: deploy on a sha refuses, manifest (the host's pin) may start it
expect 'stop hello' '^ok$'
expect_as deployer "deploy hello $good" '^err hello is stopped$'
expect list "hello [^ ]+ stopped package=$good"
expect_as deployer 'deploy hello manifest' '^ok [0-9a-f-]+$'
expect_as deployer "deploy hello $good" '^ok [0-9a-f-]+$'

# --- the way in
got=$(askas admin --pin 0000000000000000000000000000000000000000000000000000000000000000 -- status)
[[ $got =~ "doesn't match the pin" ]] || fail "a wrong pin wasn't refused: $got"
echo "ok: a wrong pin -> refused by the client"
# by CA (0325): the name checked, and the signature over the presented certificate
byca() { "$client" --host testhost --connect "127.0.0.1:$port" --key "$dir/reader.key" --as reader "$@" status 2>&1 || true; }
got=$(byca --ca "$dir/ca.pem")
[[ $got =~ ^ok ]] || fail "trust by CA, no pin: $got"
echo "ok: by CA and name, no pin -> in (signed over the presented certificate)"
got=$(byca --ca "$dir/ca.pem" --server-name otherhost)
[[ $got =~ NotValidForName|not\ valid\ for ]] || fail "a wrong server name wasn't refused: $got"
echo "ok: by CA, a wrong name -> refused by the client"
got=$(byca --ca "$dir/other-ca.pem")
[[ $got =~ UnknownIssuer|unknown\ issuer ]] || fail "another CA wasn't refused: $got"
echo "ok: another CA -> refused by the client"
got=$(byca)
[[ $got =~ UnknownIssuer|unknown\ issuer ]] || fail "the public roots accepted a private CA: $got"
echo "ok: no --ca and no --pin -> the public roots, which refuse a private CA"
got=$(byca --ca "$dir/other-ca.pem" --pin "$pin")
[[ $got =~ ^ok ]] || fail "a pin and a CA, the pin passing: $got"
got=$(byca --ca "$dir/ca.pem" --pin 0000000000000000000000000000000000000000000000000000000000000000)
[[ $got =~ ^ok ]] || fail "a pin and a CA, the CA passing: $got"
echo "ok: a pin and a CA -> either one passes (the bridge from a pin to a CA)"

got=$(askas stranger -- status)
[ "$got" = "err denied" ] || fail "an unknown key got '$got'"
echo "ok: an unknown key -> err denied"
got=$("$client" --host testhost --connect "127.0.0.1:$port" --pin "$pin" --key "$dir/stranger.key" --as admin status 2>&1 || true)
[ "$got" = "err denied" ] || fail "a wrong signature for admin got '$got'"
echo "ok: a wrong signature -> err denied"
got=$(echo status | timeout 10 openssl s_client -quiet -connect "127.0.0.1:$port" 2>/dev/null || true)
[[ $got =~ ^root\ 1\ challenge\ [0-9a-f]{64}$'\n'err\ protocol$ ]] || fail "a line before auth got '$got'"
echo "ok: a line before auth -> err protocol, closed"
got=$(sleep 5 | timeout 10 openssl s_client -quiet -connect "127.0.0.1:$port" 2>/dev/null || true)
[[ $got =~ err\ timeout$ ]] || fail "a silent client got '$got'"
echo "ok: no auth in time -> err timeout, closed"
got=$( (exec 3<>"/dev/tcp/127.0.0.1/$port"; printf 'status\n' >&3; timeout 12 cat <&3) 2>/dev/null | tr -d '\0' || true)
[[ $got =~ (root|ok|err) ]] && fail "plain TCP got an answer: '$got'"
echo "ok: plain TCP -> no answer (the handshake fails), closed"
grep -q "root: connection .* closed: denied (name stranger)" "$dir/log" || fail "a denial isn't logged"

# --- the limit: 5 failed auths a minute from one address (2 so far); then even a good key waits
for _ in 1 2 3; do askas stranger -- status >/dev/null; done
got=$(askas admin -- status)
[ "$got" = "err limited" ] || fail "after 5 failed auths a good key got '$got', wanted err limited"
echo "ok: 5 failed auths -> err limited"
grep -q "root: connection .* refused: limited" "$dir/log" || fail "a limited connection isn't logged"

# --- deploy:* in an allowlist: root doesn't start (a second root, on the next port)
port2=$((port + 1))
sed -e "s|$dir/allowlist|$dir/allowlist2|" -e "s|127.0.0.1:$port|127.0.0.1:$port2|g" -e "s|^autostart=.*|autostart=|" \
  "$dir/root.toml" > "$dir/root2.toml"
{ cat "$dir/allowlist"; echo "wild $(cat "$dir/stranger.pub") deploy:*"; } > "$dir/allowlist2"
"$theater" spawn "$dir/root2.toml" > "$dir/log2" 2>&1 &
pid2=$!
for _ in $(seq 1 40); do grep -q "root: not starting" "$dir/log2" && break; sleep 0.5; done
kill "$pid2" 2>/dev/null || true
grep -q "root: not starting: allowlist line [0-9]*: deploy takes one child per right" "$dir/log2" \
  || { cat "$dir/log2"; fail "an allowlist with deploy:* didn't stop root"; }
echo "ok: deploy:* in the allowlist -> root doesn't start"
echo "root: all checks passed"
