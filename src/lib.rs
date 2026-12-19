//! `root` — a host's root actor (README.md; doc/one-daemon; tickets 0294, 0297, 0298).
//!
//! The only actor with runtime rights. It starts and stops the host's services,
//! each from a manifest in one root-owned directory, records how they end, and
//! reports the machine. It runs no app itself.
//!
//! It has one listener, TLS only (the tcp handler's server_tls, implicit TLS),
//! and every connection authenticates before anything else (v1, 0298):
//!
//! ```text
//! server  root 1 challenge <nonce: 64 hex>
//! client  auth <name> <signature: 128 hex>
//! server  ok <name> <rights>          or  err denied, and it closes
//! ```
//!
//! The signature is the key's ed25519 signature over
//! `root-auth-v1\n<host name>\n<cert sha256: 64 hex>\n<nonce>`: bound to this
//! host and this certificate as well as the fresh nonce, so a signature can't be
//! relayed to another server or replayed (lux). The key is looked up by name in
//! the allowlist, a root-owned file of `NAME PUBKEY-HEX RIGHT...` lines. Before
//! a good `auth`, any other line gets `err protocol` and the connection closes.
//! After it, one command per line, each checked against the key's rights:
//!
//! ```text
//! status        ok uptime_s=.. load=1m,5m,15m mem_total_kb=.. mem_available_kb=.. disk_total_kb=.. disk_used_kb=.. disk_avail_kb=..
//! list          ok <n>, then n lines: <id> <name> <manifest> <state> package=<sha256|manifest>
//!               (state: running, stopped or died; package: the bytes it runs)
//! logs          ok <n>, then root's last n log lines
//! start NAME    ok <id>   starts <manifests>/<NAME>.toml; NAME is [a-z0-9-]{1,32}
//! stop NAME     ok        stops the running child NAME
//! deploy NAME SHA256|manifest [WHY...]
//!               ok <id>   restarts NAME from the same manifest on <packages>/<SHA256>.wasm,
//!                         hashed here, or on the manifest's own package (0354)
//! ```
//!
//! Rights: `read` (status, list, logs), `start:NAME` or `start:*`, `stop:NAME`
//! or `stop:*`, `deploy:NAME` (never `*`), `admin` (all of them). A command a key isn't granted gets
//! `err not allowed`; anything that fails answers `err <why>` on one line.
//!
//! Limits: 10 s from the TLS handshake to a good `auth`, 300 s idle after it,
//! 16 connections, 1 KiB a line, and 5 failed `auth`s a minute from one source
//! address, after which it answers `err limited` and closes. Every connection,
//! its key's name, and each command and its outcome are logged.
//!
//! With `node=` and `runner=` in its initial_state it is also the runner
//! (src/runner.rs, 0364): it runs the node's apps from the run events the node
//! judged, packages fetched as blobs from the node's door.
//!
//! Its own manifest grants exactly what this needs: the runtime `children`
//! capability (spawn, and stop only what it spawned), the filesystem read-only
//! on /proc, the manifest directory, the allowlist and its certificate (not its
//! key), `df` as its one program, and its one listen. A child's grants narrow
//! from these.

#![no_std]
extern crate alloc;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use ed25519_dalek::{Signature, VerifyingKey};
use packr_guest::{export, import, pack_types, Value, ValueType};
use sha2::{Digest, Sha256};

mod runner;

packr_guest::setup_guest!();

// The records and variants below mirror theater:simple's pact files exactly
// (field names and order), so the interface subset hashes match the host.
pack_types! {
    record spawn-spec {
        program: string,
        args: list<string>,
        cwd: option<string>,
        env: list<tuple<string, string>>,
        clear-env: bool,
        pty: option<tuple<u16, u16>>,
        stdin: string,
        stdout: string,
        stderr: string,
    }

    record process-status {
        running: bool,
        exit-code: option<s32>,
        signal: option<s32>,
    }

    record run-output {
        status: process-status,
        stdout: list<u8>,
        stderr: list<u8>,
        truncated: bool,
    }

    record file-metadata {
        size: u64,
        is-dir: bool,
        read-only: bool,
    }

    variant filesystem-error {
        not-found(string),
        permission-denied(string),
        already-exists(string),
        not-a-directory(string),
        is-a-directory(string),
        invalid-path(string),
        io-error(string),
    }

    variant spawn-failure {
        bad-manifest(string),
        wasm-fetch(string),
        handler-registry(string),
        wasm-invalid(string),
        interface-mismatch(string),
        missing-interface(string),
        missing-metadata(string),
        init-failed(string),
        child-panicked(string),
        child-stopped(string),
        timeout(string),
        internal(string),
    }

    variant runtime-error {
        permission-denied(string),
        runtime-unavailable,
        actor-not-found(string),
        invalid-argument(string),
        spawn-failed(spawn-failure),
        internal(string),
    }

    imports {
        theater:simple/self {
            log: func(msg: string),
        }
        theater:simple/tcp {
            listen: func(address: string) -> result<string, string>,
            activate: func(connection-id: string) -> result<_, string>,
            set-active: func(connection-id: string, mode: string) -> result<_, string>,
            peer-address: func(connection-id: string) -> result<string, string>,
            send: func(connection-id: string, data: list<u8>) -> result<u64, string>,
            close: func(connection-id: string) -> result<_, string>,
            connect: func(address: string) -> result<string, string>,
            receive: func(connection-id: string, max-bytes: u32) -> result<list<u8>, string>,
            set-read-timeout: func(timeout-ms: u64) -> result<_, string>,
        }
        theater:simple/filesystem {
            read-file: func(path: string) -> result<list<u8>, filesystem-error>,
            metadata: func(path: string) -> result<file-metadata, filesystem-error>,
            write-file: func(path: string, content: list<u8>) -> result<_, filesystem-error>,
            delete-file: func(path: string) -> result<_, filesystem-error>,
            create-dir: func(path: string) -> result<_, filesystem-error>,
        }
        theater:simple/process {
            run: func(spec: spawn-spec, input: list<u8>, timeout-ms: option<u64>) -> result<run-output, string>,
        }
        theater:simple/runtime {
            spawn: func(manifest: string, init-state: option<value>, wasm-bytes: option<list<u8>>) -> result<string, runtime-error>,
            stop-actor: func(id: string) -> result<_, runtime-error>,
            get-actor-grants: func(id: string) -> result<string, runtime-error>,
        }
        theater:simple/lifecycle {
            monitor: func(subject: string) -> result<_, string>,
        }
        theater:simple/random {
            random-bytes: func(len: u32) -> result<list<u8>, string>,
        }
        theater:simple/timer {
            set-interval: func(name: string, interval-ms: u64) -> result<string, string>,
            now: func() -> u64,
        }
    }
    exports {
        theater:simple/actor.init: func(config: value) -> result<_, string>,
        theater:simple/tcp-client.handle-connection: func(connection-id: string) -> result<_, string>,
        theater:simple/tcp-client.on-data: func(connection-id: string, data: list<u8>) -> result<_, string>,
        theater:simple/tcp-client.on-close: func(connection-id: string, reason: string) -> result<_, string>,
        theater:simple/lifecycle-handlers.handle-actor-event: func(subject: string, event-type: string, data: list<u8>) -> result<_, string>,
        theater:simple/timer.handle-tick: func(name: string) -> result<_, string>,
    }
}

#[import(module = "theater:simple/self", name = "log")]
fn host_log(msg: String);

#[import(module = "theater:simple/tcp", name = "listen")]
fn tcp_listen(address: String) -> Value;

#[import(module = "theater:simple/tcp", name = "activate")]
fn tcp_activate(connection_id: String) -> Value;

#[import(module = "theater:simple/tcp", name = "set-active")]
fn tcp_set_active(connection_id: String, mode: String) -> Value;

#[import(module = "theater:simple/tcp", name = "peer-address")]
fn tcp_peer_address(connection_id: String) -> Value;

#[import(module = "theater:simple/tcp", name = "send")]
fn tcp_send(connection_id: String, data: Vec<u8>) -> Value;

#[import(module = "theater:simple/tcp", name = "close")]
fn tcp_close(connection_id: String) -> Value;

// The runner's (0364): the node's door, a plain connection on loopback, read passively.
#[import(module = "theater:simple/tcp", name = "connect")]
fn tcp_connect(address: String) -> Value;

#[import(module = "theater:simple/tcp", name = "receive")]
fn tcp_receive(connection_id: String, max_bytes: u32) -> Value;

#[import(module = "theater:simple/tcp", name = "set-read-timeout")]
fn tcp_set_read_timeout(timeout_ms: u64) -> Value;

// The runner's state directory (0364); nothing else is written.
#[import(module = "theater:simple/filesystem", name = "write-file")]
fn fs_write_file(path: String, content: Vec<u8>) -> Value;

#[import(module = "theater:simple/filesystem", name = "delete-file")]
fn fs_delete_file(path: String) -> Value;

#[import(module = "theater:simple/filesystem", name = "create-dir")]
fn fs_create_dir(path: String) -> Value;

#[import(module = "theater:simple/filesystem", name = "read-file")]
fn fs_read_file(path: String) -> Value;

#[import(module = "theater:simple/filesystem", name = "metadata")]
fn fs_metadata(path: String) -> Value;

#[import(module = "theater:simple/process", name = "run")]
fn process_run(spec: Value, input: Vec<u8>, timeout_ms: Value) -> Value;

#[import(module = "theater:simple/runtime", name = "spawn")]
fn runtime_spawn(manifest: String, init_state: Option<Value>, wasm_bytes: Option<Vec<u8>>) -> Value;

#[import(module = "theater:simple/runtime", name = "stop-actor")]
fn runtime_stop_actor(id: String) -> Value;

#[import(module = "theater:simple/runtime", name = "get-actor-grants")]
fn runtime_get_actor_grants(id: String) -> Value;

#[import(module = "theater:simple/lifecycle", name = "monitor")]
fn lifecycle_monitor(subject: String) -> Value;

#[import(module = "theater:simple/random", name = "random-bytes")]
fn random_bytes(len: u32) -> Value;

#[import(module = "theater:simple/timer", name = "set-interval")]
fn timer_set_interval(name: String, interval_ms: u64) -> Value;

#[import(module = "theater:simple/timer", name = "now")]
fn timer_now() -> u64;

// ── settings ─────────────────────────────────────────────────────────────────

/// Read from the manifest's `initial_state`, one `key=value` per line.
struct Settings {
    listen: String,
    /// The host's name, as a client names it: signed, so a signature for one
    /// host is worthless on another.
    host: String,
    manifests: String,
    allowlist: String,
    /// The TLS certificate the tcp handler serves (the same path as its
    /// server_tls cert): its sha256 is signed too. Root never reads the key.
    cert: String,
    auth_timeout_ms: u64,
    idle_timeout_ms: u64,
    /// Children it starts itself at its own start, by name, each resolved in
    /// the manifest directory exactly as `start NAME` is (so it can start
    /// nothing `start` couldn't). Root keeps its children in memory, so
    /// without this a restart or a deploy leaves them stopped.
    autostart: Vec<String>,
    /// Where `deploy NAME SHA256` reads `<SHA256>.wasm` (the deployer's
    /// directory, 0354). Empty: `deploy` takes only `manifest`.
    packages: String,
    /// The runner (0364, src/runner.rs): the node's door (`node=`) and its
    /// state directory (`runner=`). Both set turn it on; neither, it's off.
    node: String,
    runner_dir: String,
    settle_ms: u64,
    runner_poll_ms: u64,
    /// The runner's bound (lux 467020d8): the listens, connects and keys an
    /// app's grants may name. Each empty unless the host lists them.
    runner_listen: Vec<String>,
    runner_connect: Vec<String>,
    runner_keys: Vec<String>,
}

const MAX_CONNS: usize = 16;
/// A line longer than this closes the connection.
const MAX_LINE: usize = 1024;
/// Failed `auth`s allowed from one source (an IPv4 address, an IPv6 /64) in FAIL_WINDOW_MS.
const MAX_FAILS: u32 = 5;
const FAIL_WINDOW_MS: u64 = 60_000;
/// Sources with failures tracked at once. Each needs a handshake and a
/// failed auth, but distinct addresses are cheap (IPv6), so the list is capped:
/// while it's full every new connection is limited, until the sweep frees it (lux).
const MAX_FAIL_SOURCES: usize = 1024;
/// Ended children kept in `list` (the oldest go first); running ones are never dropped.
const MAX_ENDED: usize = 32;
/// Log lines `logs` can show.
const MAX_LOGS: usize = 200;
const DF_TIMEOUT_MS: u64 = 5_000;
/// The largest package `deploy` reads. Its bytes pass through packr values (a
/// value per byte, in root's memory and theater's), so this bounds that, and
/// root's memory keeps its high-water mark; today's packages are about 2 MiB.
const MAX_PACKAGE: usize = 16 * 1024 * 1024;
const TICK_MS: u64 = 1_000;
const CONTEXT: &str = "root-auth-v1";

// ── state ────────────────────────────────────────────────────────────────────

#[derive(Clone, PartialEq)]
enum Right {
    Read,
    /// `None` is `*`: any child.
    Start(Option<String>),
    Stop(Option<String>),
    /// Always one child: there is no `deploy:*` (0354, lux).
    Deploy(String),
    Admin,
}

struct Key {
    name: String,
    key: VerifyingKey,
    rights: Vec<Right>,
    /// As written in the allowlist, for `ok <name> <rights>`.
    rights_text: String,
}

enum ConnState {
    /// Sent the challenge with this nonce (hex); nothing but `auth` is taken.
    Challenged { nonce: String },
    /// Authenticated as the key at this index of `keys`.
    Authed { key: usize },
}

struct Conn {
    id: String,
    peer: String,
    buf: Vec<u8>,
    state: ConnState,
    /// When it connected (for the auth deadline) and when it last sent a line
    /// (for the idle one), in the timer's ms.
    since: u64,
    last: u64,
}

struct Child {
    name: String,
    id: String,
    manifest: String,
    /// running, stopped (by a stop here) or died (it ended any other way)
    state: &'static str,
    /// Stopped by a `stop` command, a person's choice: `deploy` on a sha won't
    /// start it again (lux), only `start` or `deploy NAME manifest`.
    stopped_by_command: bool,
    /// The bytes it runs: the sha256 `deploy` checked, or `manifest` (its manifest's own package).
    package: String,
}

struct Root {
    settings: Settings,
    keys: Vec<Key>,
    cert_sha256: String,
    children: Vec<Child>,
    conns: Vec<Conn>,
    /// Failed `auth`s by source address: (address, window start, count).
    fails: Vec<(String, u64, u32)>,
    logs: Vec<String>,
    /// The runner, when initial_state turns it on (0364).
    runner: Option<runner::Runner>,
}

/// The actor's state. A module is single-threaded and an export runs to the
/// end before the next one starts, so a plain `UnsafeCell` behind a static is
/// sound (theater-guest's StateCell does the same).
struct Cell(UnsafeCell<Option<Root>>);
unsafe impl Sync for Cell {}
static STATE: Cell = Cell(UnsafeCell::new(None));

fn root() -> &'static mut Root {
    unsafe { (*STATE.0.get()).as_mut().expect("root: state read before init") }
}

/// A log line, also kept for `logs`.
fn log(msg: String) {
    if let Some(r) = unsafe { (*STATE.0.get()).as_mut() } {
        if r.logs.len() >= MAX_LOGS {
            r.logs.remove(0);
        }
        r.logs.push(msg.clone());
    }
    host_log(msg);
}

// ── values ───────────────────────────────────────────────────────────────────

fn ok_unit() -> Value {
    let unit = Value::Tuple(Vec::new());
    Value::Result {
        ok_type: unit.infer_type(),
        err_type: ValueType::String,
        value: Ok(Box::new(unit)),
    }
}

fn err_value(msg: String) -> Value {
    Value::Result {
        ok_type: Value::Tuple(Vec::new()).infer_type(),
        err_type: ValueType::String,
        value: Err(Box::new(Value::String(msg))),
    }
}

/// An imported `result<T, E>`: its ok value, or its error as text. A result
/// whose error is a variant can arrive as a variant (tag 0 ok, 1 err).
fn res(v: Value) -> Result<Value, String> {
    match v {
        Value::Result { value: Ok(inner), .. } => Ok(*inner),
        Value::Result { value: Err(inner), .. } => Err(describe(&inner)),
        Value::Variant { tag: 0, payload, .. } => Ok(payload.into_iter().next().unwrap_or(Value::Tuple(Vec::new()))),
        Value::Variant { payload, .. } => Err(payload.first().map(describe).unwrap_or_default()),
        other => Err(format!("unexpected answer {}", describe(&other))),
    }
}

/// An error value as one line: a string, or a variant's case and its payload.
fn describe(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Variant { case_name, payload, .. } => match payload.first() {
            Some(p) => format!("{}: {}", case_name, describe(p)),
            None => case_name.clone(),
        },
        _ => String::from("?"),
    }
}

fn bytes(v: &Value) -> Vec<u8> {
    match v {
        Value::List { items, .. } => items.iter().filter_map(|i| if let Value::U8(b) = i { Some(*b) } else { None }).collect(),
        _ => Vec::new(),
    }
}

fn field<'a>(v: &'a Value, name: &str) -> Option<&'a Value> {
    match v {
        Value::Record { fields, .. } => fields.iter().find(|(k, _)| k == name).map(|(_, v)| v),
        _ => None,
    }
}

/// Text without spaces or newlines, so it fits in one `key=value` or `err` line.
fn one_word(s: &str) -> String {
    s.trim().chars().map(|c| if c.is_whitespace() { '_' } else { c }).collect()
}

fn one_line(s: &str) -> String {
    s.trim().chars().map(|c| if c == '\n' || c == '\r' { ' ' } else { c }).collect()
}

fn hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(D[(x >> 4) as usize] as char);
        s.push(D[(x & 15) as usize] as char);
    }
    s
}

/// Lowercase hex of exactly N bytes, or None.
fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let s = s.as_bytes();
    if s.len() != N * 2 {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; N];
    for i in 0..N {
        out[i] = (digit(s[2 * i])? << 4) | digit(s[2 * i + 1])?;
    }
    Some(out)
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    };
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes().filter(|c| !c.is_ascii_whitespace() && *c != b'=') {
        acc = (acc << 6) | val(c)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

// ── init ─────────────────────────────────────────────────────────────────────

#[export(name = "theater:simple/actor.init")]
fn init(config: Value) -> Value {
    match start_up(config) {
        Ok(()) => ok_unit(),
        Err(e) => {
            host_log(format!("root: not starting: {}", e));
            err_value(format!("root: {}", e))
        }
    }
}

/// Settings, the allowlist and the certificate's hash, then the listener. Any
/// of them wrong and root doesn't start: no allowlist, no way in (fail closed).
fn start_up(config: Value) -> Result<(), String> {
    let mut s = Settings {
        listen: String::new(),
        host: String::new(),
        manifests: String::from("/etc/host/manifests"),
        allowlist: String::new(),
        cert: String::new(),
        auth_timeout_ms: 10_000,
        idle_timeout_ms: 300_000,
        autostart: Vec::new(),
        packages: String::new(),
        node: String::new(),
        runner_dir: String::new(),
        settle_ms: 300_000,
        runner_poll_ms: 5_000,
        runner_listen: Vec::new(),
        runner_connect: Vec::new(),
        runner_keys: Vec::new(),
    };
    if let Value::String(text) = &config {
        for line in text.lines() {
            let Some((k, v)) = line.trim().split_once('=') else { continue };
            let v = v.trim().to_string();
            match k.trim() {
                "listen" => s.listen = v,
                "host" => s.host = v,
                "manifests" => s.manifests = v.trim_end_matches('/').to_string(),
                "allowlist" => s.allowlist = v,
                "cert" => s.cert = v,
                "packages" => s.packages = v.trim_end_matches('/').to_string(),
                "node" => s.node = v,
                "runner" => s.runner_dir = v.trim_end_matches('/').to_string(),
                "settle_s" => s.settle_ms = v.parse::<u64>().map_err(|_| String::from("settle_s isn't a number"))? * 1000,
                "runner_poll_ms" => s.runner_poll_ms = v.parse().map_err(|_| String::from("runner_poll_ms isn't a number"))?,
                "runner_listen" | "runner_connect" | "runner_keys" => {
                    // They go into a manifest's TOML strings: plain names and addresses only.
                    let mut items = Vec::new();
                    for x in v.split(',').map(str::trim).filter(|x| !x.is_empty()) {
                        if x.len() > 128 || !x.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-:[]".contains(&b)) {
                            return Err(format!("{}: {:?} isn't a plain address or key name", k.trim(), x));
                        }
                        items.push(x.to_string());
                    }
                    match k.trim() {
                        "runner_listen" => s.runner_listen = items,
                        "runner_connect" => s.runner_connect = items,
                        _ => s.runner_keys = items,
                    }
                }
                "autostart" => {
                    for name in v.split(',').map(str::trim).filter(|n| !n.is_empty()) {
                        if !valid_name(name) {
                            return Err(format!("autostart: {:?} isn't a name ([a-z0-9-]{{1,32}})", name));
                        }
                        s.autostart.push(name.to_string());
                    }
                }
                "auth_timeout_ms" => s.auth_timeout_ms = v.parse().map_err(|_| String::from("auth_timeout_ms isn't a number"))?,
                "idle_timeout_ms" => s.idle_timeout_ms = v.parse().map_err(|_| String::from("idle_timeout_ms isn't a number"))?,
                _ => {}
            }
        }
    }
    for (k, v) in [("listen", &s.listen), ("host", &s.host), ("allowlist", &s.allowlist), ("cert", &s.cert)] {
        if v.is_empty() || v.starts_with('@') {
            return Err(format!("initial_state must set {} (it's {:?})", k, v));
        }
    }
    if s.node.is_empty() != s.runner_dir.is_empty() {
        return Err(String::from("the runner takes both node= and runner= (or neither)"));
    }
    let keys = parse_allowlist(&read_file(&s.allowlist).map_err(|e| format!("allowlist {}: {}", s.allowlist, e))?)?;
    let cert_sha256 = cert_sha256(&read_file(&s.cert).map_err(|e| format!("cert {}: {}", s.cert, e))?)?;
    unsafe {
        *STATE.0.get() = Some(Root {
            settings: s,
            keys,
            cert_sha256,
            children: Vec::new(),
            conns: Vec::new(),
            fails: Vec::new(),
            logs: Vec::new(),
            runner: None,
        });
    }
    let r = root();
    res(tcp_listen(r.settings.listen.clone())).map_err(|e| format!("listen on {}: {}", r.settings.listen, e))?;
    res(timer_set_interval(String::from("sweep"), TICK_MS)).map_err(|e| format!("timer: {}", e))?;
    autostart();
    if !r.settings.node.is_empty() {
        let settings = runner::RunnerSettings {
            node: r.settings.node.clone(),
            dir: r.settings.runner_dir.clone(),
            settle_ms: r.settings.settle_ms,
            poll_ms: r.settings.runner_poll_ms,
            listen: r.settings.runner_listen.clone(),
            connect: r.settings.runner_connect.clone(),
            keys: r.settings.runner_keys.clone(),
        };
        r.runner = Some(runner::start(settings)?);
        // Passive reads are the runner's alone (root's own connections are active).
        res(tcp_set_read_timeout(runner::READ_TIMEOUT_MS)).map_err(|e| format!("read timeout: {}", e))?;
        res(timer_set_interval(String::from("runner"), r.settings.runner_poll_ms)).map_err(|e| format!("timer: {}", e))?;
    }
    let names: Vec<&str> = r.keys.iter().map(|k| k.name.as_str()).collect();
    log(format!(
        "root: listening on {} (TLS) as host {}, cert sha256 {}, keys: {}; manifests from {}",
        r.settings.listen,
        r.settings.host,
        r.cert_sha256,
        if names.is_empty() { String::from("none") } else { names.join(" ") },
        r.settings.manifests
    ));
    Ok(())
}

/// Start the autostart list, once, at root's own start: each logged, a failure
/// reported and left (not retried; `start NAME` can try again).
fn autostart() {
    let names = root().settings.autostart.clone();
    for name in names {
        let answer = start(&name, "autostart");
        if answer.starts_with("ok") {
            log(format!("root: autostart {} -> {}", name, answer));
        } else {
            log(format!("root: autostart {} failed: {}", name, answer));
        }
    }
}

/// `NAME PUBKEY-HEX RIGHT...` per line; blank lines and `#` comments skipped.
/// A line that doesn't parse stops root from starting.
fn parse_allowlist(text: &str) -> Result<Vec<Key>, String> {
    let mut keys: Vec<Key> = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bad = |why: &str| format!("allowlist line {}: {}", n + 1, why);
        let mut words = line.split_whitespace();
        let name = words.next().unwrap_or("");
        if !valid_name(name) {
            return Err(bad("a key's name is [a-z0-9-]{1,32}"));
        }
        if keys.iter().any(|k| k.name == name) {
            return Err(bad("a name appears twice"));
        }
        let key = unhex::<32>(words.next().unwrap_or(""))
            .and_then(|b| VerifyingKey::from_bytes(&b).ok())
            .ok_or_else(|| bad("the public key is 64 lowercase hex, an ed25519 key"))?;
        let mut rights = Vec::new();
        let mut texts = Vec::new();
        for w in words {
            let right = match w {
                "read" => Right::Read,
                "admin" => Right::Admin,
                _ => match w.split_once(':') {
                    Some(("start", "*")) => Right::Start(None),
                    Some(("stop", "*")) => Right::Stop(None),
                    Some(("start", c)) if valid_name(c) => Right::Start(Some(c.to_string())),
                    Some(("stop", c)) if valid_name(c) => Right::Stop(Some(c.to_string())),
                    Some(("deploy", "*")) => return Err(bad("deploy takes one child per right: deploy:NAME, never deploy:*")),
                    Some(("deploy", c)) if valid_name(c) => Right::Deploy(c.to_string()),
                    _ => return Err(bad("a right is read, start:NAME, start:*, stop:NAME, stop:*, deploy:NAME or admin")),
                },
            };
            rights.push(right);
            texts.push(w);
        }
        if rights.is_empty() {
            return Err(bad("a key needs at least one right"));
        }
        keys.push(Key { name: name.to_string(), key, rights, rights_text: texts.join(",") });
    }
    Ok(keys)
}

/// The sha256 of the PEM certificate's DER: what a client pins.
fn cert_sha256(pem: &str) -> Result<String, String> {
    let begin = "-----BEGIN CERTIFICATE-----";
    let start = pem.find(begin).ok_or("no certificate in it")? + begin.len();
    let end = pem[start..].find("-----END CERTIFICATE-----").ok_or("an unfinished certificate")? + start;
    let der = base64_decode(&pem[start..end]).ok_or("bad base64")?;
    Ok(hex(&Sha256::digest(&der)))
}

// ── connections ──────────────────────────────────────────────────────────────

/// A connection, after the tcp handler's TLS handshake (bounded by its own
/// 10 s deadline, in its own task). Over the limit, or from an address that
/// failed too often, it's told so and closed; otherwise it gets a challenge.
#[export(name = "theater:simple/tcp-client.handle-connection")]
fn handle_connection(connection_id: String) -> Value {
    if let Err(e) = res(tcp_activate(connection_id.clone())) {
        return err_value(format!("activate: {}", e));
    }
    let peer = match res(tcp_peer_address(connection_id.clone())) {
        Ok(Value::String(p)) => p,
        _ => String::from("?"),
    };
    let r = root();
    let now = timer_now();
    if r.conns.len() >= MAX_CONNS {
        log(format!("root: connection {} from {} refused: busy", connection_id, peer));
        refuse(&connection_id, "err busy");
        return ok_unit();
    }
    if limited(&source(&peer), now) {
        log(format!("root: connection {} from {} refused: limited", connection_id, peer));
        refuse(&connection_id, "err limited");
        return ok_unit();
    }
    let nonce = match res(random_bytes(32)) {
        Ok(v) if bytes(&v).len() == 32 => hex(&bytes(&v)),
        _ => {
            log(format!("root: connection {} from {} refused: no randomness", connection_id, peer));
            refuse(&connection_id, "err internal");
            return ok_unit();
        }
    };
    if let Err(e) = res(tcp_set_active(connection_id.clone(), String::from("active"))) {
        let _ = tcp_close(connection_id);
        return err_value(format!("set-active: {}", e));
    }
    log(format!("root: connection {} from {}", connection_id, peer));
    reply(&connection_id, &format!("root 1 challenge {}", nonce));
    r.conns.push(Conn { id: connection_id, peer, buf: Vec::new(), state: ConnState::Challenged { nonce }, since: now, last: now });
    ok_unit()
}

#[export(name = "theater:simple/tcp-client.on-data")]
fn on_data(connection_id: String, data: Vec<u8>) -> Value {
    let Some(i) = root().conns.iter().position(|c| c.id == connection_id) else {
        return ok_unit();
    };
    root().conns[i].buf.extend_from_slice(&data);
    loop {
        let conn = &mut root().conns[i];
        let Some(nl) = conn.buf.iter().position(|b| *b == b'\n') else {
            if conn.buf.len() > MAX_LINE {
                drop_conn(i, "err too long", "line too long");
            }
            return ok_unit();
        };
        if nl > MAX_LINE {
            drop_conn(i, "err too long", "line too long");
            return ok_unit();
        }
        let line: Vec<u8> = conn.buf.drain(..=nl).collect();
        let text = String::from_utf8_lossy(&line).trim().to_string();
        conn.last = timer_now();
        if text.is_empty() {
            continue;
        }
        let keep = match conn.state {
            ConnState::Challenged { .. } => authenticate(i, &text),
            ConnState::Authed { key } => {
                let answer = command(&text, key);
                reply(&connection_id, &answer);
                true
            }
        };
        if !keep {
            return ok_unit();
        }
    }
}

#[export(name = "theater:simple/tcp-client.on-close")]
fn on_close(connection_id: String, _reason: String) -> Value {
    root().conns.retain(|c| c.id != connection_id);
    ok_unit()
}

/// The only line taken before auth: `auth NAME SIG`. Anything else, an unknown
/// name or a bad signature closes the connection, the last two counted against
/// its source address. -> whether the connection stays.
fn authenticate(i: usize, line: &str) -> bool {
    let r = root();
    let words: Vec<&str> = line.split_whitespace().collect();
    let ["auth", name, sig] = words.as_slice() else {
        drop_conn(i, "err protocol", "a line before auth");
        return false;
    };
    let ConnState::Challenged { nonce } = &r.conns[i].state else { return false };
    let message = format!("{}\n{}\n{}\n{}", CONTEXT, r.settings.host, r.cert_sha256, nonce);
    let found = r.keys.iter().position(|k| k.name == *name);
    let good = match (found, unhex::<64>(sig)) {
        (Some(k), Some(s)) => r.keys[k].key.verify_strict(message.as_bytes(), &Signature::from_bytes(&s)).is_ok(),
        _ => false,
    };
    let conn = &r.conns[i];
    match (found, good) {
        (Some(k), true) => {
            log(format!("root: connection {} from {} authenticated as {}", conn.id, conn.peer, r.keys[k].name));
            let answer = format!("ok {} {}", r.keys[k].name, r.keys[k].rights_text);
            let id = conn.id.clone();
            r.conns[i].state = ConnState::Authed { key: k };
            reply(&id, &answer);
            true
        }
        _ => {
            let shown = if valid_name(name) { *name } else { "?" };
            fail(source(&conn.peer), timer_now());
            drop_conn(i, "err denied", &format!("denied (name {})", shown));
            false
        }
    }
}

/// Send a last line, close, forget the connection, and log why.
fn drop_conn(i: usize, answer: &str, why: &str) {
    let conn = root().conns.remove(i);
    log(format!("root: connection {} from {} closed: {}", conn.id, conn.peer, why));
    refuse(&conn.id, answer);
}

fn refuse(connection_id: &str, answer: &str) {
    reply(connection_id, answer);
    let _ = tcp_close(connection_id.to_string());
}

fn reply(connection_id: &str, answer: &str) {
    let mut out = answer.as_bytes().to_vec();
    out.push(b'\n');
    let _ = tcp_send(connection_id.to_string(), out);
}

/// Where failed auths are counted for a peer `ip:port` or `[v6]:port`: an IPv4
/// address (an IPv4-mapped one too) by itself, an IPv6 address by its /64, since
/// one host is usually given a whole /64 and could otherwise try from every
/// address in it (lux). Anything unparsable counts as itself.
fn source(peer: &str) -> String {
    let addr = peer.rsplit_once(':').map(|(a, _)| a).unwrap_or(peer);
    match addr.trim_start_matches('[').trim_end_matches(']').parse::<core::net::IpAddr>() {
        Ok(core::net::IpAddr::V4(v4)) => v4.to_string(),
        Ok(core::net::IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => {
                let s = v6.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
            }
        },
        Err(_) => addr.to_string(),
    }
}

fn fail(addr: String, now: u64) {
    let fails = &mut root().fails;
    match fails.iter().position(|f| f.0 == addr) {
        Some(i) if now.saturating_sub(fails[i].1) < FAIL_WINDOW_MS => fails[i].2 += 1,
        Some(i) => fails[i] = (addr, now, 1),
        None if fails.len() < MAX_FAIL_SOURCES => fails.push((addr, now, 1)),
        None => {}
    }
}

fn limited(addr: &str, now: u64) -> bool {
    let fails = &root().fails;
    fails.len() >= MAX_FAIL_SOURCES || fails.iter().any(|f| f.0 == addr && now.saturating_sub(f.1) < FAIL_WINDOW_MS && f.2 >= MAX_FAILS)
}

/// Each second: close connections past their auth deadline or idle too long,
/// and forget failure windows that have passed (so the capped list empties).
#[export(name = "theater:simple/timer.handle-tick")]
fn handle_tick(name: String) -> Value {
    if name == "runner" {
        runner::tick();
        return ok_unit();
    }
    let now = timer_now();
    let r = root();
    let mut i = 0;
    while i < r.conns.len() {
        let c = &r.conns[i];
        match c.state {
            ConnState::Challenged { .. } if now.saturating_sub(c.since) > r.settings.auth_timeout_ms => {
                drop_conn(i, "err timeout", "no auth in time")
            }
            ConnState::Authed { .. } if now.saturating_sub(c.last) > r.settings.idle_timeout_ms => drop_conn(i, "err idle", "idle"),
            _ => i += 1,
        }
    }
    r.fails.retain(|f| now.saturating_sub(f.1) < FAIL_WINDOW_MS);
    ok_unit()
}

// ── commands ─────────────────────────────────────────────────────────────────

fn allowed(key: &Key, verb: &str, arg: Option<&str>) -> bool {
    key.rights.iter().any(|r| match (r, verb) {
        (Right::Admin, _) => true,
        (Right::Read, "status" | "list" | "logs" | "grants") => true,
        (Right::Start(None), "start") | (Right::Stop(None), "stop") => true,
        (Right::Start(Some(c)), "start") | (Right::Stop(Some(c)), "stop") | (Right::Deploy(c), "deploy") => arg == Some(c.as_str()),
        _ => false,
    })
}

fn command(line: &str, key: usize) -> String {
    let mut words = line.split_whitespace();
    let verb = words.next().unwrap_or("");
    let args: Vec<&str> = words.collect();
    let k = &root().keys[key];
    let name = k.name.clone();
    let answer = match (verb, args.as_slice()) {
        ("status" | "list" | "logs", []) if !allowed(k, verb, None) => String::from("err not allowed"),
        ("grants", [_]) if !allowed(k, verb, None) => String::from("err not allowed"),
        ("start" | "stop", [child]) if !allowed(k, verb, Some(child)) => String::from("err not allowed"),
        ("deploy", [child, ..]) if !allowed(k, verb, Some(child)) => String::from("err not allowed"),
        ("status", []) => status(),
        ("list", []) => list(),
        ("logs", []) => logs(),
        ("grants", [child]) => grants(child),
        ("start", [child]) => start(child, &name),
        ("stop", [child]) => stop(child, &name),
        ("deploy", [child, source, why @ ..]) => deploy(child, source, &why.join(" "), &name),
        ("status" | "list" | "logs", _) => String::from("err takes no arguments"),
        ("start" | "stop" | "grants", _) => format!("err usage: {} NAME", verb),
        ("deploy", _) => String::from("err usage: deploy NAME SHA256|manifest [WHY...]"),
        _ => String::from("err unknown command (status, list, logs, grants NAME, start NAME, stop NAME, deploy NAME SHA256|manifest)"),
    };
    let shown = match (verb, args.as_slice()) {
        ("status" | "list" | "logs", _) => String::from(verb),
        ("start" | "stop" | "grants", [child]) if valid_name(child) => format!("{} {}", verb, child),
        ("deploy", [child, source, ..]) if valid_name(child) && valid_source(source) => format!("deploy {} {}", child, source),
        _ => String::from("(a bad command)"),
    };
    log(format!("root: {}: {} -> {}", name, shown, answer.lines().next().unwrap_or("")));
    answer
}

fn status() -> String {
    let mut out = String::from("ok");
    match read_proc("uptime") {
        Ok(t) => out.push_str(&format!(" uptime_s={}", t.split_whitespace().next().unwrap_or("?"))),
        Err(e) => out.push_str(&format!(" uptime_error={}", one_word(&e))),
    }
    match read_proc("loadavg") {
        Ok(t) => {
            let l: Vec<&str> = t.split_whitespace().take(3).collect();
            out.push_str(&format!(" load={}", l.join(",")));
        }
        Err(e) => out.push_str(&format!(" load_error={}", one_word(&e))),
    }
    match read_proc("meminfo") {
        Ok(t) => {
            for (key, name) in [("MemTotal:", "mem_total_kb"), ("MemAvailable:", "mem_available_kb")] {
                let kb = t.lines().find_map(|l| l.strip_prefix(key)).and_then(|r| r.split_whitespace().next());
                out.push_str(&format!(" {}={}", name, kb.unwrap_or("?")));
            }
        }
        Err(e) => out.push_str(&format!(" mem_error={}", one_word(&e))),
    }
    match disk() {
        Ok((total, used, avail)) => out.push_str(&format!(" disk_total_kb={} disk_used_kb={} disk_avail_kb={}", total, used, avail)),
        Err(e) => out.push_str(&format!(" disk_error={}", one_word(&e))),
    }
    out
}

fn logs() -> String {
    let r = root();
    let mut out = format!("ok {}", r.logs.len());
    for l in &r.logs {
        out.push('\n');
        out.push_str(&one_line(l));
    }
    out
}

/// A file under /proc.
fn read_proc(name: &str) -> Result<String, String> {
    read_file(&format!("/proc/{}", name))
}

/// An absolute path, read through the filesystem handler. Its sandbox root is
/// / (read-only, and only the paths the manifest allows), and it takes paths
/// relative to that root.
fn read_file(path: &str) -> Result<String, String> {
    let v = res(fs_read_file(String::from(path.trim_start_matches('/'))))?;
    Ok(String::from_utf8_lossy(&bytes(&v)).into_owned())
}

/// `df -kP /`: the root filesystem's total, used and available KiB. /proc has
/// no statvfs, so this is the one program the manifest allows.
fn disk() -> Result<(String, String, String), String> {
    let spec = Value::Record {
        type_name: String::from("spawn-spec"),
        fields: vec![
            (String::from("program"), Value::String(String::from("df"))),
            (
                String::from("args"),
                Value::List { elem_type: ValueType::String, items: vec![Value::String(String::from("-kP")), Value::String(String::from("/"))] },
            ),
            (String::from("cwd"), Value::Option { inner_type: ValueType::String, value: None }),
            (
                String::from("env"),
                Value::List { elem_type: ValueType::Tuple(vec![ValueType::String, ValueType::String]), items: Vec::new() },
            ),
            (String::from("clear-env"), Value::Bool(false)),
            (String::from("pty"), Value::Option { inner_type: ValueType::Tuple(vec![ValueType::U16, ValueType::U16]), value: None }),
            (String::from("stdin"), Value::String(String::from("null"))),
            (String::from("stdout"), Value::String(String::new())),
            (String::from("stderr"), Value::String(String::new())),
        ],
    };
    let timeout = Value::Option { inner_type: ValueType::U64, value: Some(Box::new(Value::U64(DF_TIMEOUT_MS))) };
    let out = res(process_run(spec, Vec::new(), timeout))?;
    let stdout = String::from_utf8_lossy(&field(&out, "stdout").map(bytes).unwrap_or_default()).into_owned();
    // POSIX format: a header, then "<fs> <total> <used> <avail> <capacity> <mount>".
    let row: Vec<&str> = stdout.lines().nth(1).unwrap_or("").split_whitespace().collect();
    match row.as_slice() {
        [_, total, used, avail, ..] => Ok((total.to_string(), used.to_string(), avail.to_string())),
        _ => {
            let stderr = String::from_utf8_lossy(&field(&out, "stderr").map(bytes).unwrap_or_default()).into_owned();
            Err(format!("df: {}", one_line(if stderr.trim().is_empty() { "no output" } else { &stderr })))
        }
    }
}

// ── children ─────────────────────────────────────────────────────────────────

fn list() -> String {
    let r = root();
    let mut out = format!("ok {}", r.children.len());
    for c in &r.children {
        out.push_str(&format!("\n{} {} {} {} package={}", c.id, c.name, c.manifest, c.state, c.package));
    }
    out
}

/// What a running child runs with, as theater records it (get-actor-grants, theater #295): its
/// handler types and its effective permissions, one line of JSON. Theater's record, not the
/// manifest, so a check reads what was granted, not what was asked for (0366).
fn grants(name: &str) -> String {
    if !valid_name(name) {
        return String::from("err a name is [a-z0-9-]{1,32}");
    }
    let Some(c) = root().children.iter().find(|c| c.name == name && c.state == "running") else {
        return format!("err no running child named {}", name);
    };
    match res(runtime_get_actor_grants(c.id.clone())) {
        Ok(Value::String(json)) => format!("ok {}", one_line(&json)),
        Ok(v) => format!("err get-actor-grants answered {}", describe(&v)),
        Err(e) => format!("err {}", one_line(&e)),
    }
}

/// A child's or key's name: [a-z0-9-]{1,32}, so it can't name a path, `..` or a dot-file (lux).
fn valid_name(name: &str) -> bool {
    (1..=32).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn start(name: &str, by: &str) -> String {
    if !valid_name(name) {
        return String::from("err a name is [a-z0-9-]{1,32}");
    }
    if let Some(c) = root().children.iter().find(|c| c.name == name && c.state == "running") {
        return format!("err {} is already running as {}", name, c.id);
    }
    if let Some(answer) = runner::person_start(name, by) {
        return answer;
    }
    log(format!("root: start {} ({}/{}.toml) asked by {}", name, root().settings.manifests, name, by));
    launch(name, None)
}

/// `deploy NAME SOURCE [WHY]` (0354): restart NAME from its manifest, as `start`
/// does, on other bytes: `<packages>/<SOURCE>.wasm`, which root reads and hashes
/// itself and spawns as the bytes it hashed (theater's spawn takes them before
/// the manifest's package), so a file changed after the check changes nothing;
/// or, with SOURCE `manifest`, the manifest's own package. The path is built
/// here from a checked sha256, never taken from the request. Only the bytes
/// come from the deployer: the manifest, and so every grant, is the host's.
/// Root keeps no state on disk: a spawn that fails leaves NAME stopped, and
/// putting something back is the caller's next `deploy`. WHY is only logged.
fn deploy(name: &str, source: &str, why: &str, by: &str) -> String {
    if !valid_name(name) {
        return String::from("err a name is [a-z0-9-]{1,32}");
    }
    if !valid_source(source) {
        return String::from("err the package is 64 lowercase hex (a sha256) or manifest");
    }
    let why = one_line(why);
    log(format!("root: deploy {} {} asked by {}{}", name, source, by, if why.is_empty() { String::new() } else { format!(" ({})", why) }));
    // A child a person stopped stays stopped until a person starts it: a merge
    // doesn't bring it back (lux). `manifest` is the host's own pin, so it may.
    if source != "manifest" && root().children.iter().any(|c| c.name == name && c.stopped_by_command && c.state == "stopped") {
        log(format!("root: deploy {} refused: stopped by a stop", name));
        return format!("err {} is stopped", name);
    }
    let package = if source == "manifest" {
        None
    } else {
        let dir = &root().settings.packages;
        if dir.is_empty() {
            return String::from("err no packages directory (initial_state packages=): only manifest");
        }
        let path = format!("{}/{}.wasm", dir, source);
        // Its size before its bytes, so a big file there (the deployer and the
        // host user can write the directory) never lands in root's memory (lux).
        let size = match res(fs_metadata(String::from(path.trim_start_matches('/')))) {
            Ok(m) => match field(&m, "size") {
                Some(Value::U64(n)) => *n,
                _ => return String::from("err the package's size is unknown"),
            },
            Err(e) => {
                log(format!("root: deploy {} refused: {}: {}", name, path, e));
                return format!("err no package {}: {}", source, one_line(&e));
            }
        };
        if size > MAX_PACKAGE as u64 {
            log(format!("root: deploy {} refused: {} is {} bytes", name, path, size));
            return format!("err the package is over {} bytes", MAX_PACKAGE);
        }
        let wasm = match res(fs_read_file(String::from(path.trim_start_matches('/')))) {
            Ok(v) => bytes(&v),
            Err(e) => {
                log(format!("root: deploy {} refused: {}: {}", name, path, e));
                return format!("err no package {}: {}", source, one_line(&e));
            }
        };
        if wasm.len() > MAX_PACKAGE {
            log(format!("root: deploy {} refused: {} is {} bytes", name, path, wasm.len()));
            return format!("err the package is over {} bytes", MAX_PACKAGE);
        }
        let got = hex(&Sha256::digest(&wasm));
        if got != source {
            log(format!("root: deploy {} refused: {} hashes to {}", name, path, got));
            return format!("err the package's sha256 is {}, not {}", got, source);
        }
        Some((wasm, got))
    };
    // The manifest is read and checked before anything stops, so a missing or
    // incomplete one leaves the running child as it was.
    let text = match manifest_text(name) {
        Ok(t) => t,
        Err(e) => return e,
    };
    if let Some(c) = root().children.iter().find(|c| c.name == name && c.state == "running") {
        let id = c.id.clone();
        match res(runtime_stop_actor(id.clone())) {
            Ok(_) => {
                if let Some(c) = root().children.iter_mut().find(|c| c.id == id) {
                    c.state = "stopped";
                }
                log(format!("root: stopped {} ({}) for the deploy", name, id));
            }
            Err(e) => {
                log(format!("root: deploy {}: stop {} failed: {}", name, id, e));
                return format!("err stopping {}: {}", id, one_line(&e));
            }
        }
    }
    spawn_child(name, text, package)
}

fn valid_source(s: &str) -> bool {
    s == "manifest" || unhex::<32>(s).is_some()
}

/// `<manifests>/<NAME>.toml`, read and checked (`explicit`), or the `err` to answer.
fn manifest_text(name: &str) -> Result<String, String> {
    let manifest = format!("{}/{}.toml", root().settings.manifests, name);
    let text = match read_file(&manifest) {
        Ok(t) => t,
        Err(e) => {
            log(format!("root: start {} refused: {}", name, e));
            return Err(format!("err no manifest for {}: {}", name, one_line(&e)));
        }
    };
    if let Err(e) = explicit(&text) {
        log(format!("root: start {} refused: {}", name, e));
        return Err(format!("err {}", e));
    }
    Ok(text)
}

fn launch(name: &str, package: Option<(Vec<u8>, String)>) -> String {
    match manifest_text(name) {
        Ok(text) => spawn_child(name, text, package),
        Err(e) => e,
    }
}

/// Spawn NAME from the manifest text already checked, on PACKAGE's bytes if
/// given, monitor it and record it.
fn spawn_child(name: &str, text: String, package: Option<(Vec<u8>, String)>) -> String {
    let manifest = format!("{}/{}.toml", root().settings.manifests, name);
    let (wasm, package) = match package {
        Some((wasm, sha)) => (Some(wasm), sha),
        None => (None, String::from("manifest")),
    };
    // The text it checked is the text that runs: spawned inline, not reread.
    let id = match res(runtime_spawn(format!("inline:{}", text), None, wasm)) {
        Ok(Value::String(id)) => id,
        Ok(_) => return String::from("err spawn answered without an id"),
        Err(e) => {
            log(format!("root: start {} failed: {}", name, e));
            return format!("err {}", one_line(&e));
        }
    };
    // Deaths come to handle-actor-event once it's monitored; one that ended
    // already is recorded as died here.
    let state = match res(lifecycle_monitor(id.clone())) {
        Ok(_) => "running",
        Err(e) => {
            log(format!("root: child {} ({}) died before it was monitored: {}", name, id, e));
            "died"
        }
    };
    log(format!("root: started {} as {} (package {})", name, id, package));
    let r = root();
    r.children.retain(|c| c.name != name);
    r.children.push(Child { name: name.to_string(), id: id.clone(), manifest, state, stopped_by_command: false, package });
    prune();
    format!("ok {}", id)
}

/// A child keeps every grant of root's that its manifest leaves out (theater
/// narrows on spawn from the spawner's set), so a manifest must say what it
/// gets of the two that matter most: a tcp handler with its own
/// `allowed_listen` (else it may listen where root does), and a runtime policy
/// (lux, da6c7207). A line scan, not a TOML parser: the manifests are root's
/// and reviewed, and this only catches an omission.
fn explicit(text: &str) -> Result<(), String> {
    let mut table = String::new();
    let mut in_string = false;
    let (mut runtime, mut tcp_listen) = (false, false);
    let (mut htype, mut hlisten) = (String::new(), false);
    let mut end_handler = |htype: &mut String, hlisten: &mut bool| {
        if htype == "tcp" && *hlisten {
            tcp_listen = true;
        }
        htype.clear();
        *hlisten = false;
    };
    for raw in text.lines() {
        let quotes = raw.matches("\"\"\"").count();
        if in_string {
            in_string = quotes % 2 == 0;
            continue;
        }
        let line = raw.trim();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            if table == "handler" {
                end_handler(&mut htype, &mut hlisten);
            }
            table = line.trim_matches(|c| c == '[' || c == ']').trim().to_string();
            if table == "permission_policy.runtime" {
                runtime = true;
            }
        } else if let Some((key, value)) = line.split_once('=') {
            let (key, value) = (key.trim(), value.trim());
            match table.as_str() {
                "handler" if key == "type" => htype = value.trim_matches('"').to_string(),
                "handler" if key == "allowed_listen" => hlisten = true,
                "permission_policy" if key == "runtime" => runtime = true,
                _ => {}
            }
        }
        if quotes % 2 == 1 {
            in_string = true;
        }
    }
    if table == "handler" {
        end_handler(&mut htype, &mut hlisten);
    }
    match (runtime, tcp_listen) {
        (true, true) => Ok(()),
        (false, _) => Err(String::from("the manifest must say its runtime grant ([permission_policy.runtime])")),
        (_, false) => Err(String::from("the manifest must say where it may listen (a tcp [[handler]] with allowed_listen)")),
    }
}

fn stop(name: &str, by: &str) -> String {
    if !valid_name(name) {
        return String::from("err a name is [a-z0-9-]{1,32}");
    }
    let r = root();
    let Some(i) = r.children.iter().position(|c| c.name == name && c.state == "running") else {
        return format!("err no running child named {}", name);
    };
    let id = r.children[i].id.clone();
    log(format!("root: stop {} ({}) asked by {}", name, id, by));
    match res(runtime_stop_actor(id.clone())) {
        Ok(_) => {
            r.children[i].state = "stopped";
            r.children[i].stopped_by_command = true;
            log(format!("root: stopped {} ({})", name, id));
            runner::person_stopped(name);
            String::from("ok")
        }
        Err(e) => {
            log(format!("root: stop {} ({}) failed: {}", name, id, e));
            format!("err {}", one_line(&e))
        }
    }
}

/// Keep at most MAX_ENDED ended children, dropping the oldest.
fn prune() {
    let r = root();
    while r.children.iter().filter(|c| c.state != "running").count() > MAX_ENDED {
        if let Some(i) = r.children.iter().position(|c| c.state != "running") {
            r.children.remove(i);
        }
    }
}

/// A monitored child ended. A stop from here already marked it stopped; any
/// other end (it completed, panicked or was killed) is a death.
#[export(name = "theater:simple/lifecycle-handlers.handle-actor-event")]
fn handle_actor_event(subject: String, event_type: String, _data: Vec<u8>) -> Value {
    if event_type != "terminated" {
        return ok_unit();
    }
    let mut died = false;
    if let Some(c) = root().children.iter_mut().find(|c| c.id == subject) {
        if c.state == "running" {
            c.state = "died";
            died = true;
            log(format!("root: child {} ({}) died", c.name, c.id));
        }
    }
    if died {
        runner::ended(&subject);
    }
    prune();
    ok_unit()
}
