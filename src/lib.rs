//! `root` — the host's root actor (host/README.md; doc/one-daemon; ticket 0294, v0).
//!
//! The only actor with runtime rights. It starts and stops the host's services,
//! each from a manifest in one root-owned directory, records how they end, and
//! reports the machine. It runs no app itself.
//!
//! It answers a line protocol on a loopback control port (127.0.0.1:7900 in
//! its manifest), one command per line:
//!
//! ```text
//! status        ok uptime_s=.. load=1m,5m,15m mem_total_kb=.. mem_available_kb=.. disk_total_kb=.. disk_used_kb=.. disk_avail_kb=..
//! list          ok <n>, then n lines: <id> <name> <manifest> <state>   (state: running, stopped or died)
//! start NAME    ok <id>   starts <manifests>/<NAME>.toml; NAME is [a-z0-9-]{1,32}
//! stop NAME     ok        stops the running child NAME
//! ```
//!
//! Anything that fails answers `err <why>` on one line. There is no signing in
//! v0: the port is loopback only, and the host lets only the admin's uid reach
//! it (an nftables rule, ticket 0295), so the log names the connection a start
//! or stop came from and the host vouches for who is behind it (lux). A start
//! names a child by NAME only, never a path, so it can run only what the
//! root-owned manifest directory holds.
//!
//! Its own manifest grants exactly this: the runtime `children` capability
//! (spawn, and stop only what it spawned), the filesystem read-only at /proc,
//! `df` as its one program, and a listen on the control port. A child's grants
//! narrow from these.

#![no_std]
extern crate alloc;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use packr_guest::{export, import, pack_types, Value, ValueType};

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
        }
        theater:simple/filesystem {
            read-file: func(path: string) -> result<list<u8>, filesystem-error>,
        }
        theater:simple/process {
            run: func(spec: spawn-spec, input: list<u8>, timeout-ms: option<u64>) -> result<run-output, string>,
        }
        theater:simple/runtime {
            spawn: func(manifest: string, init-state: option<value>, wasm-bytes: option<list<u8>>) -> result<string, runtime-error>,
            stop-actor: func(id: string) -> result<_, runtime-error>,
        }
        theater:simple/lifecycle {
            monitor: func(subject: string) -> result<_, string>,
        }
    }
    exports {
        theater:simple/actor.init: func(config: value) -> result<_, string>,
        theater:simple/tcp-client.handle-connection: func(connection-id: string) -> result<_, string>,
        theater:simple/tcp-client.on-data: func(connection-id: string, data: list<u8>) -> result<_, string>,
        theater:simple/tcp-client.on-close: func(connection-id: string, reason: string) -> result<_, string>,
        theater:simple/lifecycle-handlers.handle-actor-event: func(subject: string, event-type: string, data: list<u8>) -> result<_, string>,
    }
}

#[import(module = "theater:simple/self", name = "log")]
fn log(msg: String);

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

#[import(module = "theater:simple/filesystem", name = "read-file")]
fn fs_read_file(path: String) -> Value;

#[import(module = "theater:simple/process", name = "run")]
fn process_run(spec: Value, input: Vec<u8>, timeout_ms: Value) -> Value;

#[import(module = "theater:simple/runtime", name = "spawn")]
fn runtime_spawn(manifest: String, init_state: Option<Value>, wasm_bytes: Option<Vec<u8>>) -> Value;

#[import(module = "theater:simple/runtime", name = "stop-actor")]
fn runtime_stop_actor(id: String) -> Value;

#[import(module = "theater:simple/lifecycle", name = "monitor")]
fn lifecycle_monitor(subject: String) -> Value;

// ── state ────────────────────────────────────────────────────────────────────

/// Settings from the manifest's `initial_state`, one `key=value` per line.
const DEFAULT_LISTEN: &str = "127.0.0.1:7900";
const DEFAULT_MANIFESTS: &str = "/etc/host/manifests";
/// A line longer than this closes the connection.
const MAX_LINE: usize = 4096;
/// Ended children kept in `list` (the oldest go first); running ones are never dropped.
const MAX_ENDED: usize = 32;
const DF_TIMEOUT_MS: u64 = 5_000;

struct Child {
    name: String,
    id: String,
    manifest: String,
    /// running, stopped (by a stop here) or died (it ended any other way)
    state: &'static str,
}

struct Conn {
    id: String,
    peer: String,
    buf: Vec<u8>,
}

struct Root {
    manifests: String,
    children: Vec<Child>,
    conns: Vec<Conn>,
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

// ── init ─────────────────────────────────────────────────────────────────────

#[export(name = "theater:simple/actor.init")]
fn init(config: Value) -> Value {
    let mut listen = String::from(DEFAULT_LISTEN);
    let mut manifests = String::from(DEFAULT_MANIFESTS);
    if let Value::String(s) = &config {
        for line in s.lines() {
            match line.trim().split_once('=') {
                Some(("listen", v)) => listen = v.trim().to_string(),
                Some(("manifests", v)) => manifests = v.trim().trim_end_matches('/').to_string(),
                _ => {}
            }
        }
    }
    unsafe {
        *STATE.0.get() = Some(Root { manifests, children: Vec::new(), conns: Vec::new() });
    }
    match res(tcp_listen(listen.clone())) {
        Ok(_) => {
            log(format!("root: listening on {}, manifests from {}", listen, root().manifests));
            ok_unit()
        }
        Err(e) => err_value(format!("root: listen on {} failed: {}", listen, e)),
    }
}

// ── the control port ─────────────────────────────────────────────────────────

#[export(name = "theater:simple/tcp-client.handle-connection")]
fn handle_connection(connection_id: String) -> Value {
    if let Err(e) = res(tcp_activate(connection_id.clone())) {
        return err_value(format!("activate: {}", e));
    }
    if let Err(e) = res(tcp_set_active(connection_id.clone(), String::from("active"))) {
        let _ = tcp_close(connection_id);
        return err_value(format!("set-active: {}", e));
    }
    let peer = match res(tcp_peer_address(connection_id.clone())) {
        Ok(Value::String(p)) => p,
        _ => String::from("?"),
    };
    root().conns.push(Conn { id: connection_id, peer, buf: Vec::new() });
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
                reply(&connection_id, "err line too long");
                let _ = tcp_close(connection_id.clone());
                root().conns.remove(i);
            }
            return ok_unit();
        };
        let line: Vec<u8> = conn.buf.drain(..=nl).collect();
        let peer = conn.peer.clone();
        let text = String::from_utf8_lossy(&line).trim().to_string();
        if text.is_empty() {
            continue;
        }
        let answer = command(&text, &connection_id, &peer);
        reply(&connection_id, &answer);
    }
}

#[export(name = "theater:simple/tcp-client.on-close")]
fn on_close(connection_id: String, _reason: String) -> Value {
    root().conns.retain(|c| c.id != connection_id);
    ok_unit()
}

fn reply(connection_id: &str, answer: &str) {
    let mut out = answer.as_bytes().to_vec();
    out.push(b'\n');
    let _ = tcp_send(connection_id.to_string(), out);
}

fn command(line: &str, conn: &str, peer: &str) -> String {
    let mut words = line.split_whitespace();
    let verb = words.next().unwrap_or("");
    let args: Vec<&str> = words.collect();
    match (verb, args.as_slice()) {
        ("status", []) => status(),
        ("list", []) => list(),
        ("start", [name]) => start(name, conn, peer),
        ("stop", [name]) => stop(name, conn, peer),
        ("status" | "list", _) => String::from("err takes no arguments"),
        ("start" | "stop", _) => format!("err usage: {} NAME", verb),
        _ => String::from("err unknown command (status, list, start NAME, stop NAME)"),
    }
}

// ── status ───────────────────────────────────────────────────────────────────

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
        out.push_str(&format!("\n{} {} {} {}", c.id, c.name, c.manifest, c.state));
    }
    out
}

/// A child's name: [a-z0-9-]{1,32}, so it can't name a path, `..` or a dot-file (lux).
fn valid_name(name: &str) -> bool {
    (1..=32).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn start(name: &str, conn: &str, peer: &str) -> String {
    if !valid_name(name) {
        return String::from("err a name is [a-z0-9-]{1,32}");
    }
    let r = root();
    if let Some(c) = r.children.iter().find(|c| c.name == name && c.state == "running") {
        return format!("err {} is already running as {}", name, c.id);
    }
    let manifest = format!("{}/{}.toml", r.manifests, name);
    log(format!("root: start {} ({}) asked by {} on connection {}", name, manifest, peer, conn));
    let text = match read_file(&manifest) {
        Ok(t) => t,
        Err(e) => {
            log(format!("root: start {} refused: {}", name, e));
            return format!("err no manifest for {}: {}", name, one_line(&e));
        }
    };
    if let Err(e) = explicit(&text) {
        log(format!("root: start {} refused: {}", name, e));
        return format!("err {}", e);
    }
    // The text it checked is the text that runs: spawned inline, not reread.
    let id = match res(runtime_spawn(format!("inline:{}", text), None, None)) {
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
    log(format!("root: started {} as {}", name, id));
    r.children.retain(|c| c.name != name);
    r.children.push(Child { name: name.to_string(), id: id.clone(), manifest, state });
    prune();
    format!("ok {}", id)
}

/// A child keeps every grant of root's that its manifest leaves out (theater
/// narrows on spawn from the spawner's set), so a manifest must say what it
/// gets of the two that matter most: a tcp handler with its own
/// `allowed_listen` (else it may listen on the control port), and a runtime
/// policy (lux, da6c7207). A line scan, not a TOML parser: the manifests are
/// root's and reviewed, and this only catches an omission.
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

fn stop(name: &str, conn: &str, peer: &str) -> String {
    if !valid_name(name) {
        return String::from("err a name is [a-z0-9-]{1,32}");
    }
    let r = root();
    let Some(i) = r.children.iter().position(|c| c.name == name && c.state == "running") else {
        return format!("err no running child named {}", name);
    };
    let id = r.children[i].id.clone();
    log(format!("root: stop {} ({}) asked by {} on connection {}", name, id, peer, conn));
    match res(runtime_stop_actor(id.clone())) {
        Ok(_) => {
            r.children[i].state = "stopped";
            log(format!("root: stopped {} ({})", name, id));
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
    if let Some(c) = root().children.iter_mut().find(|c| c.id == subject) {
        if c.state == "running" {
            c.state = "died";
            log(format!("root: child {} ({}) died", c.name, c.id));
        }
    }
    prune();
    ok_unit()
}
