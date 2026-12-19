//! The runner (NODE.md 6, experiment ticket 0364): root and the deployer merged.
//! It starts and stops the node's apps from signed run events in the node's
//! own scope, which the node judges (field-node's runs.wisp, with its
//! blessings) and serves on its loopback door:
//!
//! ```text
//! runs                 app <name> <sha256> <run-id> <manifest-id> <parts|->   an app to run
//!                      stopped <name> <sha256> <stop-id> <manifest-id> <parts|->
//!                      ignored <id> <why>
//! run-manifest NAME    <manifest-id>\n<manifest>   the app's grants now
//! blob SHA256          the blob's bytes
//! ```
//!
//! Each reply is `ok <len>\n<payload>` or `err <len>\n<why>`. Root asks on a
//! timer (`runner_poll_ms`), one plain connection a round, on loopback only.
//!
//! What it does with them:
//! - **A run it hasn't acted on** (a new line): it fetches the package from
//!   the node, the blob `<sha256>` or its `parts` in order, checks each part
//!   and the whole against their sha256s, keeps it in `<runner>/packages`,
//!   checks the manifest as `start` does (`explicit`), stops the app if it runs
//!   and spawns the manifest's text on the bytes it checked. A child gets only
//!   what root holds: Theater narrows every child from its spawner's set, and a
//!   manifest asking more fails to spawn, which counts as a death.
//! - **Rollback only on death** (as the deployer, colin 113ef86e): a spawn
//!   that fails, or an exit within `settle_s`, puts the last good build and its
//!   manifest back, and the failed sha256 (or, for a grants change that died
//!   on the same build, the manifest's id) is marked off for that app. With no
//!   good build yet the app is left stopped; a rollback that fails holds the
//!   app (nothing more is tried) until root restarts.
//! - **No downgrade:** every build it replaced with a newer one that settled,
//!   and every bad one, is off for that app, and a run naming one is refused,
//!   so a run can only take an app to a build it has never run or to the one
//!   it runs. The way back is its own rollback.
//! - **A stop** (`app.stop`) stops it. A person's `stop NAME` on root's way in
//!   stops it too, until the node's next run for it; to keep it stopped, stop
//!   it in the field.
//! - A name that has a host manifest (`<manifests>/<NAME>.toml`) is the host's,
//!   never the runner's: its runs are refused.
//!
//! State (`<runner>/state`, rewritten whole after each change): `good <name>
//! <sha256> <manifest-id>`, `off <name> <sha256|manifest-id>`. The good
//! build's bytes are in `<runner>/packages/<sha256>.wasm` and its manifest in
//! `<runner>/manifests/<manifest-id>.toml`, so a rollback needs nothing from
//! the node. At root's start every app is gone (Theater ends them with it),
//! and the first round starts them again: the good build at once, a newer run
//! as a new deploy.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

use crate::{
    bytes, explicit, fs_create_dir, fs_delete_file, fs_metadata, fs_read_file, fs_write_file, hex, lifecycle_monitor, log, one_line,
    prune, res, root, runtime_spawn, runtime_stop_actor, tcp_close, tcp_connect, tcp_receive, tcp_send, timer_now, unhex, valid_name,
    Child, Value, MAX_PACKAGE,
};

/// A reply from the node larger than this is refused (a package is at most MAX_PACKAGE, a part at
/// most the node's MAX-BLOB; `runs` and a manifest are far smaller).
const MAX_REPLY: usize = MAX_PACKAGE;
/// The most parts a package may have (field-node's runs.wisp says the same).
const MAX_PARTS: usize = 8;
/// How long one read from the node may block root (it's on loopback).
pub const READ_TIMEOUT_MS: u64 = 10_000;

/// Settings from root's initial_state: `node=` (the node's door) and
/// `runner=` (the state directory) both set turn the runner on.
pub struct RunnerSettings {
    pub node: String,
    pub dir: String,
    pub settle_ms: u64,
    pub poll_ms: u64,
}

/// One line of `runs`: what the node says an app should run now.
#[derive(Clone, PartialEq)]
struct Want {
    name: String,
    sha: String,
    /// The run (or stop) event's id: a new one is a new ask, even of the same build.
    run_id: String,
    manifest_id: String,
    parts: Vec<String>,
    stopped: bool,
}

/// A build it started and is waiting to see live through settle_ms.
struct Pending {
    sha: String,
    manifest_id: String,
    child_id: String,
    since: u64,
}

pub struct App {
    name: String,
    /// The last build that settled, and the manifest it ran under.
    good: Option<(String, String)>,
    /// Builds and manifests it moved off: replaced, or bad.
    off: Vec<String>,
    /// The `runs` line it last acted on (a later identical line is nothing new).
    seen: Option<Want>,
    pending: Option<Pending>,
    held: bool,
}

pub struct Runner {
    pub settings: RunnerSettings,
    pub apps: Vec<App>,
    /// `ignored` and refusal lines already logged, so each is logged once.
    said: Vec<String>,
    /// The node unreachable: logged once until it answers again.
    down: bool,
}

fn runner() -> Option<&'static mut Runner> {
    root().runner.as_mut()
}

/// Log a line once (by its text): the node answers the same `runs` every round.
fn say_once(r: &mut Runner, line: String) {
    if !r.said.contains(&line) {
        if r.said.len() >= 256 {
            r.said.remove(0);
        }
        r.said.push(line.clone());
        log(line);
    }
}

// ── start ────────────────────────────────────────────────────────────────────

/// At root's start: the state directory and the state file. A state file that
/// doesn't parse stops root, as a bad allowlist does: it says what is off.
pub fn start(settings: RunnerSettings) -> Result<Runner, String> {
    for d in ["", "/packages", "/manifests"] {
        let _ = fs_create_dir(rel(&format!("{}{}", settings.dir, d)));
    }
    let mut apps: Vec<App> = Vec::new();
    let text = match res(fs_read_file(rel(&state_path(&settings.dir)))) {
        Ok(v) => String::from_utf8_lossy(&bytes(&v)).into_owned(),
        Err(_) => String::new(),
    };
    for (i, line) in text.lines().enumerate() {
        let w: Vec<&str> = line.split_whitespace().collect();
        let app = |apps: &mut Vec<App>, name: &str| -> usize {
            match apps.iter().position(|a| a.name == name) {
                Some(i) => i,
                None => {
                    apps.push(App { name: name.to_string(), good: None, off: Vec::new(), seen: None, pending: None, held: false });
                    apps.len() - 1
                }
            }
        };
        match w.as_slice() {
            [] => {}
            ["good", name, sha, mid] if valid_name(name) && is_sha(sha) && is_sha(mid) => {
                let i = app(&mut apps, name);
                apps[i].good = Some((sha.to_string(), mid.to_string()));
            }
            ["off", name, sha] if valid_name(name) && is_sha(sha) => {
                let i = app(&mut apps, name);
                apps[i].off.push(sha.to_string());
            }
            _ => return Err(format!("runner state {} line {} doesn't parse", state_path(&settings.dir), i + 1)),
        }
    }
    log(format!(
        "root: runner on: runs from the node at {} every {} ms, state in {}, settle {} s, {} app(s) known",
        settings.node,
        settings.poll_ms,
        settings.dir,
        settings.settle_ms / 1000,
        apps.len()
    ));
    Ok(Runner { settings, apps, said: Vec::new(), down: false })
}

// ── a round ──────────────────────────────────────────────────────────────────

/// One round: settle what has lived long enough, then read `runs` and act on
/// each line that is new. At most one deploy waits to settle at a time.
pub fn tick() {
    let Some(r) = runner() else { return };
    let now = timer_now();
    for i in 0..r.apps.len() {
        let settled = match &r.apps[i].pending {
            Some(p) => now.saturating_sub(p.since) >= r.settings.settle_ms,
            None => false,
        };
        if settled {
            settle(r, i);
        }
    }
    let text = match ask(&r.settings.node, "runs") {
        Ok(t) => {
            if r.down {
                log(format!("root: runner: the node at {} answers again", r.settings.node));
                r.down = false;
            }
            String::from_utf8_lossy(&t).into_owned()
        }
        Err(e) => {
            if !r.down {
                log(format!("root: runner: can't read runs from the node at {}: {}", r.settings.node, one_line(&e)));
                r.down = true;
            }
            return;
        }
    };
    let mut wants = Vec::new();
    for line in text.lines() {
        let w: Vec<&str> = line.split_whitespace().collect();
        match w.as_slice() {
            [kind @ ("app" | "stopped"), name, sha, run_id, mid, parts] => {
                let parts: Vec<String> = if *parts == "-" { Vec::new() } else { parts.split(',').map(String::from).collect() };
                if !valid_name(name) || !is_sha(sha) || !is_sha(run_id) || !is_sha(mid) || parts.len() > MAX_PARTS || !parts.iter().all(|p| is_sha(p)) {
                    say_once(r, format!("root: runner: a runs line that doesn't parse: {}", one_line(line)));
                    continue;
                }
                wants.push(Want {
                    name: name.to_string(),
                    sha: sha.to_string(),
                    run_id: run_id.to_string(),
                    manifest_id: mid.to_string(),
                    parts,
                    stopped: *kind == "stopped",
                });
            }
            ["ignored", id, ..] => say_once(r, format!("root: runner: the node ignored run event {}: {}", id, one_line(&line[8 + id.len()..]))),
            [] => {}
            _ => say_once(r, format!("root: runner: a runs line that doesn't parse: {}", one_line(line))),
        }
    }
    for want in wants {
        act(r, want);
    }
}

fn act(r: &mut Runner, want: Want) {
    let i = match r.apps.iter().position(|a| a.name == want.name) {
        Some(i) => i,
        None => {
            r.apps.push(App { name: want.name.clone(), good: None, off: Vec::new(), seen: None, pending: None, held: false });
            r.apps.len() - 1
        }
    };
    if r.apps[i].seen.as_ref() == Some(&want) {
        return;
    }
    let name = want.name.clone();
    if host_manifest(&name) {
        say_once(r, format!("root: runner: {} is the host's (it has a manifest in {}): its runs are refused", name, root().settings.manifests));
        r.apps[i].seen = Some(want);
        return;
    }
    if r.apps[i].held {
        say_once(r, format!("root: runner: {} is held after a failed rollback: run {} waits for root's restart", name, want.run_id));
        return;
    }
    if want.stopped {
        r.apps[i].seen = Some(want.clone());
        r.apps[i].pending = None;
        if let Some(c) = root().children.iter_mut().find(|c| c.name == name && c.state == "running") {
            let id = c.id.clone();
            match res(runtime_stop_actor(id.clone())) {
                Ok(_) => {
                    c.state = "stopped";
                    log(format!("root: runner: stopped {} ({}) by run event {}", name, id, want.run_id));
                }
                Err(e) => log(format!("root: runner: stop {} ({}) failed: {}", name, id, one_line(&e))),
            }
        }
        return;
    }
    // One deploy settles at a time: a newer run waits for the next round.
    if r.apps.iter().any(|a| a.pending.is_some()) {
        return;
    }
    let running = root().children.iter().find(|c| c.name == name && c.state == "running").map(|c| (c.package.clone(), c.manifest.clone()));
    let good = r.apps[i].good.clone();
    let is_good = good.as_ref() == Some(&(want.sha.clone(), want.manifest_id.clone()));
    let off = |x: &str| r.apps[i].off.iter().any(|o| o == x);
    let refused = if good.as_ref().map(|g| g.0 != want.sha).unwrap_or(true) && off(&want.sha) {
        Some(format!("{} ran {} before and moved off it", name, want.sha))
    } else if good.as_ref().map(|g| g.1 != want.manifest_id).unwrap_or(true) && off(&want.manifest_id) {
        Some(format!("{}'s manifest {} died before", name, want.manifest_id))
    } else {
        None
    };
    r.apps[i].seen = Some(want.clone());
    if let Some(why) = refused {
        log(format!("root: runner: run {} refused, no downgrade: {}", want.run_id, why));
        // Nothing runs (root's start, or the app died since): the good build, if any.
        if running.is_none() {
            if let Some((sha, mid)) = good {
                restore(r, i, &sha, &mid, "restore: the run names a build it moved off");
            }
        }
        return;
    }
    if running.as_ref() == Some(&(want.sha.clone(), manifest_label(&want.manifest_id))) {
        return;
    }
    if is_good {
        restore(r, i, &want.sha, &want.manifest_id, "restore: its good build");
        return;
    }
    let why = format!("run {}", want.run_id);
    let wasm = match package(&r.settings, &want.sha, &want.parts) {
        Ok(w) => w,
        Err(e) => {
            // Nothing was stopped: the app runs on as it was. The next round tries again (the
            // blob may not have arrived yet), saying so once.
            say_once(r, format!("root: runner: {} {} refused: {}", name, want.sha, e));
            r.apps[i].seen = None;
            return;
        }
    };
    let text = match manifest(&r.settings, &name, &want.manifest_id) {
        Ok(t) => t,
        Err(e) => {
            say_once(r, format!("root: runner: {} {} refused: {}", name, want.sha, e));
            r.apps[i].seen = None;
            return;
        }
    };
    log(format!("root: runner: deploy {} {} under manifest {} ({})", name, want.sha, want.manifest_id, why));
    match spawn(&name, text, wasm, &want.sha, &want.manifest_id) {
        Ok(id) => {
            r.apps[i].pending = Some(Pending { sha: want.sha.clone(), manifest_id: want.manifest_id.clone(), child_id: id, since: timer_now() });
        }
        Err(e) => {
            r.apps[i].pending = Some(Pending { sha: want.sha.clone(), manifest_id: want.manifest_id.clone(), child_id: String::new(), since: 0 });
            rollback(r, i, &format!("its start failed: {}", e));
        }
    }
}

/// A pending build lived through settle_ms: it is good, and the build it
/// replaced is off.
fn settle(r: &mut Runner, i: usize) {
    let Some(p) = r.apps[i].pending.take() else { return };
    let app = &mut r.apps[i];
    let alive = root().children.iter().any(|c| c.id == p.child_id && c.state == "running");
    if !alive {
        return;
    }
    let old = app.good.replace((p.sha.clone(), p.manifest_id.clone()));
    if let Some((old_sha, old_mid)) = old {
        if old_sha != p.sha {
            if !app.off.contains(&old_sha) {
                app.off.push(old_sha.clone());
            }
            let _ = fs_delete_file(rel(&package_path(&r.settings.dir, &old_sha)));
        }
        if old_mid != p.manifest_id {
            let _ = fs_delete_file(rel(&manifest_path(&r.settings.dir, &old_mid)));
        }
    }
    log(format!("root: runner: {} {} is good (it ran {} s)", app.name, p.sha, r.settings.settle_ms / 1000));
    save(r);
}

/// The app died within settle_ms, or its start failed: the failed build (or
/// manifest) is off, and the good one runs again.
fn rollback(r: &mut Runner, i: usize, why: &str) {
    let Some(p) = r.apps[i].pending.take() else { return };
    let app = &mut r.apps[i];
    let good = app.good.clone();
    // A build that died is bad; when it is the good build under a new manifest, the manifest is.
    let bad = if good.as_ref().map(|g| g.0 == p.sha).unwrap_or(false) { p.manifest_id.clone() } else { p.sha.clone() };
    if !app.off.contains(&bad) {
        app.off.push(bad.clone());
    }
    if bad == p.sha {
        let _ = fs_delete_file(rel(&package_path(&r.settings.dir, &p.sha)));
    }
    let name = app.name.clone();
    save(r);
    match good {
        Some((sha, mid)) => {
            log(format!("root: runner: rollback {} to {}: {} {} {}, now off", name, sha, p.sha, why, if bad == p.sha { "(its build)" } else { "(its manifest)" }));
            restore(r, i, &sha, &mid, &format!("rollback: {} {}", p.sha, why));
        }
        None => {
            log(format!("root: runner: {} {} {}; no good build to roll back to, so it stays stopped", name, p.sha, why));
        }
    }
}

/// Start the good build from the state directory, needing nothing from the
/// node. A failure holds the app.
fn restore(r: &mut Runner, i: usize, sha: &str, mid: &str, why: &str) {
    let name = r.apps[i].name.clone();
    let result = local_package(&r.settings.dir, sha).and_then(|wasm| {
        let text = read_text(&manifest_path(&r.settings.dir, mid))?;
        explicit(&text)?;
        log(format!("root: runner: start {} {} under manifest {} ({})", name, sha, mid, why));
        spawn(&name, text, wasm, sha, mid)
    });
    if let Err(e) = result {
        r.apps[i].held = true;
        log(format!("root: runner: {} held: its good build {} won't start: {}", name, sha, e));
    }
}

/// A runner child ended. Within settle_ms of its deploy it's a death that rolls
/// back; any other end is recorded as for any child.
pub fn ended(child_id: &str) {
    let Some(r) = runner() else { return };
    let Some(i) = r.apps.iter().position(|a| a.pending.as_ref().map(|p| p.child_id == child_id).unwrap_or(false)) else { return };
    let ms = timer_now().saturating_sub(r.apps[i].pending.as_ref().map(|p| p.since).unwrap_or(0));
    rollback(r, i, &format!("died {} s after its start", ms / 1000));
}

// ── children ─────────────────────────────────────────────────────────────────

fn manifest_label(mid: &str) -> String {
    format!("run:{}", mid)
}

/// Stop NAME if it runs, then spawn TEXT on WASM: monitored, recorded in root's
/// children as `run:<manifest-id>` with package SHA.
fn spawn(name: &str, text: String, wasm: Vec<u8>, sha: &str, mid: &str) -> Result<String, String> {
    if let Some(c) = root().children.iter_mut().find(|c| c.name == name && c.state == "running") {
        let id = c.id.clone();
        res(runtime_stop_actor(id.clone())).map_err(|e| format!("stopping {}: {}", id, one_line(&e)))?;
        c.state = "stopped";
        log(format!("root: runner: stopped {} ({}) for the deploy", name, id));
    }
    let id = match res(runtime_spawn(format!("inline:{}", text), None, Some(wasm))) {
        Ok(Value::String(id)) => id,
        Ok(_) => return Err(String::from("spawn answered without an id")),
        Err(e) => return Err(one_line(&e)),
    };
    let state = match res(lifecycle_monitor(id.clone())) {
        Ok(_) => "running",
        Err(_) => "died",
    };
    log(format!("root: runner: started {} as {} (package {})", name, id, sha));
    let r = root();
    r.children.retain(|c| c.name != name);
    r.children.push(Child {
        name: name.to_string(),
        id: id.clone(),
        manifest: manifest_label(mid),
        state,
        stopped_by_command: false,
        package: sha.to_string(),
    });
    prune();
    if state == "died" {
        return Err(String::from("it ended before it was monitored"));
    }
    Ok(id)
}

fn host_manifest(name: &str) -> bool {
    res(fs_metadata(rel(&format!("{}/{}.toml", root().settings.manifests, name)))).is_ok()
}

// ── packages and manifests ───────────────────────────────────────────────────

/// The package with this sha256: from the state directory if it's there and
/// whole, else from the node (its one blob, or its parts in order, each checked),
/// then kept.
fn package(s: &RunnerSettings, sha: &str, parts: &[String]) -> Result<Vec<u8>, String> {
    if let Ok(w) = local_package(&s.dir, sha) {
        return Ok(w);
    }
    let names: Vec<String> = if parts.is_empty() { alloc::vec![sha.to_string()] } else { parts.to_vec() };
    let mut wasm = Vec::new();
    for part in &names {
        let b = ask(&s.node, &format!("blob {}", part)).map_err(|e| format!("blob {}: {}", part, one_line(&e)))?;
        let got = hex(&Sha256::digest(&b));
        if &got != part {
            return Err(format!("the blob {} hashes to {}", part, got));
        }
        if wasm.len() + b.len() > MAX_PACKAGE {
            return Err(format!("the package is over {} bytes", MAX_PACKAGE));
        }
        wasm.extend_from_slice(&b);
    }
    let got = hex(&Sha256::digest(&wasm));
    if got != sha {
        return Err(format!("the package's sha256 is {}, not {}", got, sha));
    }
    res(fs_write_file(rel(&package_path(&s.dir, sha)), wasm.clone())).map_err(|e| format!("keeping the package: {}", one_line(&e)))?;
    Ok(wasm)
}

/// A kept package, its size checked before its bytes are read and its hash after.
fn local_package(dir: &str, sha: &str) -> Result<Vec<u8>, String> {
    let path = package_path(dir, sha);
    let m = res(fs_metadata(rel(&path)))?;
    match crate::field(&m, "size") {
        Some(Value::U64(n)) if *n as usize <= MAX_PACKAGE => {}
        _ => return Err(format!("{} is too big or unknown", path)),
    }
    let wasm = bytes(&res(fs_read_file(rel(&path)))?);
    let got = hex(&Sha256::digest(&wasm));
    if got != sha {
        return Err(format!("{} hashes to {}", path, got));
    }
    Ok(wasm)
}

/// The app's manifest from the node, if it is still the one `runs` named
/// (else the next round sees the newer run), checked as `start` checks, and kept.
fn manifest(s: &RunnerSettings, name: &str, mid: &str) -> Result<String, String> {
    let b = ask(&s.node, &format!("run-manifest {}", name))?;
    let t = String::from_utf8(b).map_err(|_| String::from("the manifest isn't UTF-8"))?;
    let (id, text) = t.split_once('\n').unwrap_or((t.as_str(), ""));
    if id != mid {
        return Err(format!("the node's manifest is {} now, not {}", id, mid));
    }
    explicit(text)?;
    res(fs_write_file(rel(&manifest_path(&s.dir, mid)), text.as_bytes().to_vec())).map_err(|e| format!("keeping the manifest: {}", one_line(&e)))?;
    Ok(text.to_string())
}

fn read_text(path: &str) -> Result<String, String> {
    let v = res(fs_read_file(rel(path)))?;
    String::from_utf8(bytes(&v)).map_err(|_| format!("{} isn't UTF-8", path))
}

fn save(r: &Runner) {
    let mut out = String::new();
    for a in &r.apps {
        if let Some((sha, mid)) = &a.good {
            out.push_str(&format!("good {} {} {}\n", a.name, sha, mid));
        }
        for o in &a.off {
            out.push_str(&format!("off {} {}\n", a.name, o));
        }
    }
    if let Err(e) = res(fs_write_file(rel(&state_path(&r.settings.dir)), out.into_bytes())) {
        log(format!("root: runner: can't write its state: {}", one_line(&e)));
    }
}

fn state_path(dir: &str) -> String {
    format!("{}/state", dir)
}
fn package_path(dir: &str, sha: &str) -> String {
    format!("{}/packages/{}.wasm", dir, sha)
}
fn manifest_path(dir: &str, mid: &str) -> String {
    format!("{}/manifests/{}.toml", dir, mid)
}
/// The filesystem handler takes paths relative to its root, /.
fn rel(path: &str) -> String {
    String::from(path.trim_start_matches('/'))
}
fn is_sha(s: &str) -> bool {
    unhex::<32>(s).is_some()
}

// ── the node's door ──────────────────────────────────────────────────────────

/// One request to the node's door on a fresh connection -> the reply's
/// payload, or the error. Passive reads, each bounded by READ_TIMEOUT_MS.
fn ask(addr: &str, request: &str) -> Result<Vec<u8>, String> {
    let conn = match res(tcp_connect(addr.to_string()))? {
        Value::String(c) => c,
        _ => return Err(String::from("connect answered without an id")),
    };
    let out = exchange(&conn, request);
    let _ = tcp_close(conn);
    out
}

fn exchange(conn: &str, request: &str) -> Result<Vec<u8>, String> {
    res(tcp_send(conn.to_string(), format!("{}\n", request).into_bytes()))?;
    let mut buf: Vec<u8> = Vec::new();
    let mut want: Option<(bool, usize, usize)> = None; // (ok, header length, payload length)
    loop {
        if want.is_none() {
            if let Some(nl) = buf.iter().position(|b| *b == b'\n') {
                let head = String::from_utf8_lossy(&buf[..nl]).into_owned();
                let mut w = head.split(' ');
                let ok = match w.next() {
                    Some("ok") => true,
                    Some("err") => false,
                    _ => return Err(format!("the node answered {:?}", one_line(&head))),
                };
                let n: usize = w.next().and_then(|n| n.parse().ok()).ok_or_else(|| format!("the node answered {:?}", one_line(&head)))?;
                if n > MAX_REPLY {
                    return Err(format!("the node's answer is {} bytes", n));
                }
                want = Some((ok, nl + 1, n));
            } else if buf.len() > 64 {
                return Err(String::from("the node's answer has no header"));
            }
        }
        if let Some((ok, h, n)) = want {
            if buf.len() >= h + n {
                let payload = buf[h..h + n].to_vec();
                return if ok { Ok(payload) } else { Err(String::from_utf8_lossy(&payload).into_owned()) };
            }
        }
        let chunk = bytes(&res(tcp_receive(conn.to_string(), 65536))?);
        if chunk.is_empty() {
            return Err(String::from("the node closed the connection"));
        }
        buf.extend_from_slice(&chunk);
    }
}
