//! A child for root/test.sh, by its `initial_state`:
//! - `exit`: it shuts itself down in init, so it has ended before the root can
//!   monitor it;
//! - `later`: it shuts itself down on its second timer tick, a second later,
//!   so the root learns of the death from its monitor;
//! - anything else: it stays up until it's stopped.

#![no_std]
extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use packr_guest::{export, import, pack_types, Value, ValueType};

packr_guest::setup_guest!();

pack_types! {
    imports {
        theater:simple/self {
            log: func(msg: string),
            shutdown: func(data: option<list<u8>>) -> result<_, string>,
        }
        theater:simple/timer {
            set-interval: func(name: string, interval-ms: u64) -> result<string, string>,
        }
    }
    exports {
        theater:simple/actor.init: func(config: value) -> result<_, string>,
        theater:simple/timer.handle-tick: func(name: string) -> result<_, string>,
    }
}

#[import(module = "theater:simple/self", name = "log")]
fn log(msg: String);

#[import(module = "theater:simple/self", name = "shutdown")]
fn shutdown(data: Option<Vec<u8>>) -> Value;

#[import(module = "theater:simple/timer", name = "set-interval")]
fn set_interval(name: String, interval_ms: u64) -> Value;

static TICKS: AtomicU32 = AtomicU32::new(0);

fn ok_unit() -> Value {
    let unit = Value::Tuple(Vec::new());
    Value::Result { ok_type: unit.infer_type(), err_type: ValueType::String, value: Ok(Box::new(unit)) }
}

#[export(name = "theater:simple/actor.init")]
fn init(config: Value) -> Value {
    match &config {
        Value::String(s) if s.trim() == "exit" => {
            log(String::from("test-child: init, ending now"));
            let _ = shutdown(None);
        }
        Value::String(s) if s.trim() == "later" => {
            log(String::from("test-child: init, ending in a second"));
            let _ = set_interval(String::from("end"), 1000);
        }
        _ => log(String::from("test-child: init, staying up")),
    }
    ok_unit()
}

/// The first tick comes at once, the second a second later: end then.
#[export(name = "theater:simple/timer.handle-tick")]
fn handle_tick(_name: String) -> Value {
    if TICKS.fetch_add(1, Ordering::Relaxed) + 1 >= 2 {
        log(String::from("test-child: ending"));
        let _ = shutdown(None);
    }
    ok_unit()
}
