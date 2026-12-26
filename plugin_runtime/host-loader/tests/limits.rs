// Copyright (c) 2026 Jurjen Stellingwerff
// SPDX-License-Identifier: LGPL-3.0-or-later
//
// A trusted plugin is still held to bounds: what it answers must lie inside its own memory,
// each call has a fuel budget, and its memory has a ceiling.  Each plugin below is signed with
// a key made in the test, so the gate admits it and only the bounds stand in the way.
//   a buffer of 0xFFFF_FFFF bytes  -> refused before the host allocates for it
//   a call that never returns      -> stopped by its fuel
//   a 128 MiB memory.grow          -> refused by the 64 MiB ceiling, so the plugin answers empty
//   a table.grow past its ceiling  -> refused in the same way
//   a second memory or table       -> the plugin does not load
//   blocks filled or copied         -> stopped by the steps of their size, not one step each
//   a loop that only grows memory  -> stopped by its steps
//   a budget the host gives        -> holds for that plugin

use ed25519_dalek::{Signer, SigningKey};
use zt_e_host_loader::{plugin_engine, verify_then_load, PluginInstance, PLUGIN_STEPS_PER_CALL};

/// A plugin whose `initial_state` body is `state` and that declares `more` as well; every
/// other export answers nothing.  Or why it did not load.
fn load(more: &str, state: &str) -> Result<PluginInstance, String> {
    load_with(more, state, PLUGIN_STEPS_PER_CALL)
}

/// [`load`] with the budget `steps` a call.
fn load_with(more: &str, state: &str, steps: u64) -> Result<PluginInstance, String> {
    let text = format!(
        r#"(module
  (memory (export "memory") 1)
  {more}
  (func (export "plugin_alloc") (param i32) (result i32) (i32.const 1024))
  (func (export "plugin_dealloc") (param i32 i32))
  (func (export "initial_state") (result i64) {state})
  (func (export "apply_op") (param i32 i32 i32 i32) (result i64) (i64.const 0))
  (func (export "make_op") (param i32 i32 i32 i32) (result i64) (i64.const 0))
  (func (export "render") (param i32 i32) (result i64) (i64.const 0))
  (func (export "snapshot") (param i32 i32) (result i64) (i64.const 0))
  (func (export "load_snapshot") (param i32 i32) (result i64) (i64.const 0)))"#
    );
    let wasm = wat::parse_str(&text).expect("the plugin's wasm text");
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let sig = key.sign(&wasm).to_bytes();
    let engine = plugin_engine();
    let module = verify_then_load(&engine, &wasm, &sig, &[key.verifying_key().to_bytes()])
        .map_err(|e| e.to_string())?;
    PluginInstance::with_steps(&engine, &module, steps)
}

/// The same for a plugin that loads and declares nothing more.
fn plugin(state: &str) -> PluginInstance {
    load("", state).expect("a plugin signed by a trusted key loads")
}

#[test]
fn a_buffer_outside_the_plugins_memory_is_refused() {
    let mut p = plugin("(i64.const 0xFFFFFFFF)");
    let err = p
        .initial_state()
        .expect_err("4 GiB at 0 is outside a 64 KiB memory");
    assert!(err.contains("outside its 65536-byte memory"), "{err}");
}

#[test]
fn a_call_that_never_returns_is_stopped_by_its_fuel() {
    let mut p = plugin("(loop $l (br $l)) (i64.const 0)");
    let err = p.initial_state().expect_err("the loop runs out of fuel");
    assert!(err.starts_with("initial_state:"), "{err}");
    // The next call gets a fresh budget: the instance is still usable.
    assert_eq!(p.render(&[]), Ok(vec![]));
}

#[test]
fn memory_past_the_ceiling_is_not_granted() {
    // grow 2048 pages (128 MiB): -1 when refused, and the plugin then answers empty; granted,
    // it answers one byte at 0.
    let mut p = plugin(
        "(if (result i64) (i32.eq (memory.grow (i32.const 2048)) (i32.const -1)) \
         (then (i64.const 0)) (else (i64.const 1)))",
    );
    assert_eq!(p.initial_state(), Ok(vec![]));
}

#[test]
fn a_table_past_the_ceiling_is_not_granted() {
    // As the memory above: 16 Mi more elements, twice the ceiling.
    let mut p = load(
        "(table $t 1 funcref)",
        "(if (result i64) (i32.eq (table.grow $t (ref.null func) (i32.const 16777216)) (i32.const -1)) \
         (then (i64.const 0)) (else (i64.const 1)))",
    )
    .expect("a plugin with one small table loads");
    assert_eq!(p.initial_state(), Ok(vec![]));
}

#[test]
fn a_second_memory_or_table_is_refused() {
    let err = load("(memory $second 1)", "(i64.const 0)").err();
    assert!(err.is_some(), "a plugin with two memories loads");
    let err = load("(table $a 1 funcref) (table $b 1 funcref)", "(i64.const 0)").err();
    assert!(err.is_some(), "a plugin with two tables loads");
}

/// Run `body` forty times over in a plugin that declares `more`, with a budget of `steps`: a few
/// hundred instructions, which end by themselves when a block counts as one step.
fn repeated(more: &str, body: &str, steps: u64) -> Result<Vec<u8>, String> {
    let state = format!(
        "(local $i i32) (loop $l {body} \
         (local.set $i (i32.add (local.get $i) (i32.const 1))) \
         (br_if $l (i32.lt_u (local.get $i) (i32.const 40)))) (i64.const 0)"
    );
    load_with(more, &state, steps)
        .expect("a plugin signed by a trusted key loads")
        .initial_state()
}

const BLOCK: u64 = 60_000;

#[test]
fn a_block_filled_or_copied_takes_steps_for_its_size() {
    let table = "(table $t 60000 funcref)";
    let data = format!("(data $d \"{}\")", "x".repeat(BLOCK as usize));
    let blocks = [
        (
            "memory.fill",
            "",
            "(memory.fill (i32.const 0) (i32.const 7) (i32.const 60000))",
        ),
        (
            "memory.copy",
            "",
            "(memory.copy (i32.const 4) (i32.const 0) (i32.const 60000))",
        ),
        (
            "memory.init",
            data.as_str(),
            "(memory.init $d (i32.const 0) (i32.const 0) (i32.const 60000))",
        ),
        (
            "table.fill",
            table,
            "(table.fill $t (i32.const 0) (ref.null func) (i32.const 60000))",
        ),
        (
            "table.copy",
            table,
            "(table.copy $t $t (i32.const 0) (i32.const 1) (i32.const 59999))",
        ),
    ];
    for (what, more, body) in blocks {
        let err = repeated(more, body, 10_000).expect_err(what);
        assert!(err.starts_with("initial_state:"), "{what}: {err}");
        assert_eq!(
            repeated(more, "", 10_000),
            Ok(vec![]),
            "{what}: the loop itself ends"
        );
    }
}

#[test]
fn a_loop_that_only_grows_memory_is_stopped_by_its_steps() {
    // A grow is one instruction whatever its size; the ceiling bounds what it can gain.
    let grow = "(loop $l (drop (memory.grow (i32.const 1))) (br $l)) (i64.const 0)";
    let err = load_with("", grow, 1_000_000)
        .expect("a plugin signed by a trusted key loads")
        .initial_state()
        .expect_err("the loop runs out of steps");
    assert!(err.starts_with("initial_state:"), "{err}");
}

#[test]
fn the_host_sets_the_budget_of_a_plugin() {
    // Two hundred and some instructions: over a budget of 100, inside one of 1000.
    assert!(repeated("", "", 100).is_err(), "100 steps are not enough");
    assert_eq!(repeated("", "", 1_000), Ok(vec![]));
}
