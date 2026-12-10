// Copyright (c) 2026 Jurjen Stellingwerff
// SPDX-License-Identifier: LGPL-3.0-or-later
//
// A trusted plugin is still held to bounds: what it answers must lie inside its own memory,
// each call has a fuel budget, and its memory has a ceiling.  Each plugin below is signed with
// a key made in the test, so the gate admits it and only the bounds stand in the way.
//   a buffer of 0xFFFF_FFFF bytes  -> refused before the host allocates for it
//   a call that never returns      -> stopped by its fuel
//   a 128 MiB memory.grow          -> refused by the 64 MiB ceiling, so the plugin answers empty

use ed25519_dalek::{Signer, SigningKey};
use zt_e_host_loader::{plugin_engine, verify_then_load, PluginInstance};

/// A plugin whose `initial_state` body is `state`; every other export answers nothing.
fn plugin(state: &str) -> PluginInstance {
    let text = format!(
        r#"(module
  (memory (export "memory") 1)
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
        .expect("a plugin signed by a trusted key loads");
    PluginInstance::new(&engine, &module).expect("the plugin instantiates")
}

#[test]
fn a_buffer_outside_the_plugins_memory_is_refused() {
    let mut p = plugin("(i64.const 0xFFFFFFFF)");
    let err = p.initial_state().expect_err("4 GiB at 0 is outside a 64 KiB memory");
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
