//! IDR Source Agent WASM bindings for browser / extension hosts.
//!
//! Browser only: JS futures are not `Send`, so on other targets the crate is empty
//! and `cargo <cmd> --workspace` still works.
#![cfg(target_arch = "wasm32")]

mod engine;
mod host;

pub use engine::WasmEngine;
