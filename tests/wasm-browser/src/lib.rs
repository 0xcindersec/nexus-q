//! Browser integration-test harness for `nexusq-wasm`.
//!
//! The tests live in `tests/sealed_browser.rs` and run in a real browser
//! through `wasm-bindgen-test`. This crate is intentionally detached from
//! the root workspace so adding browser tests does not change the binary
//! inputs or provenance of the committed Playground package.
