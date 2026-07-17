//! Pure-Rust substrate for ZeroClaw Solana plugins.
//!
//! `solana-sdk` / `solana-client` do not compile cleanly for `wasm32-wasip2`
//! inside a WIT component (their transitive deps pull in things like
//! `getrandom`, `socket2`, and proc-macro machinery that assume a native
//! target). This crate solves that once: JSON-RPC request/response handling,
//! base58 pubkey validation, raw SPL Token / Token-2022 account decoding,
//! Borsh helpers for Anchor-shaped program accounts, and tool-output
//! shaping, all built from `bs58` + `base64` + `borsh` + `serde_json` with
//! no `solana-*` crate in the dependency graph.
//!
//! Every module here is plain Rust and covered by host `cargo test` — no
//! wasm toolchain, no live network. The one exception is [`transport`],
//! which wraps the blocking `waki` (`wasi:http`) client; it only compiles
//! for `#[cfg(target_family = "wasm")]`, so it is exercised by
//! `cargo build --target wasm32-wasip2`, not by the host test suite. Every
//! consuming plugin's wasm shim calls into it instead of hand-rolling its
//! own HTTP client.

pub mod anchor;
pub mod blockhash;
pub mod mint;
pub mod pubkey;
pub mod rpc;
pub mod shaping;
pub mod token2022;
pub mod transport;
