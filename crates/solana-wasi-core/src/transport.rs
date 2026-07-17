//! wasm-only `wasi:http` transport for Solana JSON-RPC calls, built on
//! `waki` (blocking `wasi:http`). This is the one piece of this crate that
//! cannot compile or run on the host — every other module is pure and
//! host-testable via `cargo test`; this module is exercised only by the
//! wasm component build (`cargo build --target wasm32-wasip2`).
//!
//! `waki::RequestBuilder` only exposes `connect_timeout` as a built-in
//! deadline; there is no first-byte or whole-response timeout builder
//! method, and `Response::body()` has no size cap. Both are enforced here
//! by hand: [`Response::chunk`] streams bounded reads, and elapsed wall time
//! is checked before every chunk so a slow or hostile endpoint can neither
//! hang the agent loop nor exhaust guest memory with an oversized body.

#![cfg(target_family = "wasm")]

use std::time::{Duration, Instant};

use serde_json::Value;

use crate::rpc::{build_request, parse_response};

/// Time allowed to establish the TCP/TLS connection.
pub const CONNECT_TIMEOUT_SECS: u64 = 5;
/// Wall-clock budget for the entire call: connect + send + read the full
/// response body. Checked between every chunk read, so a connection that
/// connects fine but then stalls mid-response is bounded by this too.
pub const FULL_DEADLINE_SECS: u64 = 15;
/// Hard cap on a streamed RPC response body. Solana RPC responses relevant
/// to these plugins are small JSON documents; anything past this is either a
/// misconfigured endpoint or a hostile one, and must never be buffered in
/// full.
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

const CHUNK_SIZE: u64 = 16 * 1024;

/// Perform one Solana JSON-RPC `method` call against `endpoint` and return
/// the parsed `result` value.
///
/// Builds the request via [`crate::rpc::build_request`], sends it with a
/// bounded connect timeout, streams the response under a combined size cap
/// and wall-clock deadline, then parses it via [`crate::rpc::parse_response`]
/// — the only logic unique to this function is the network I/O itself;
/// request/response shape validation is the shared pure core.
pub fn call(endpoint: &str, id: u64, method: &str, params: Value) -> Result<Value, String> {
    let body = build_request(id, method, params);
    let started = Instant::now();
    let deadline = Duration::from_secs(FULL_DEADLINE_SECS);

    let resp = waki::Client::new()
        .post(endpoint)
        .connect_timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS))
        .json(&body)
        .send()
        .map_err(|e| format!("solana rpc request failed: {e}"))?;

    let status = resp.status_code();
    let raw = read_capped(&resp, started, deadline)?;

    if status != 200 {
        return Err(format!(
            "solana rpc http status {status}: {}",
            String::from_utf8_lossy(&raw)
        ));
    }

    let text = std::str::from_utf8(&raw)
        .map_err(|e| format!("solana rpc response was not valid utf-8: {e}"))?;
    parse_response(text, id)
}

fn read_capped(
    resp: &waki::Response,
    started: Instant,
    deadline: Duration,
) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    loop {
        if started.elapsed() > deadline {
            return Err("solana rpc response deadline exceeded".to_string());
        }
        match resp
            .chunk(CHUNK_SIZE)
            .map_err(|e| format!("solana rpc response read failed: {e}"))?
        {
            None => break,
            Some(bytes) if bytes.is_empty() => break,
            Some(bytes) => {
                buf.extend_from_slice(&bytes);
                if buf.len() > MAX_RESPONSE_BYTES {
                    return Err(format!(
                        "solana rpc response exceeded {MAX_RESPONSE_BYTES} bytes"
                    ));
                }
            }
        }
    }
    Ok(buf)
}
