//! Pure JSON-RPC 2.0 request building and response parsing for the Solana
//! RPC API. No wasm dependency: the actual HTTP transport lives in
//! [`crate::transport`]; this module only builds request bodies and parses
//! response bodies, so `cargo test` covers it fully against fixture JSON
//! strings, with no live network involved.

use serde_json::{json, Value};

/// Build a JSON-RPC 2.0 request body for `method` with `params`, tagged with
/// `id` so a caller issuing multiple sequential calls can match each
/// response back to its request even if a server returns them out of order.
pub fn build_request(id: u64, method: &str, params: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    })
}

/// A JSON-RPC-level error (the `error` field of the envelope), distinct from
/// a transport failure or a malformed body.
#[derive(Debug, Clone, PartialEq)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "rpc error {}: {}", self.code, self.message)
    }
}

impl std::error::Error for RpcError {}

/// Parse a raw JSON-RPC response body and return its `result` value.
///
/// Fails closed on every ambiguous case — a malformed body, an `id`
/// mismatch, or a JSON-RPC `error` field all return `Err`. This function
/// never silently substitutes a default or empty result, which matters for a
/// risk-assessment tool: a parse failure must surface as "unknown", never as
/// a false "safe".
pub fn parse_response(raw: &str, expected_id: u64) -> Result<Value, String> {
    let body: Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid JSON-RPC response body: {e}"))?;

    if let Some(err) = body.get("error") {
        let code = err.get("code").and_then(Value::as_i64).unwrap_or(0);
        let message = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown RPC error")
            .to_string();
        return Err(RpcError { code, message }.to_string());
    }

    let id = body.get("id").and_then(Value::as_u64);
    if id != Some(expected_id) {
        return Err(format!(
            "JSON-RPC response id mismatch: expected {expected_id}, got {id:?}"
        ));
    }

    body.get("result")
        .cloned()
        .ok_or_else(|| "JSON-RPC response missing `result`".to_string())
}

/// Extract `result.context.slot` from an already-parsed Solana RPC result
/// value, when present. Two sequential calls that are supposed to observe
/// the same chain state should report the same slot; a caller can use this
/// to detect a torn read across calls and fail closed instead of reporting
/// on inconsistent evidence.
pub fn extract_slot(result: &Value) -> Option<u64> {
    result.get("context")?.get("slot")?.as_u64()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_a_well_formed_request() {
        let req = build_request(7, "getAccountInfo", json!(["Abc", {"encoding": "base64"}]));
        assert_eq!(req["jsonrpc"], "2.0");
        assert_eq!(req["id"], 7);
        assert_eq!(req["method"], "getAccountInfo");
        assert_eq!(req["params"][0], "Abc");
    }

    #[test]
    fn parses_a_successful_response() {
        let raw = r#"{"jsonrpc":"2.0","id":1,"result":{"context":{"slot":42},"value":null}}"#;
        let result = parse_response(raw, 1).expect("should parse");
        assert_eq!(extract_slot(&result), Some(42));
    }

    #[test]
    fn fails_on_id_mismatch() {
        let raw = r#"{"jsonrpc":"2.0","id":2,"result":{}}"#;
        assert!(parse_response(raw, 1).is_err());
    }

    #[test]
    fn fails_on_rpc_error_field() {
        let raw = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"invalid params"}}"#;
        let err = parse_response(raw, 1).unwrap_err();
        assert!(err.contains("invalid params"));
    }

    #[test]
    fn fails_on_missing_result() {
        let raw = r#"{"jsonrpc":"2.0","id":1}"#;
        assert!(parse_response(raw, 1).is_err());
    }

    #[test]
    fn fails_on_malformed_body() {
        assert!(parse_response("not json", 1).is_err());
    }

    #[test]
    fn missing_slot_context_is_none_not_an_error() {
        let raw = r#"{"jsonrpc":"2.0","id":1,"result":{"value":123}}"#;
        let result = parse_response(raw, 1).expect("should parse");
        assert_eq!(extract_slot(&result), None);
    }
}
