//! `getLatestBlockhash` fetch + parse. Parsing is pure and host-tested
//! against fixture JSON; the actual call is a thin wasm-only wrapper around
//! [`crate::transport::call`].

use serde_json::{json, Value};

use crate::pubkey::{self, Pubkey};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LatestBlockhash {
    pub blockhash: Pubkey,
    pub last_valid_block_height: u64,
    pub slot: Option<u64>,
}

/// Parse an already-unwrapped `getLatestBlockhash` RPC `result` value:
/// `{ "context": { "slot": .. }, "value": { "blockhash": "...", "lastValidBlockHeight": .. } }`.
pub fn parse_latest_blockhash(result: &Value) -> Result<LatestBlockhash, String> {
    let value = result
        .get("value")
        .ok_or_else(|| "getLatestBlockhash response missing `value`".to_string())?;
    let blockhash_str = value
        .get("blockhash")
        .and_then(Value::as_str)
        .ok_or_else(|| "getLatestBlockhash response missing `value.blockhash`".to_string())?;
    let blockhash = pubkey::parse_pubkey(blockhash_str)?;
    let last_valid_block_height = value
        .get("lastValidBlockHeight")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            "getLatestBlockhash response missing `value.lastValidBlockHeight`".to_string()
        })?;
    let slot = crate::rpc::extract_slot(result);

    Ok(LatestBlockhash {
        blockhash,
        last_valid_block_height,
        slot,
    })
}

/// The JSON-RPC `params` array for `getLatestBlockhash` at `commitment`
/// (e.g. `"finalized"`).
pub fn request_params(commitment: &str) -> Value {
    json!([{ "commitment": commitment }])
}

#[cfg(target_family = "wasm")]
pub fn fetch_latest_blockhash(
    endpoint: &str,
    id: u64,
    commitment: &str,
) -> Result<LatestBlockhash, String> {
    let result = crate::transport::call(
        endpoint,
        id,
        "getLatestBlockhash",
        request_params(commitment),
    )?;
    parse_latest_blockhash(&result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_valid_blockhash_result() {
        let addr = bs58::encode([1u8; 32]).into_string();
        let raw = json!({
            "context": { "slot": 12345 },
            "value": { "blockhash": addr, "lastValidBlockHeight": 999 }
        });
        let parsed = parse_latest_blockhash(&raw).expect("valid result");
        assert_eq!(parsed.blockhash.bytes(), &[1u8; 32]);
        assert_eq!(parsed.last_valid_block_height, 999);
        assert_eq!(parsed.slot, Some(12345));
    }

    #[test]
    fn fails_closed_on_missing_value() {
        let raw = json!({ "context": { "slot": 1 } });
        assert!(parse_latest_blockhash(&raw).is_err());
    }

    #[test]
    fn fails_closed_on_invalid_blockhash_string() {
        let raw = json!({
            "context": { "slot": 1 },
            "value": { "blockhash": "not-base58!!", "lastValidBlockHeight": 1 }
        });
        assert!(parse_latest_blockhash(&raw).is_err());
    }

    #[test]
    fn request_params_carries_commitment() {
        let params = request_params("finalized");
        assert_eq!(params[0]["commitment"], "finalized");
    }
}
