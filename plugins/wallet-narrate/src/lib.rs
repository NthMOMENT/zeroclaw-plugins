//! A ZeroClaw WIT **tool** plugin: `wallet_narrate`.
//!
//! Given a Solana wallet address, fetches its most recent transactions and
//! narrates them in plain English: "Received 250 USDC from an unlabeled
//! source. Swapped 1 SOL → 190 USDC on Jupiter." T0 custody: read-only,
//! never accepts or handles private keys, signatures, or transactions.
//!
//! The pure parsing/narration logic lives in [`narrate`], with no wasm or
//! network dependency, so it is covered by a host `cargo test` against
//! fixture JSON (`tests/narrate.rs`); this file is the thin
//! `#[cfg(target_family = "wasm")]` component shim that fetches signatures
//! and transactions over `solana_wasi_core::transport` and hands each one
//! to [`narrate::narrate_transaction`].
//!
//! Build:  rustup target add wasm32-wasip2
//!         cargo build --target wasm32-wasip2 --release

pub mod narrate;

#[cfg(target_family = "wasm")]
mod component {
    wit_bindgen::generate!({
        path: "../../wit/v0",
        world: "tool-plugin",
        features: ["plugins-wit-v0"],
    });

    use std::collections::HashMap;

    use serde_json::json;

    use exports::zeroclaw::plugin::plugin_info::Guest as PluginInfo;
    use exports::zeroclaw::plugin::tool::{Guest as Tool, ToolResult};
    use zeroclaw::plugin::logging::{
        log_record, LogLevel, PluginAction, PluginEvent, PluginOutcome,
    };

    use solana_wasi_core::pubkey;
    use solana_wasi_core::transport;

    use crate::narrate::{self, NarrateConfig};

    const PLUGIN_NAME: &str = "wallet-narrate";
    const PLUGIN_VERSION: &str = "0.1.0";
    const TOOL_NAME: &str = "wallet_narrate";
    /// Approximate output budget — see `solana_wasi_core::shaping`.
    const MAX_OUTPUT_TOKENS: usize = 220;

    #[derive(serde::Deserialize)]
    struct ExecuteArgs {
        wallet: String,
        #[serde(rename = "__config", default)]
        config: HashMap<String, String>,
    }

    struct WalletNarrate;

    impl PluginInfo for WalletNarrate {
        fn plugin_name() -> String {
            PLUGIN_NAME.to_string()
        }
        fn plugin_version() -> String {
            PLUGIN_VERSION.to_string()
        }
    }

    impl Tool for WalletNarrate {
        fn name() -> String {
            TOOL_NAME.to_string()
        }

        fn description() -> String {
            "Fetch a Solana wallet's most recent transactions and narrate them in plain \
             English (e.g. \"Received 250 USDC. Swapped 1 SOL -> 190 USDC on Jupiter.\"), \
             derived from on-chain balance changes. Read-only: never accepts, requests, or \
             uses private keys, signatures, or transactions."
                .to_string()
        }

        fn parameters_schema() -> String {
            json!({
                "type": "object",
                "properties": {
                    "wallet": {
                        "type": "string",
                        "description": "Base58 Solana wallet address to narrate recent activity for."
                    }
                },
                "required": ["wallet"]
            })
            .to_string()
        }

        fn execute(args: String) -> Result<ToolResult, String> {
            let parsed: ExecuteArgs = match serde_json::from_str(&args) {
                Ok(a) => a,
                Err(e) => {
                    emit(PluginAction::Fail, "invalid arguments");
                    return Ok(ToolResult {
                        success: false,
                        output: String::new(),
                        error: Some(format!("invalid arguments: {e}")),
                    });
                }
            };

            let cfg = NarrateConfig::from_section(&parsed.config);
            if cfg.rpc_url.trim().is_empty() {
                emit(PluginAction::Fail, "no rpc_url configured");
                return Ok(ToolResult {
                    success: false,
                    output: String::new(),
                    error: Some(
                        "wallet-narrate: no rpc_url configured (set this plugin's `rpc_url` config key)"
                            .to_string(),
                    ),
                });
            }

            let wallet = match pubkey::parse_pubkey(&parsed.wallet) {
                Ok(w) => w,
                Err(e) => {
                    emit(PluginAction::Fail, "invalid wallet address");
                    return Ok(ToolResult {
                        success: false,
                        output: String::new(),
                        error: Some(format!("invalid wallet address: {e}")),
                    });
                }
            };

            let lines = gather_narration(&cfg, wallet.as_str());
            let output = narrate::render_narration(&lines, MAX_OUTPUT_TOKENS);

            emit(PluginAction::Complete, "narrated wallet activity");

            Ok(ToolResult {
                success: true,
                output,
                error: None,
            })
        }
    }

    /// `getSignaturesForAddress` once, then `getTransaction` per signature
    /// (skipping known-failed signatures — no need to fetch full detail for
    /// those). Each transaction fetch is independent: a failure for one
    /// signature doesn't abort the rest, it just narrates that one line as
    /// unavailable.
    fn gather_narration(cfg: &NarrateConfig, wallet: &str) -> Vec<String> {
        let sig_params = json!([wallet, { "limit": cfg.limit }]);
        let signatures =
            match transport::call(&cfg.rpc_url, 1, "getSignaturesForAddress", sig_params) {
                Ok(result) => narrate::parse_signatures_for_address(&result).unwrap_or_default(),
                Err(_) => return Vec::new(),
            };

        let mut lines = Vec::with_capacity(signatures.len());
        for (i, sig) in signatures.iter().take(cfg.limit as usize).enumerate() {
            if sig.failed {
                lines.push("Transaction failed.".to_string());
                continue;
            }
            let tx_params = json!([
                sig.signature,
                { "encoding": "jsonParsed", "maxSupportedTransactionVersion": 0, "commitment": "confirmed" }
            ]);
            // ids 2.. so each call has a distinct id within this execute() invocation.
            match transport::call(&cfg.rpc_url, 2 + i as u64, "getTransaction", tx_params) {
                Ok(result) => lines.push(narrate::narrate_transaction(wallet, &result)),
                Err(_) => lines.push("Transaction details unavailable.".to_string()),
            }
        }
        lines
    }

    /// Log a stable outcome code only — never the wallet address, RPC
    /// endpoint, or any transaction content. The plugin never handles a
    /// key, but it does see the caller's queried wallet and the operator's
    /// RPC URL, and neither belongs in logs.
    fn emit(action: PluginAction, message: &str) {
        let outcome = match action {
            PluginAction::Complete => PluginOutcome::Success,
            _ => PluginOutcome::Failure,
        };
        log_record(
            LogLevel::Info,
            &PluginEvent {
                function_name: "wallet_narrate::tool::execute".to_string(),
                action,
                outcome: Some(outcome),
                duration_ms: None,
                attrs: None,
                message: message.to_string(),
            },
        );
    }

    export!(WalletNarrate);
}
