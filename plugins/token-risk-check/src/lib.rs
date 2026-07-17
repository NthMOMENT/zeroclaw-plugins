//! A ZeroClaw WIT **tool** plugin: `token_risk_check`.
//!
//! Given a Solana mint address, assesses on-chain risk evidence only —
//! mint/freeze authority, holder concentration, Token-2022 extensions
//! (permanent delegate, transfer hook, transfer fee, mint close authority),
//! and Raydium AMM v4 liquidity presence — and returns a red/amber/green
//! verdict with reasons. T0 custody: read-only, never accepts or handles
//! private keys, signatures, or transactions.
//!
//! The pure evidence-parsing and risk-scoring logic lives in [`risk`], with
//! no wasm or network dependency, so it is covered by a host `cargo test`
//! against fixture JSON (`tests/risk.rs`); this file is the thin
//! `#[cfg(target_family = "wasm")]` component shim that fetches the
//! evidence over `solana_wasi_core::transport` and hands it to [`risk::assess`].
//!
//! Build:  rustup target add wasm32-wasip2
//!         cargo build --target wasm32-wasip2 --release

pub mod risk;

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

    use solana_wasi_core::pubkey::{self, Pubkey};
    use solana_wasi_core::shaping::{render_verdict_report, Verdict};
    use solana_wasi_core::transport;

    use crate::risk::{self, Evidence, HolderSource, RiskConfig};

    const PLUGIN_NAME: &str = "token-risk-check";
    const PLUGIN_VERSION: &str = "0.1.0";
    const TOOL_NAME: &str = "token_risk_check";
    /// Approximate output budget — see `solana_wasi_core::shaping`.
    const MAX_OUTPUT_TOKENS: usize = 200;

    #[derive(serde::Deserialize)]
    struct ExecuteArgs {
        mint: String,
        #[serde(rename = "__config", default)]
        config: HashMap<String, String>,
    }

    struct TokenRiskCheck;

    impl PluginInfo for TokenRiskCheck {
        fn plugin_name() -> String {
            PLUGIN_NAME.to_string()
        }
        fn plugin_version() -> String {
            PLUGIN_VERSION.to_string()
        }
    }

    impl Tool for TokenRiskCheck {
        fn name() -> String {
            TOOL_NAME.to_string()
        }

        fn description() -> String {
            "Assess Solana SPL Token / Token-2022 mint risk from on-chain evidence only: mint \
             and freeze authority, holder concentration, Token-2022 extensions (permanent \
             delegate, transfer hook, transfer fee, mint close authority), and Raydium AMM v4 \
             liquidity presence. Returns a red/amber/green verdict with reasons. Read-only: \
             never accepts, requests, or uses private keys, signatures, or transactions."
                .to_string()
        }

        fn parameters_schema() -> String {
            json!({
                "type": "object",
                "properties": {
                    "mint": {
                        "type": "string",
                        "description": "Base58 Solana address of the SPL Token or Token-2022 mint to assess."
                    }
                },
                "required": ["mint"]
            })
            .to_string()
        }

        fn execute(args: String) -> Result<ToolResult, String> {
            let parsed: ExecuteArgs = match serde_json::from_str(&args) {
                Ok(a) => a,
                Err(e) => {
                    emit(PluginAction::Fail, "invalid arguments", None);
                    return Ok(ToolResult {
                        success: false,
                        output: String::new(),
                        error: Some(format!("invalid arguments: {e}")),
                    });
                }
            };

            let cfg = RiskConfig::from_section(&parsed.config);
            if cfg.rpc_url.trim().is_empty() {
                emit(PluginAction::Fail, "no rpc_url configured", None);
                return Ok(ToolResult {
                    success: false,
                    output: String::new(),
                    error: Some(
                        "token-risk-check: no rpc_url configured (set this plugin's `rpc_url` config key)"
                            .to_string(),
                    ),
                });
            }

            let mint = match pubkey::parse_pubkey(&parsed.mint) {
                Ok(m) => m,
                Err(e) => {
                    emit(PluginAction::Fail, "invalid mint address", None);
                    return Ok(ToolResult {
                        success: false,
                        output: String::new(),
                        error: Some(format!("invalid mint address: {e}")),
                    });
                }
            };

            let evidence = gather_evidence(&cfg.rpc_url, &mint);
            let (verdict, reasons) = risk::assess(&evidence);
            let output = render_verdict_report(verdict, &reasons, MAX_OUTPUT_TOKENS);

            emit(PluginAction::Complete, "assessed mint risk", Some(verdict));

            Ok(ToolResult {
                success: true,
                output,
                error: None,
            })
        }
    }

    /// Make the sequential RPC calls (mint account, holder concentration,
    /// Raydium AMM v4 presence on each side of the pair) and assemble
    /// [`Evidence`]. Every call is independently fallible; a failure never
    /// aborts the others, it just leaves that piece of evidence `None` so
    /// [`risk::assess`] can report "unknown" for exactly that gap instead
    /// of failing the whole check.
    fn gather_evidence(rpc_url: &str, mint: &Pubkey) -> Evidence {
        let mint_str = mint.as_str();

        let account_info = transport::call(
            rpc_url,
            1,
            "getAccountInfo",
            json!([mint_str, {"encoding": "base64"}]),
        )
        .ok()
        .and_then(|result| risk::parse_mint_account_info(&result).ok());

        match account_info {
            // `getAccountInfo` succeeded and confirmed the account doesn't exist —
            // that's decisive evidence, no point making the other calls.
            Some(None) => {
                return Evidence {
                    account_not_found: true,
                    ..Evidence::default()
                }
            }
            Some(Some(account)) => {
                let holders = fetch_holders(rpc_url, mint_str);
                let raydium_pool_as_coin =
                    fetch_raydium_hit(rpc_url, 3, mint_str, risk::RAYDIUM_AMM_V4_COIN_MINT_OFFSET);
                let raydium_pool_as_pc =
                    fetch_raydium_hit(rpc_url, 4, mint_str, risk::RAYDIUM_AMM_V4_PC_MINT_OFFSET);
                return Evidence {
                    account: Some(account),
                    account_not_found: false,
                    holders,
                    raydium_pool_as_coin,
                    raydium_pool_as_pc,
                };
            }
            None => {}
        }
        Evidence::default()
    }

    /// Holder concentration: try DAS `getTokenAccounts` first (aggregated by
    /// distinct owner wallet — the accurate signal); fall back to core
    /// `getTokenLargestAccounts` (per token *account*, not deduplicated by
    /// owner) when the configured endpoint doesn't support DAS.
    fn fetch_holders(
        rpc_url: &str,
        mint_str: &str,
    ) -> Option<(HolderSource, Vec<risk::HolderEntry>)> {
        let das_params = json!({
            "mint": mint_str,
            "page": 1,
            "limit": 20,
            "options": { "showZeroBalance": false }
        });
        if let Ok(result) = transport::call(rpc_url, 2, "getTokenAccounts", das_params) {
            if let Ok(holders) = risk::parse_das_token_accounts(&result) {
                return Some((HolderSource::Das, holders));
            }
        }

        let largest_params = json!([mint_str]);
        if let Ok(result) = transport::call(rpc_url, 2, "getTokenLargestAccounts", largest_params) {
            if let Ok(holders) = risk::parse_largest_accounts(&result) {
                return Some((HolderSource::LargestAccounts, holders));
            }
        }

        None
    }

    fn fetch_raydium_hit(
        rpc_url: &str,
        id: u64,
        mint_str: &str,
        mint_field_offset: usize,
    ) -> Option<bool> {
        let params = risk::raydium_program_accounts_params(mint_str, mint_field_offset);
        transport::call(rpc_url, id, "getProgramAccounts", params)
            .ok()
            .and_then(|result| risk::parse_raydium_program_accounts_hit(&result).ok())
    }

    /// Log a stable outcome code only — never the mint address, RPC
    /// endpoint, or any evidence content. This is the T0 custody boundary:
    /// the plugin never sees a key, but it *does* see the caller's queried
    /// mint and the operator's RPC URL, and neither belongs in logs.
    fn emit(action: PluginAction, message: &str, verdict: Option<Verdict>) {
        let outcome = match action {
            PluginAction::Complete => PluginOutcome::Success,
            _ => PluginOutcome::Failure,
        };
        let attrs = verdict.map(|v| format!("{{\"verdict\":\"{v}\"}}"));
        log_record(
            LogLevel::Info,
            &PluginEvent {
                function_name: "token_risk_check::tool::execute".to_string(),
                action,
                outcome: Some(outcome),
                duration_ms: None,
                attrs,
                message: message.to_string(),
            },
        );
    }

    export!(TokenRiskCheck);
}
