//! Pure transaction-narration core for `wallet-narrate`.
//!
//! Every function here parses an already-fetched Solana JSON-RPC `result`
//! value into plain-English sentences. Nothing makes a network call — the
//! wasm shim in `lib.rs` does the fetching via `solana_wasi_core::transport`
//! and hands the raw JSON here, so `cargo test` covers the real
//! parsing/narration logic against fixture JSON, with no live network
//! involved.
//!
//! ## Design: balance deltas, not instruction decoding
//!
//! Rather than hand-decoding every program's instruction format (which for
//! an aggregator like Jupiter is complex, versioned, and not part of any
//! stable on-chain IDL a wasm component can safely depend on), this module
//! narrates from **pre/post balance deltas** — `meta.preBalances` /
//! `meta.postBalances` for native SOL, `meta.preTokenBalances` /
//! `meta.postTokenBalances` for SPL tokens — which `getTransaction` always
//! reports regardless of which program moved the funds. This is also more
//! accurate than decoding instruction *parameters*: a delta reflects what
//! actually happened on-chain (post-slippage, post-fees), not what an
//! instruction merely requested.
//!
//! System Program and SPL Token instructions are narrated using the
//! `jsonParsed` encoding's own `parsed.type`/`parsed.info`, which the RPC
//! itself decodes — this plugin never re-implements System/Token
//! instruction parsing. The one raw program id this module checks directly
//! is Jupiter's (unparsed by every RPC, since it's a third-party program),
//! purely to label a two-asset swap as "on Jupiter" instead of a generic
//! "via program <id>".

use std::collections::HashMap;

use serde_json::Value;

/// Jupiter Aggregator v6 program id, verified against Jupiter's own
/// `jup-ag/instruction-parser` repo (README program-id table) as of
/// 2026-07-17.
pub const JUPITER_V6_PROGRAM: &str = "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4";

const USDC_MINT: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
const USDT_MINT: &str = "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB";

#[derive(Debug, Clone, Default)]
pub struct NarrateConfig {
    pub rpc_url: String,
    pub limit: u32,
}

/// Hard ceiling on transactions narrated per call, regardless of a
/// caller-requested `limit` — bounds RPC calls (one `getTransaction` per
/// transaction) and output size.
pub const MAX_TRANSACTIONS: u32 = 10;
pub const DEFAULT_TRANSACTIONS: u32 = 5;

impl NarrateConfig {
    pub fn from_section(section: &HashMap<String, String>) -> Self {
        let limit = section
            .get("limit")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(DEFAULT_TRANSACTIONS)
            .clamp(1, MAX_TRANSACTIONS);
        Self {
            rpc_url: section.get("rpc_url").cloned().unwrap_or_default(),
            limit,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureInfo {
    pub signature: String,
    pub failed: bool,
}

/// Parse a `getSignaturesForAddress` `result` (a plain array, newest first)
/// into signatures + their pass/fail status, so a known-failed transaction
/// can be narrated without spending a `getTransaction` call on it.
pub fn parse_signatures_for_address(result: &Value) -> Result<Vec<SignatureInfo>, String> {
    let arr = result
        .as_array()
        .ok_or_else(|| "getSignaturesForAddress response was not an array".to_string())?;
    Ok(arr
        .iter()
        .filter_map(|entry| {
            let signature = entry.get("signature").and_then(Value::as_str)?.to_string();
            let failed = !entry.get("err").map(Value::is_null).unwrap_or(true);
            Some(SignatureInfo { signature, failed })
        })
        .collect())
}

#[derive(Debug, Clone, PartialEq)]
struct AssetDelta {
    symbol: String,
    decimals: u8,
    raw_delta: i128,
}

impl AssetDelta {
    fn ui_amount(&self) -> f64 {
        self.raw_delta.unsigned_abs() as f64 / 10f64.powi(self.decimals as i32)
    }
}

/// Narrate one already-fetched `getTransaction` (`encoding: jsonParsed`)
/// `result` from `wallet`'s point of view, as a single sentence (or a few
/// sentences joined with spaces when more than one asset moved and it
/// isn't a clean two-asset swap).
///
/// Fails closed to a plain descriptive sentence rather than an error for
/// anything short of a structurally missing `result` — a transaction with
/// no readable balance data becomes "No balance change (program
/// interaction only)." rather than aborting the whole narration.
pub fn narrate_transaction(wallet: &str, tx_result: &Value) -> String {
    let tx_failed = !tx_result
        .pointer("/meta/err")
        .map(Value::is_null)
        .unwrap_or(true);
    if tx_failed {
        return "Transaction failed.".to_string();
    }

    let fee = tx_result
        .pointer("/meta/fee")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let keys = account_keys(tx_result);
    let wallet_index = keys.iter().position(|k| k == wallet);

    let mut deltas: Vec<AssetDelta> = Vec::new();

    if let Some(i) = wallet_index {
        let pre = u64_array(tx_result.pointer("/meta/preBalances"));
        let post = u64_array(tx_result.pointer("/meta/postBalances"));
        if let (Some(&pre_lamports), Some(&post_lamports)) = (pre.get(i), post.get(i)) {
            let mut delta = post_lamports as i128 - pre_lamports as i128;
            if i == 0 {
                // The fee payer's raw delta includes the network fee; exclude
                // it so a plain token-transfer tx doesn't also report a
                // spurious tiny "sent SOL" line for the fee alone.
                delta += fee as i128;
            }
            if delta != 0 {
                deltas.push(AssetDelta {
                    symbol: "SOL".to_string(),
                    decimals: 9,
                    raw_delta: delta,
                });
            }
        }
    }

    deltas.extend(token_deltas_for_wallet(wallet, tx_result));

    if deltas.is_empty() {
        return "No balance change (program interaction only).".to_string();
    }

    let negatives: Vec<&AssetDelta> = deltas.iter().filter(|d| d.raw_delta < 0).collect();
    let positives: Vec<&AssetDelta> = deltas.iter().filter(|d| d.raw_delta > 0).collect();

    if negatives.len() == 1 && positives.len() == 1 {
        let sold = negatives[0];
        let bought = positives[0];
        let venue_clause = swap_venue(tx_result).unwrap_or_default();
        return format!(
            "Swapped {:.4} {} \u{2192} {:.4} {}{}.",
            sold.ui_amount(),
            sold.symbol,
            bought.ui_amount(),
            bought.symbol,
            venue_clause
        );
    }

    deltas
        .iter()
        .map(|d| {
            if d.raw_delta > 0 {
                format!("Received {:.4} {}.", d.ui_amount(), d.symbol)
            } else {
                format!("Sent {:.4} {}.", d.ui_amount(), d.symbol)
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Combine per-transaction lines (already newest-first, matching
/// `getSignaturesForAddress` order) into the final tool output, one
/// transaction per line, truncated to `max_tokens`.
pub fn render_narration(lines: &[String], max_tokens: usize) -> String {
    if lines.is_empty() {
        return "No recent transactions found.".to_string();
    }
    solana_wasi_core::shaping::fit_to_budget(lines, max_tokens).join("\n")
}

fn account_keys(tx_result: &Value) -> Vec<String> {
    tx_result
        .pointer("/transaction/message/accountKeys")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|k| {
                    k.as_str()
                        .map(str::to_string)
                        .or_else(|| k.get("pubkey").and_then(Value::as_str).map(str::to_string))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn u64_array(v: Option<&Value>) -> Vec<u64> {
    v.and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_u64).collect())
        .unwrap_or_default()
}

/// Aggregate `preTokenBalances`/`postTokenBalances` entries owned by
/// `wallet` into a signed delta per mint (an owner can hold more than one
/// token account for the same mint; those are summed).
fn token_deltas_for_wallet(wallet: &str, tx_result: &Value) -> Vec<AssetDelta> {
    let pre = token_balance_map(tx_result.pointer("/meta/preTokenBalances"), wallet);
    let post = token_balance_map(tx_result.pointer("/meta/postTokenBalances"), wallet);

    let mut mints: Vec<String> = pre.keys().chain(post.keys()).cloned().collect();
    mints.sort();
    mints.dedup();

    mints
        .into_iter()
        .filter_map(|mint| {
            let pre_entry = pre.get(&mint).copied();
            let post_entry = post.get(&mint).copied();
            let decimals = post_entry.or(pre_entry).map(|(_, d)| d).unwrap_or(0);
            let pre_amt = pre_entry.map(|(a, _)| a).unwrap_or(0);
            let post_amt = post_entry.map(|(a, _)| a).unwrap_or(0);
            let delta = post_amt - pre_amt;
            if delta == 0 {
                return None;
            }
            Some(AssetDelta {
                symbol: mint_symbol(&mint),
                decimals,
                raw_delta: delta,
            })
        })
        .collect()
}

fn token_balance_map(entries: Option<&Value>, wallet: &str) -> HashMap<String, (i128, u8)> {
    let mut map = HashMap::new();
    if let Some(arr) = entries.and_then(Value::as_array) {
        for entry in arr {
            if entry.get("owner").and_then(Value::as_str) != Some(wallet) {
                continue;
            }
            let Some(mint) = entry.get("mint").and_then(Value::as_str) else {
                continue;
            };
            let amount: i128 = entry
                .pointer("/uiTokenAmount/amount")
                .and_then(Value::as_str)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let decimals = entry
                .pointer("/uiTokenAmount/decimals")
                .and_then(Value::as_u64)
                .unwrap_or(0) as u8;
            let e = map.entry(mint.to_string()).or_insert((0i128, decimals));
            e.0 += amount;
            e.1 = decimals;
        }
    }
    map
}

fn mint_symbol(mint: &str) -> String {
    match mint {
        USDC_MINT => "USDC".to_string(),
        USDT_MINT => "USDT".to_string(),
        other => short_id(other),
    }
}

/// Every program id this module echoes into output text is either a fixed
/// well-known constant or passed through `short_id`, which only ever keeps
/// a fixed-width slice of an already base58-validated-shape string — never
/// a full untrusted string verbatim. See the README's "Prompt injection"
/// section.
fn short_id(id: &str) -> String {
    if id.chars().count() <= 10 {
        id.to_string()
    } else {
        let chars: Vec<char> = id.chars().collect();
        let head: String = chars[..4].iter().collect();
        let tail: String = chars[chars.len() - 4..].iter().collect();
        format!("{head}...{tail}")
    }
}

fn unparsed_program_ids(tx_result: &Value) -> Vec<String> {
    let mut ids = Vec::new();
    if let Some(top) = tx_result.pointer("/transaction/message/instructions") {
        collect_unparsed_program_ids(top, &mut ids);
    }
    if let Some(inner) = tx_result
        .pointer("/meta/innerInstructions")
        .and_then(Value::as_array)
    {
        for group in inner {
            if let Some(instrs) = group.get("instructions") {
                collect_unparsed_program_ids(instrs, &mut ids);
            }
        }
    }
    ids
}

fn collect_unparsed_program_ids(instrs: &Value, out: &mut Vec<String>) {
    if let Some(arr) = instrs.as_array() {
        for ix in arr {
            if ix.get("parsed").is_none() {
                if let Some(pid) = ix.get("programId").and_then(Value::as_str) {
                    out.push(pid.to_string());
                }
            }
        }
    }
}

/// Returns the trailing clause to append after the swap sentence (including
/// its own leading space), e.g. `" on Jupiter"` or `" via ABCD...WXYZ"`, or
/// `None` when no non-System/Token program was involved at all.
fn swap_venue(tx_result: &Value) -> Option<String> {
    let ids = unparsed_program_ids(tx_result);
    if ids.iter().any(|id| id == JUPITER_V6_PROGRAM) {
        return Some(" on Jupiter".to_string());
    }
    // Validate as a real pubkey before ever echoing it into output — an
    // unparsed "programId" field still ultimately comes from the RPC
    // response's JSON, so the same untrusted-string discipline applies as
    // token-risk-check's `owner_program` handling.
    ids.into_iter().find_map(|id| {
        solana_wasi_core::pubkey::parse_pubkey(&id)
            .ok()
            .map(|p| format!(" via {}", short_id(p.as_str())))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_signatures_with_failure_flag() {
        let result = json!([
            { "signature": "sig1", "err": null },
            { "signature": "sig2", "err": { "InstructionError": [0, "Custom"] } }
        ]);
        let sigs = parse_signatures_for_address(&result).unwrap();
        assert_eq!(sigs.len(), 2);
        assert!(!sigs[0].failed);
        assert!(sigs[1].failed);
    }

    fn tx_shell(
        account_keys: Vec<&str>,
        pre_balances: Vec<u64>,
        post_balances: Vec<u64>,
        fee: u64,
    ) -> Value {
        json!({
            "slot": 1,
            "meta": {
                "err": null,
                "fee": fee,
                "preBalances": pre_balances,
                "postBalances": post_balances,
                "preTokenBalances": [],
                "postTokenBalances": []
            },
            "transaction": {
                "message": {
                    "accountKeys": account_keys,
                    "instructions": []
                }
            }
        })
    }

    #[test]
    fn narrates_failed_transaction() {
        let mut tx = tx_shell(vec!["wallet"], vec![1000], vec![1000], 5000);
        tx["meta"]["err"] = json!({"InstructionError": [0, "Custom"]});
        assert_eq!(narrate_transaction("wallet", &tx), "Transaction failed.");
    }

    #[test]
    fn narrates_no_balance_change() {
        let tx = tx_shell(
            vec!["wallet", "other"],
            vec![1000, 1000],
            vec![1000, 1000],
            0,
        );
        assert_eq!(
            narrate_transaction("wallet", &tx),
            "No balance change (program interaction only)."
        );
    }

    #[test]
    fn fee_only_delta_is_not_reported_as_a_sol_transfer() {
        // wallet is the fee payer (index 0); only the fee moved.
        let tx = tx_shell(vec!["wallet"], vec![1_000_000], vec![995_000], 5000);
        assert_eq!(
            narrate_transaction("wallet", &tx),
            "No balance change (program interaction only)."
        );
    }

    #[test]
    fn narrates_a_plain_sol_receive() {
        let tx = tx_shell(
            vec!["sender", "wallet"],
            vec![2_000_000_000, 0],
            vec![1_000_000_000, 1_000_000_000],
            5000,
        );
        let out = narrate_transaction("wallet", &tx);
        assert_eq!(out, "Received 1.0000 SOL.");
    }

    #[test]
    fn narrates_a_plain_sol_send_excluding_fee() {
        // wallet is fee payer AND sender: -1 SOL transferred, -5000 lamports fee.
        let tx = tx_shell(
            vec!["wallet", "receiver"],
            vec![2_000_000_000, 0],
            vec![999_995_000, 1_000_000_000],
            5000,
        );
        let out = narrate_transaction("wallet", &tx);
        assert_eq!(out, "Sent 1.0000 SOL.");
    }

    fn token_balance(
        account_index: u64,
        mint: &str,
        owner: &str,
        amount: &str,
        decimals: u8,
    ) -> Value {
        json!({
            "accountIndex": account_index,
            "mint": mint,
            "owner": owner,
            "uiTokenAmount": { "amount": amount, "decimals": decimals, "uiAmount": null }
        })
    }

    #[test]
    fn narrates_a_token_receive() {
        let mut tx = tx_shell(vec!["wallet"], vec![0], vec![0], 0);
        tx["meta"]["preTokenBalances"] = json!([token_balance(1, USDC_MINT, "wallet", "0", 6)]);
        tx["meta"]["postTokenBalances"] =
            json!([token_balance(1, USDC_MINT, "wallet", "250000000", 6)]);
        let out = narrate_transaction("wallet", &tx);
        assert_eq!(out, "Received 250.0000 USDC.");
    }

    #[test]
    fn narrates_a_swap_as_a_single_sentence() {
        let mut tx = tx_shell(vec!["wallet"], vec![2_000_000_000], vec![1_000_000_000], 0);
        tx["transaction"]["message"]["instructions"] = json!([
            { "programId": JUPITER_V6_PROGRAM, "accounts": [], "data": "abc" }
        ]);
        tx["meta"]["preTokenBalances"] = json!([token_balance(1, USDC_MINT, "wallet", "0", 6)]);
        tx["meta"]["postTokenBalances"] =
            json!([token_balance(1, USDC_MINT, "wallet", "190000000", 6)]);
        let out = narrate_transaction("wallet", &tx);
        assert_eq!(out, "Swapped 1.0000 SOL \u{2192} 190.0000 USDC on Jupiter.");
    }

    #[test]
    fn narrates_a_swap_via_unknown_program() {
        let other_program = solana_wasi_core::pubkey::bytes_to_base58(&[9u8; 32]);
        let mut tx = tx_shell(vec!["wallet"], vec![2_000_000_000], vec![1_000_000_000], 0);
        tx["transaction"]["message"]["instructions"] = json!([
            { "programId": other_program, "accounts": [], "data": "abc" }
        ]);
        tx["meta"]["preTokenBalances"] = json!([token_balance(1, USDC_MINT, "wallet", "0", 6)]);
        tx["meta"]["postTokenBalances"] =
            json!([token_balance(1, USDC_MINT, "wallet", "190000000", 6)]);
        let out = narrate_transaction("wallet", &tx);
        assert!(out.starts_with("Swapped 1.0000 SOL \u{2192} 190.0000 USDC via "));
        assert!(
            !out.contains(&other_program),
            "full untrusted program id should not appear verbatim"
        );
    }

    #[test]
    fn multi_asset_change_falls_back_to_itemized_sentences() {
        let mut tx = tx_shell(vec!["wallet"], vec![2_000_000_000], vec![1_000_000_000], 0);
        tx["meta"]["preTokenBalances"] = json!([
            token_balance(1, USDC_MINT, "wallet", "0", 6),
            token_balance(2, USDT_MINT, "wallet", "0", 6)
        ]);
        tx["meta"]["postTokenBalances"] = json!([
            token_balance(1, USDC_MINT, "wallet", "100000000", 6),
            token_balance(2, USDT_MINT, "wallet", "50000000", 6)
        ]);
        let out = narrate_transaction("wallet", &tx);
        assert!(out.contains("Sent 1.0000 SOL."));
        assert!(out.contains("Received 100.0000 USDC."));
        assert!(out.contains("Received 50.0000 USDT."));
    }

    #[test]
    fn render_narration_handles_empty_and_truncation() {
        assert_eq!(render_narration(&[], 100), "No recent transactions found.");
        let lines: Vec<String> = (0..50)
            .map(|i| format!("Received {i} SOL from somewhere interesting today"))
            .collect();
        let out = render_narration(&lines, 20);
        assert!(out.contains("more line(s) omitted"));
    }

    #[test]
    fn config_clamps_limit_to_bounds() {
        let mut section = HashMap::new();
        section.insert("limit".to_string(), "999".to_string());
        let cfg = NarrateConfig::from_section(&section);
        assert_eq!(cfg.limit, MAX_TRANSACTIONS);

        section.insert("limit".to_string(), "0".to_string());
        let cfg = NarrateConfig::from_section(&section);
        assert_eq!(cfg.limit, 1);

        let cfg = NarrateConfig::from_section(&HashMap::new());
        assert_eq!(cfg.limit, DEFAULT_TRANSACTIONS);
    }

    #[test]
    fn short_id_never_exposes_a_long_untrusted_string_verbatim() {
        let long = "A".repeat(200);
        let shortened = short_id(&long);
        assert!(shortened.len() < long.len());
        assert!(!shortened.contains(&long));
    }
}
