//! Integration tests for the narration core, exercised the same way the
//! wasm `execute` entry point drives it: parse fixture JSON shaped exactly
//! like `getSignaturesForAddress`/`getTransaction` responses, then narrate.
//! Runs on the host with a plain `cargo test` — no live network, no wasm
//! toolchain.

use wallet_narrate::narrate::{
    narrate_transaction, parse_signatures_for_address, render_narration,
};

const WALLET: &str = "ExampleWa11etAddress1111111111111111111111";

fn fixture(name: &str) -> serde_json::Value {
    let path = format!("{}/tests/fixtures/{name}.json", env!("CARGO_MANIFEST_DIR"));
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("reading {path}: {e}"));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parsing {path}: {e}"))
}

#[test]
fn signatures_fixture_marks_the_failed_entry() {
    let result = fixture("signatures-for-address");
    let sigs = parse_signatures_for_address(&result).unwrap();
    assert_eq!(sigs.len(), 3);
    assert!(!sigs[0].failed);
    assert!(!sigs[1].failed);
    assert!(sigs[2].failed);
}

#[test]
fn sol_transfer_fixture_end_to_end() {
    let tx = fixture("tx-sol-transfer-received");
    let line = narrate_transaction(WALLET, &tx);
    assert_eq!(line, "Received 2.5000 SOL.");
}

#[test]
fn jupiter_swap_fixture_end_to_end() {
    let tx = fixture("tx-jupiter-swap");
    let line = narrate_transaction(WALLET, &tx);
    assert_eq!(
        line,
        "Swapped 1.0000 SOL \u{2192} 190.0000 USDC on Jupiter."
    );
}

#[test]
fn token_transfer_fixture_end_to_end() {
    let tx = fixture("tx-token-transfer");
    let line = narrate_transaction(WALLET, &tx);
    assert_eq!(line, "Sent 100.0000 USDC.");
}

#[test]
fn full_render_combines_multiple_transactions_newest_first() {
    let lines = vec![
        narrate_transaction(WALLET, &fixture("tx-jupiter-swap")),
        narrate_transaction(WALLET, &fixture("tx-sol-transfer-received")),
        narrate_transaction(WALLET, &fixture("tx-token-transfer")),
    ];
    let out = render_narration(&lines, 220);
    let out_lines: Vec<&str> = out.lines().collect();
    assert_eq!(out_lines.len(), 3);
    assert!(out_lines[0].starts_with("Swapped"));
    assert!(out_lines[1].starts_with("Received"));
    assert!(out_lines[2].starts_with("Sent"));
}
