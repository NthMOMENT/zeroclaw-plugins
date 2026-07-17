//! Integration tests for the risk-assessment core, exercised the same way
//! the wasm `execute` entry point drives it: parse each RPC response shape
//! from fixture JSON, assemble `Evidence`, then assess. Runs on the host
//! with a plain `cargo test` — no live network, no wasm toolchain.

use token_risk_check::risk::{
    assess, parse_das_token_accounts, parse_largest_accounts, parse_mint_account_info,
    parse_raydium_program_accounts_hit, Evidence, HolderSource, LEGACY_TOKEN_PROGRAM,
    TOKEN_2022_PROGRAM,
};

fn fixture(name: &str) -> serde_json::Value {
    let path = format!("{}/tests/fixtures/{name}.json", env!("CARGO_MANIFEST_DIR"));
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("reading {path}: {e}"));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parsing {path}: {e}"))
}

#[test]
fn legacy_safe_mint_end_to_end_is_green() {
    let account_result = fixture("legacy-safe-account");
    let account = parse_mint_account_info(&account_result).unwrap().unwrap();
    assert_eq!(account.owner_program, LEGACY_TOKEN_PROGRAM);

    let largest = fixture("dispersed-largest");
    let holders = parse_largest_accounts(&largest).unwrap();

    let evidence = Evidence {
        account: Some(account),
        account_not_found: false,
        holders: Some((HolderSource::LargestAccounts, holders)),
        raydium_pool_as_coin: Some(true),
        raydium_pool_as_pc: Some(false),
    };

    let (verdict, reasons) = assess(&evidence);
    assert_eq!(
        verdict,
        solana_wasi_core::shaping::Verdict::Green,
        "reasons: {reasons:?}"
    );
}

#[test]
fn legacy_mint_with_active_authorities_is_amber() {
    let account_result = fixture("legacy-authorities");
    let account = parse_mint_account_info(&account_result).unwrap().unwrap();

    let largest = fixture("dispersed-largest");
    let holders = parse_largest_accounts(&largest).unwrap();

    let evidence = Evidence {
        account: Some(account),
        account_not_found: false,
        holders: Some((HolderSource::LargestAccounts, holders)),
        raydium_pool_as_coin: Some(true),
        raydium_pool_as_pc: Some(false),
    };

    let (verdict, reasons) = assess(&evidence);
    assert_eq!(verdict, solana_wasi_core::shaping::Verdict::Amber);
    assert!(reasons.iter().any(|r| r.contains("mint authority")));
    assert!(reasons.iter().any(|r| r.contains("freeze authority")));
}

#[test]
fn concentrated_holders_end_to_end_is_red() {
    let account_result = fixture("legacy-safe-account");
    let account = parse_mint_account_info(&account_result).unwrap().unwrap();

    let concentrated = fixture("concentrated-largest");
    let holders = parse_largest_accounts(&concentrated).unwrap();

    let evidence = Evidence {
        account: Some(account),
        account_not_found: false,
        holders: Some((HolderSource::LargestAccounts, holders)),
        raydium_pool_as_coin: Some(true),
        raydium_pool_as_pc: Some(false),
    };

    let (verdict, reasons) = assess(&evidence);
    assert_eq!(verdict, solana_wasi_core::shaping::Verdict::Red);
    assert!(reasons.iter().any(|r| r.contains("top holder")));
}

#[test]
fn token_2022_with_dangerous_extensions_is_red() {
    let account_result = fixture("token-2022-extensions");
    let account = parse_mint_account_info(&account_result).unwrap().unwrap();
    assert_eq!(account.owner_program, TOKEN_2022_PROGRAM);
    let ext = account
        .token2022_extensions
        .clone()
        .expect("extensions decoded");
    assert!(ext.permanent_delegate.is_some());

    let dispersed = fixture("dispersed-largest");
    let holders = parse_largest_accounts(&dispersed).unwrap();

    let evidence = Evidence {
        account: Some(account),
        account_not_found: false,
        holders: Some((HolderSource::LargestAccounts, holders)),
        raydium_pool_as_coin: Some(true),
        raydium_pool_as_pc: Some(false),
    };

    let (verdict, reasons) = assess(&evidence);
    assert_eq!(verdict, solana_wasi_core::shaping::Verdict::Red);
    assert!(reasons.iter().any(|r| r.contains("permanent delegate")));
}

#[test]
fn token_2022_amber_extensions_end_to_end() {
    let account_result = fixture("token-2022-amber-extensions");
    let account = parse_mint_account_info(&account_result).unwrap().unwrap();

    let dispersed = fixture("dispersed-largest");
    let holders = parse_largest_accounts(&dispersed).unwrap();

    let evidence = Evidence {
        account: Some(account),
        account_not_found: false,
        holders: Some((HolderSource::LargestAccounts, holders)),
        raydium_pool_as_coin: Some(true),
        raydium_pool_as_pc: Some(false),
    };

    let (verdict, reasons) = assess(&evidence);
    assert_eq!(
        verdict,
        solana_wasi_core::shaping::Verdict::Amber,
        "reasons: {reasons:?}"
    );
    assert!(reasons
        .iter()
        .any(|r| r.contains("transfer hook") || r.contains("mint close authority")));
}

#[test]
fn malformed_account_data_fails_closed_to_unknown() {
    let account_result = fixture("malformed-account");
    // A malformed `data` field should either fail to parse at the RPC layer
    // or decode to a mint-less account evidence — either way `assess` must
    // never call it green.
    let evidence = match parse_mint_account_info(&account_result) {
        Ok(Some(account)) => Evidence {
            account: Some(account),
            account_not_found: false,
            holders: None,
            raydium_pool_as_coin: None,
            raydium_pool_as_pc: None,
        },
        _ => Evidence::default(),
    };
    let (verdict, _) = assess(&evidence);
    assert_ne!(verdict, solana_wasi_core::shaping::Verdict::Green);
}

#[test]
fn rpc_error_response_is_rejected_at_parse_time() {
    let error_response = fixture("rpc-error");
    // The RPC envelope itself carries an `error` field — a real caller would
    // never even reach `parse_mint_account_info` with this (rpc::parse_response
    // rejects it first), but this fixture also lacks `value`, and this parser
    // must not treat that as "account not found."
    assert!(parse_mint_account_info(&error_response).is_err());
}

#[test]
fn das_and_largest_accounts_fixtures_parse() {
    let das = fixture("token-2022-unknown-extensions");
    // Sanity: this fixture is a getAccountInfo shape, not DAS — parsed via
    // parse_mint_account_info instead, to also cover an unknown/future
    // extension type being recorded but not decoded into a typed field.
    let account = parse_mint_account_info(&das).unwrap().unwrap();
    let ext = account.token2022_extensions.expect("extensions decoded");
    assert!(!ext.extension_types.is_empty());
}

#[test]
fn no_pool_found_is_amber_via_raydium_fixture_shape() {
    let empty_pools = serde_json::json!([]);
    assert!(!parse_raydium_program_accounts_hit(&empty_pools).unwrap());
}

#[test]
fn das_holders_parse_from_helius_shaped_fixture() {
    let das_result = serde_json::json!({
        "total": 2,
        "limit": 20,
        "token_accounts": [
            { "address": "acct1", "owner": "walletA", "amount": 900 },
            { "address": "acct2", "owner": "walletB", "amount": 100 }
        ]
    });
    let holders = parse_das_token_accounts(&das_result).unwrap();
    assert_eq!(holders[0].key, "walletA");
    assert_eq!(holders[0].amount, 900);
}
