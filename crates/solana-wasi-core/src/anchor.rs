//! Anchor-framework account/instruction discriminators and Borsh decoding.
//!
//! Native SPL Token and Token-2022 accounts ([`crate::mint`],
//! [`crate::token2022`]) use fixed C-style byte layouts, not Borsh. Anchor
//! programs (most Solana AMMs — Orca Whirlpool, and many others — plus
//! Jupiter's route/instruction accounts) are different: every account is
//! prefixed with an 8-byte discriminator, `sha256("account:<StructName>")[0..8]`,
//! and every instruction's data is prefixed with
//! `sha256("global:<method_name>")[0..8]`, with the Borsh-serialized payload
//! following. This module provides that primitive so plugins (e.g.
//! `token-risk-check`'s LP-pool detection, `wallet-narrate`'s Anchor
//! instruction recognition) don't each recompute it.

use borsh::BorshDeserialize;
use sha2::{Digest, Sha256};

pub const DISCRIMINATOR_LEN: usize = 8;

/// `sha256("account:<struct_name>")[0..8]` — the 8-byte prefix Anchor writes
/// at the start of every account of type `struct_name`.
pub fn account_discriminator(struct_name: &str) -> [u8; DISCRIMINATOR_LEN] {
    discriminator("account", struct_name)
}

/// `sha256("global:<method_name>")[0..8]` — the 8-byte prefix Anchor writes
/// at the start of every top-level instruction's data for `method_name`.
pub fn instruction_discriminator(method_name: &str) -> [u8; DISCRIMINATOR_LEN] {
    discriminator("global", method_name)
}

fn discriminator(namespace: &str, name: &str) -> [u8; DISCRIMINATOR_LEN] {
    let preimage = format!("{namespace}:{name}");
    let hash = Sha256::digest(preimage.as_bytes());
    let mut out = [0u8; DISCRIMINATOR_LEN];
    out.copy_from_slice(&hash[..DISCRIMINATOR_LEN]);
    out
}

/// Decode an Anchor account: verify its leading 8-byte discriminator matches
/// `expected`, then Borsh-deserialize the remainder as `T`. Fails closed on
/// data shorter than the discriminator, a discriminator mismatch (this
/// account is not the type the caller expects — e.g. not actually the AMM
/// pool struct it claims to be), or a Borsh decode error.
pub fn decode_anchor_account<T: BorshDeserialize>(
    data: &[u8],
    expected: [u8; DISCRIMINATOR_LEN],
) -> Result<T, String> {
    if data.len() < DISCRIMINATOR_LEN {
        return Err(format!(
            "account data too short for an anchor discriminator: {} bytes",
            data.len()
        ));
    }
    let (disc, body) = data.split_at(DISCRIMINATOR_LEN);
    if disc != expected {
        return Err("anchor account discriminator mismatch".to_string());
    }
    T::try_from_slice(body).map_err(|e| format!("borsh decode failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use borsh::BorshSerialize;

    #[derive(BorshSerialize, BorshDeserialize, Debug, PartialEq)]
    struct FakePool {
        token_a_mint: [u8; 32],
        token_b_mint: [u8; 32],
        liquidity: u64,
    }

    #[test]
    fn discriminator_is_deterministic() {
        assert_eq!(account_discriminator("Pool"), account_discriminator("Pool"));
    }

    #[test]
    fn account_and_instruction_namespaces_diverge() {
        assert_ne!(
            account_discriminator("Pool"),
            instruction_discriminator("Pool")
        );
    }

    #[test]
    fn different_names_give_different_discriminators() {
        assert_ne!(
            account_discriminator("Pool"),
            account_discriminator("Vault")
        );
    }

    #[test]
    fn round_trips_a_borsh_account_through_the_discriminator() {
        let disc = account_discriminator("FakePool");
        let pool = FakePool {
            token_a_mint: [1u8; 32],
            token_b_mint: [2u8; 32],
            liquidity: 12_345,
        };
        let mut data = disc.to_vec();
        data.extend_from_slice(&borsh::to_vec(&pool).unwrap());

        let decoded: FakePool = decode_anchor_account(&data, disc).expect("valid account");
        assert_eq!(decoded, pool);
    }

    #[test]
    fn rejects_discriminator_mismatch() {
        let disc = account_discriminator("FakePool");
        let wrong = account_discriminator("OtherStruct");
        let pool = FakePool {
            token_a_mint: [0u8; 32],
            token_b_mint: [0u8; 32],
            liquidity: 0,
        };
        let mut data = disc.to_vec();
        data.extend_from_slice(&borsh::to_vec(&pool).unwrap());

        let result: Result<FakePool, String> = decode_anchor_account(&data, wrong);
        assert!(result.is_err());
    }

    #[test]
    fn rejects_data_shorter_than_discriminator() {
        let result: Result<FakePool, String> = decode_anchor_account(&[1, 2, 3], [0u8; 8]);
        assert!(result.is_err());
    }
}
