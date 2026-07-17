//! Raw byte-layout decoder for the legacy SPL Token `Mint` account. No wasm
//! dependency, no `solana-program` dependency — this is a hand-rolled
//! decoder of the fixed `Pack`-serialized layout, so it works identically
//! whether the account belongs to the legacy Token program or is the base
//! record of a Token-2022 mint (Token-2022 mints start with this exact
//! 82-byte layout before any extension TLV data).
//!
//! Layout (82 bytes total), verified against
//! `solana-program/token-2022` `interface/src/state.rs` (`impl Pack for
//! Mint`, as of 2026-07-17):
//!
//! | offset | len | field                                    |
//! |-------:|----:|-------------------------------------------|
//! |      0 |  36 | `mint_authority`: `COption<Pubkey>`        |
//! |     36 |   8 | `supply`: `u64` little-endian              |
//! |     44 |   1 | `decimals`: `u8`                           |
//! |     45 |   1 | `is_initialized`: `bool` (`0`/`1`)         |
//! |     46 |  36 | `freeze_authority`: `COption<Pubkey>`      |
//!
//! A `COption<Pubkey>` is a 4-byte little-endian tag (`[0,0,0,0]` = `None`,
//! `[1,0,0,0]` = `Some`) followed by the 32-byte pubkey (zero-filled when
//! `None`).

pub const MINT_LEN: usize = 82;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintAccount {
    pub mint_authority: Option<[u8; 32]>,
    pub supply: u64,
    pub decimals: u8,
    pub is_initialized: bool,
    pub freeze_authority: Option<[u8; 32]>,
}

impl MintAccount {
    pub fn mint_authority_base58(&self) -> Option<String> {
        self.mint_authority
            .as_ref()
            .map(crate::pubkey::bytes_to_base58)
    }

    pub fn freeze_authority_base58(&self) -> Option<String> {
        self.freeze_authority
            .as_ref()
            .map(crate::pubkey::bytes_to_base58)
    }
}

/// Decode the first [`MINT_LEN`] bytes of `data` as a legacy SPL Token
/// `Mint`. `data` may be longer than 82 bytes (a Token-2022 mint with
/// extensions) — only the base layout is read here; use
/// [`crate::token2022`] to walk any TLV extension data that follows.
///
/// Fails closed on anything shorter than 82 bytes or an `is_initialized`
/// byte that is neither `0` nor `1` (a malformed or adversarial account
/// blob), rather than guessing.
pub fn decode_mint(data: &[u8]) -> Result<MintAccount, String> {
    if data.len() < MINT_LEN {
        return Err(format!(
            "mint account data too short: {} bytes, need at least {MINT_LEN}",
            data.len()
        ));
    }

    let mint_authority = decode_coption_pubkey(&data[0..36])?;
    let supply = u64::from_le_bytes(data[36..44].try_into().unwrap());
    let decimals = data[44];
    let is_initialized = match data[45] {
        0 => false,
        1 => true,
        other => return Err(format!("invalid is_initialized byte: {other}")),
    };
    let freeze_authority = decode_coption_pubkey(&data[46..82])?;

    Ok(MintAccount {
        mint_authority,
        supply,
        decimals,
        is_initialized,
        freeze_authority,
    })
}

/// Decode a 36-byte `COption<Pubkey>` slot: 4-byte LE tag + 32-byte pubkey.
fn decode_coption_pubkey(slot: &[u8]) -> Result<Option<[u8; 32]>, String> {
    debug_assert_eq!(slot.len(), 36);
    let tag: [u8; 4] = slot[0..4].try_into().unwrap();
    let body: [u8; 32] = slot[4..36].try_into().unwrap();
    match tag {
        [0, 0, 0, 0] => Ok(None),
        [1, 0, 0, 0] => Ok(Some(body)),
        other => Err(format!("invalid COption tag: {other:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn coption_none() -> [u8; 36] {
        [0u8; 36]
    }

    fn coption_some(pubkey: [u8; 32]) -> [u8; 36] {
        let mut out = [0u8; 36];
        out[0] = 1;
        out[4..36].copy_from_slice(&pubkey);
        out
    }

    fn build_mint(
        mint_authority: [u8; 36],
        supply: u64,
        decimals: u8,
        is_initialized: u8,
        freeze_authority: [u8; 36],
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(MINT_LEN);
        buf.extend_from_slice(&mint_authority);
        buf.extend_from_slice(&supply.to_le_bytes());
        buf.push(decimals);
        buf.push(is_initialized);
        buf.extend_from_slice(&freeze_authority);
        assert_eq!(buf.len(), MINT_LEN);
        buf
    }

    #[test]
    fn decodes_a_fully_populated_mint() {
        let mint_auth = [7u8; 32];
        let freeze_auth = [9u8; 32];
        let data = build_mint(
            coption_some(mint_auth),
            1_000_000,
            6,
            1,
            coption_some(freeze_auth),
        );
        let mint = decode_mint(&data).expect("valid mint");
        assert_eq!(mint.mint_authority, Some(mint_auth));
        assert_eq!(mint.freeze_authority, Some(freeze_auth));
        assert_eq!(mint.supply, 1_000_000);
        assert_eq!(mint.decimals, 6);
        assert!(mint.is_initialized);
    }

    #[test]
    fn decodes_a_mint_with_no_authorities() {
        let data = build_mint(coption_none(), 0, 9, 1, coption_none());
        let mint = decode_mint(&data).expect("valid mint");
        assert_eq!(mint.mint_authority, None);
        assert_eq!(mint.freeze_authority, None);
        assert_eq!(mint.mint_authority_base58(), None);
    }

    #[test]
    fn rejects_short_data() {
        let data = vec![0u8; MINT_LEN - 1];
        assert!(decode_mint(&data).is_err());
    }

    #[test]
    fn rejects_invalid_is_initialized_byte() {
        let data = build_mint(coption_none(), 0, 6, 5, coption_none());
        assert!(decode_mint(&data).is_err());
    }

    #[test]
    fn rejects_invalid_coption_tag() {
        let mut data = build_mint(coption_none(), 0, 6, 1, coption_none());
        data[0] = 2; // neither 0 nor 1
        assert!(decode_mint(&data).is_err());
    }

    #[test]
    fn accepts_extra_trailing_bytes_for_token_2022() {
        let mut data = build_mint(coption_none(), 42, 6, 1, coption_none());
        data.extend_from_slice(&[0u8; 20]); // simulated extension region
        let mint = decode_mint(&data).expect("valid mint");
        assert_eq!(mint.supply, 42);
    }
}
