//! Raw byte-layout decoder for Token-2022 mint extensions (the TLV region
//! that follows the base 82-byte `Mint` layout — see [`crate::mint`]). No
//! wasm dependency, no `spl-token-2022` dependency: this is a hand-rolled
//! decoder verified line-by-line against `solana-program/token-2022`
//! `interface/src/extension/mod.rs` and the per-extension modules
//! (`transfer_fee.rs`, `transfer_hook.rs`, `permanent_delegate.rs`,
//! `mint_close_authority.rs`), as of 2026-07-17.
//!
//! ## Extensible account layout
//!
//! An account (Mint or token Account) with no extensions is exactly its base
//! size (82 bytes for a Mint). An account *with* extensions is padded so the
//! `account_type` marker byte always sits at the same absolute offset
//! regardless of base type — otherwise a Mint-with-extensions could become
//! indistinguishable from a plain 165-byte Account (this is spelled out
//! explicitly in the upstream source's `type_and_tlv_indices` doc comment):
//!
//! ```text
//! offset 0..82    base Mint fields (see crate::mint)
//! offset 82..165  zero-padding (must be all-zero; validated below)
//! offset 165      account_type: u8  (0 = Uninitialized, 1 = Mint, 2 = Account)
//! offset 166..    TLV extension entries, back to back:
//!                   type: u16 LE, length: u16 LE, then `length` bytes of value
//!                   a type of 0 (Uninitialized) terminates the list early
//! ```
//!
//! `165` is `Account::LEN` (`BASE_ACCOUNT_LENGTH`), not `Mint::LEN` — the
//! anchor is fixed at the *larger* base size so it's identical for both
//! account kinds.
//!
//! ## Extension discriminants (`ExtensionType`, `#[repr(u16)]`)
//!
//! Only the four the bounty spec calls out are decoded into typed fields;
//! every other discriminant is still reported in
//! [`Token2022MintExtensions::extension_types`].
//!
//! | discriminant | name                 |
//! |--------------|----------------------|
//! | 1            | `TransferFeeConfig`  |
//! | 3            | `MintCloseAuthority` |
//! | 12           | `PermanentDelegate`  |
//! | 14           | `TransferHook`       |

use crate::mint::MINT_LEN;

/// `Account::LEN` — the fixed anchor offset for `account_type`, identical
/// for a Mint-with-extensions or an Account-with-extensions.
pub const BASE_ACCOUNT_LENGTH: usize = 165;

pub const ACCOUNT_TYPE_UNINITIALIZED: u8 = 0;
pub const ACCOUNT_TYPE_MINT: u8 = 1;
pub const ACCOUNT_TYPE_ACCOUNT: u8 = 2;

pub const EXT_TRANSFER_FEE_CONFIG: u16 = 1;
pub const EXT_MINT_CLOSE_AUTHORITY: u16 = 3;
pub const EXT_PERMANENT_DELEGATE: u16 = 12;
pub const EXT_TRANSFER_HOOK: u16 = 14;
const EXT_UNINITIALIZED: u16 = 0;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransferFeeConfigInfo {
    pub transfer_fee_config_authority: Option<[u8; 32]>,
    pub withdraw_withheld_authority: Option<[u8; 32]>,
    pub withheld_amount: u64,
    /// The fee currently in effect (the "newer" slot; see upstream
    /// `TransferFeeConfig::get_epoch_fee` — the "older" slot only matters
    /// before its `epoch` arrives, so the newer fee is what a wallet
    /// transacting today actually pays).
    pub current_transfer_fee_basis_points: u16,
    pub current_maximum_fee: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Token2022MintExtensions {
    /// Every extension discriminant found on this mint, in on-chain order,
    /// including ones this module doesn't decode into a typed field.
    pub extension_types: Vec<u16>,
    pub transfer_fee_config: Option<TransferFeeConfigInfo>,
    pub mint_close_authority: Option<[u8; 32]>,
    pub permanent_delegate: Option<[u8; 32]>,
    pub transfer_hook_program_id: Option<[u8; 32]>,
}

/// Parse the Token-2022 extension TLV region of a mint account, given the
/// full raw account `data` (base 82 bytes + optional padding/type/TLV
/// tail). Returns an all-`None`/empty result — not an error — when `data`
/// is exactly [`MINT_LEN`] bytes, i.e. a legacy mint or a Token-2022 mint
/// that was never extended: absence of extensions is not a parse failure.
///
/// Fails closed (`Err`) on anything that looks like a truncated or
/// tampered extension region: padding bytes that aren't zero, an
/// `account_type` byte that isn't `Mint`, or a TLV entry whose declared
/// length overruns the buffer.
pub fn parse_mint_extensions(data: &[u8]) -> Result<Token2022MintExtensions, String> {
    if data.len() <= MINT_LEN {
        return Ok(Token2022MintExtensions::default());
    }
    let rest = &data[MINT_LEN..];

    let account_type_index = BASE_ACCOUNT_LENGTH.saturating_sub(MINT_LEN);
    let tlv_start = account_type_index + 1;
    if rest.len() < tlv_start {
        return Err("token-2022 mint too short for extension header".to_string());
    }
    if rest[..account_type_index].iter().any(|&b| b != 0) {
        return Err(
            "token-2022 mint padding bytes between base and account_type are not zero".to_string(),
        );
    }
    let account_type = rest[account_type_index];
    if account_type != ACCOUNT_TYPE_MINT {
        return Err(format!(
            "unexpected token-2022 account_type byte {account_type}, expected Mint ({ACCOUNT_TYPE_MINT})"
        ));
    }

    let tlv_data = &rest[tlv_start..];
    let entries = walk_tlv(tlv_data)?;

    let mut out = Token2022MintExtensions::default();
    for (ext_type, value) in &entries {
        out.extension_types.push(*ext_type);
        match *ext_type {
            EXT_TRANSFER_FEE_CONFIG => {
                out.transfer_fee_config = Some(decode_transfer_fee_config(value)?)
            }
            EXT_MINT_CLOSE_AUTHORITY => {
                out.mint_close_authority = decode_maybe_pubkey(value, "MintCloseAuthority")?
            }
            EXT_PERMANENT_DELEGATE => {
                out.permanent_delegate = decode_maybe_pubkey(value, "PermanentDelegate")?
            }
            EXT_TRANSFER_HOOK => {
                out.transfer_hook_program_id = decode_transfer_hook_program_id(value)?
            }
            _ => {}
        }
    }
    Ok(out)
}

/// Walk TLV entries starting at the beginning of `tlv_data`: `[type: u16
/// LE][length: u16 LE][value: length bytes]`, repeated. A type of `0`
/// (`Uninitialized`) or too few remaining bytes for another header both end
/// the walk (matches upstream: "not enough bytes to store the next type...
/// means we got to the end; the last byte could be used during a realloc").
/// A declared `length` that overruns the buffer is malformed and fails
/// closed.
fn walk_tlv(tlv_data: &[u8]) -> Result<Vec<(u16, &[u8])>, String> {
    let mut entries = Vec::new();
    let mut start = 0usize;
    while start < tlv_data.len() {
        if tlv_data.len() < start + 4 {
            break;
        }
        let ext_type = u16::from_le_bytes(tlv_data[start..start + 2].try_into().unwrap());
        if ext_type == EXT_UNINITIALIZED {
            break;
        }
        let len = u16::from_le_bytes(tlv_data[start + 2..start + 4].try_into().unwrap()) as usize;
        let value_start = start + 4;
        let value_end = value_start + len;
        if value_end > tlv_data.len() {
            return Err(format!(
                "token-2022 extension {ext_type} TLV entry declares {len} bytes, overruns buffer"
            ));
        }
        entries.push((ext_type, &tlv_data[value_start..value_end]));
        start = value_end;
    }
    Ok(entries)
}

/// Decode a single 32-byte `MaybeNull<Address>` field (spl-token-2022's
/// zero-sentinel optional pubkey, used by `PermanentDelegate` and
/// `MintCloseAuthority`): all-zero means `None`, anything else is the
/// pubkey verbatim.
fn decode_maybe_pubkey(value: &[u8], extension_name: &str) -> Result<Option<[u8; 32]>, String> {
    let bytes: [u8; 32] = value.try_into().map_err(|_| {
        format!(
            "{extension_name} extension value must be 32 bytes, got {}",
            value.len()
        )
    })?;
    Ok(if crate::pubkey::is_zero_pubkey(&bytes) {
        None
    } else {
        Some(bytes)
    })
}

/// `TransferHook { authority: MaybeNull<Address>, program_id: MaybeNull<Address> }`
/// — 64 bytes; only `program_id` (the hook that runs on every transfer) is
/// exposed, since that's the risk-relevant field.
fn decode_transfer_hook_program_id(value: &[u8]) -> Result<Option<[u8; 32]>, String> {
    if value.len() != 64 {
        return Err(format!(
            "TransferHook extension value must be 64 bytes, got {}",
            value.len()
        ));
    }
    decode_maybe_pubkey(&value[32..64], "TransferHook.program_id")
}

/// `TransferFeeConfig`, 108 bytes:
/// `transfer_fee_config_authority: MaybeNull<Address>` (0..32),
/// `withdraw_withheld_authority: MaybeNull<Address>` (32..64),
/// `withheld_amount: u64 LE` (64..72),
/// `older_transfer_fee: TransferFee { epoch: u64 LE (72..80), maximum_fee: u64 LE (80..88), transfer_fee_basis_points: u16 LE (88..90) }`,
/// `newer_transfer_fee: TransferFee { epoch: u64 LE (90..98), maximum_fee: u64 LE (98..106), transfer_fee_basis_points: u16 LE (106..108) }`.
fn decode_transfer_fee_config(value: &[u8]) -> Result<TransferFeeConfigInfo, String> {
    if value.len() != 108 {
        return Err(format!(
            "TransferFeeConfig extension value must be 108 bytes, got {}",
            value.len()
        ));
    }
    let transfer_fee_config_authority = decode_maybe_pubkey(
        &value[0..32],
        "TransferFeeConfig.transfer_fee_config_authority",
    )?;
    let withdraw_withheld_authority = decode_maybe_pubkey(
        &value[32..64],
        "TransferFeeConfig.withdraw_withheld_authority",
    )?;
    let withheld_amount = u64::from_le_bytes(value[64..72].try_into().unwrap());
    let current_maximum_fee = u64::from_le_bytes(value[98..106].try_into().unwrap());
    let current_transfer_fee_basis_points = u16::from_le_bytes(value[106..108].try_into().unwrap());
    Ok(TransferFeeConfigInfo {
        transfer_fee_config_authority,
        withdraw_withheld_authority,
        withheld_amount,
        current_transfer_fee_basis_points,
        current_maximum_fee,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv_header(ext_type: u16, len: u16) -> Vec<u8> {
        let mut h = ext_type.to_le_bytes().to_vec();
        h.extend_from_slice(&len.to_le_bytes());
        h
    }

    fn extendable_mint_prefix() -> Vec<u8> {
        // 82 bytes base Mint (all zero is a validly-shaped, if uninitialized,
        // base — these tests only exercise the extension region) + 83 bytes
        // zero padding up to offset 165 + account_type byte (Mint = 1).
        let mut buf = vec![0u8; MINT_LEN];
        buf.extend_from_slice(&[0u8; BASE_ACCOUNT_LENGTH - MINT_LEN]);
        buf.push(ACCOUNT_TYPE_MINT);
        buf
    }

    #[test]
    fn legacy_mint_with_no_trailing_bytes_has_no_extensions() {
        let data = vec![0u8; MINT_LEN];
        let ext = parse_mint_extensions(&data).expect("no extensions is not an error");
        assert!(ext.extension_types.is_empty());
        assert!(ext.permanent_delegate.is_none());
    }

    #[test]
    fn decodes_permanent_delegate() {
        let mut data = extendable_mint_prefix();
        let delegate = [3u8; 32];
        data.extend_from_slice(&tlv_header(EXT_PERMANENT_DELEGATE, 32));
        data.extend_from_slice(&delegate);

        let ext = parse_mint_extensions(&data).expect("valid extensions");
        assert_eq!(ext.permanent_delegate, Some(delegate));
        assert_eq!(ext.extension_types, vec![EXT_PERMANENT_DELEGATE]);
    }

    #[test]
    fn decodes_null_permanent_delegate_as_none() {
        let mut data = extendable_mint_prefix();
        data.extend_from_slice(&tlv_header(EXT_PERMANENT_DELEGATE, 32));
        data.extend_from_slice(&[0u8; 32]);

        let ext = parse_mint_extensions(&data).expect("valid extensions");
        assert_eq!(ext.permanent_delegate, None);
        // Extension is still reported as present even though the pubkey is null.
        assert_eq!(ext.extension_types, vec![EXT_PERMANENT_DELEGATE]);
    }

    #[test]
    fn decodes_transfer_hook_program_id() {
        let mut data = extendable_mint_prefix();
        let authority = [1u8; 32];
        let program_id = [2u8; 32];
        data.extend_from_slice(&tlv_header(EXT_TRANSFER_HOOK, 64));
        data.extend_from_slice(&authority);
        data.extend_from_slice(&program_id);

        let ext = parse_mint_extensions(&data).expect("valid extensions");
        assert_eq!(ext.transfer_hook_program_id, Some(program_id));
    }

    #[test]
    fn decodes_transfer_fee_config_current_fee() {
        let mut data = extendable_mint_prefix();
        let mut value = Vec::with_capacity(108);
        value.extend_from_slice(&[0u8; 32]); // transfer_fee_config_authority: None
        value.extend_from_slice(&[0u8; 32]); // withdraw_withheld_authority: None
        value.extend_from_slice(&0u64.to_le_bytes()); // withheld_amount
        value.extend_from_slice(&0u64.to_le_bytes()); // older_transfer_fee.epoch
        value.extend_from_slice(&500u64.to_le_bytes()); // older_transfer_fee.maximum_fee
        value.extend_from_slice(&250u16.to_le_bytes()); // older_transfer_fee.bps (2.5%)
        value.extend_from_slice(&10u64.to_le_bytes()); // newer_transfer_fee.epoch
        value.extend_from_slice(&1_000_000u64.to_le_bytes()); // newer_transfer_fee.maximum_fee
        value.extend_from_slice(&500u16.to_le_bytes()); // newer_transfer_fee.bps (5%)
        assert_eq!(value.len(), 108);

        data.extend_from_slice(&tlv_header(EXT_TRANSFER_FEE_CONFIG, 108));
        data.extend_from_slice(&value);

        let ext = parse_mint_extensions(&data).expect("valid extensions");
        let fee = ext.transfer_fee_config.expect("fee config present");
        assert_eq!(fee.current_transfer_fee_basis_points, 500);
        assert_eq!(fee.current_maximum_fee, 1_000_000);
    }

    #[test]
    fn decodes_multiple_extensions_back_to_back() {
        let mut data = extendable_mint_prefix();
        data.extend_from_slice(&tlv_header(EXT_MINT_CLOSE_AUTHORITY, 32));
        data.extend_from_slice(&[5u8; 32]);
        data.extend_from_slice(&tlv_header(EXT_PERMANENT_DELEGATE, 32));
        data.extend_from_slice(&[6u8; 32]);

        let ext = parse_mint_extensions(&data).expect("valid extensions");
        assert_eq!(ext.mint_close_authority, Some([5u8; 32]));
        assert_eq!(ext.permanent_delegate, Some([6u8; 32]));
        assert_eq!(
            ext.extension_types,
            vec![EXT_MINT_CLOSE_AUTHORITY, EXT_PERMANENT_DELEGATE]
        );
    }

    #[test]
    fn unknown_extension_is_recorded_but_not_decoded() {
        let mut data = extendable_mint_prefix();
        data.extend_from_slice(&tlv_header(9999, 4));
        data.extend_from_slice(&[1, 2, 3, 4]);

        let ext = parse_mint_extensions(&data).expect("valid extensions");
        assert_eq!(ext.extension_types, vec![9999]);
        assert!(ext.permanent_delegate.is_none());
    }

    #[test]
    fn rejects_non_zero_padding() {
        let mut data = extendable_mint_prefix();
        data[MINT_LEN] = 1; // padding byte must be zero
        assert!(parse_mint_extensions(&data).is_err());
    }

    #[test]
    fn rejects_wrong_account_type() {
        let mut data = extendable_mint_prefix();
        let idx = BASE_ACCOUNT_LENGTH;
        data[idx] = ACCOUNT_TYPE_ACCOUNT; // this is a Mint buffer, not an Account
        assert!(parse_mint_extensions(&data).is_err());
    }

    #[test]
    fn rejects_tlv_entry_overrunning_buffer() {
        let mut data = extendable_mint_prefix();
        data.extend_from_slice(&tlv_header(EXT_PERMANENT_DELEGATE, 32));
        data.extend_from_slice(&[6u8; 10]); // declared 32 bytes, only 10 present
        assert!(parse_mint_extensions(&data).is_err());
    }

    #[test]
    fn stops_at_uninitialized_sentinel() {
        let mut data = extendable_mint_prefix();
        data.extend_from_slice(&tlv_header(EXT_PERMANENT_DELEGATE, 32));
        data.extend_from_slice(&[6u8; 32]);
        data.extend_from_slice(&tlv_header(EXT_UNINITIALIZED, 0));
        // Trailing garbage after the sentinel must never be interpreted.
        data.extend_from_slice(&[0xFF; 8]);

        let ext = parse_mint_extensions(&data).expect("valid extensions");
        assert_eq!(ext.extension_types, vec![EXT_PERMANENT_DELEGATE]);
    }
}
