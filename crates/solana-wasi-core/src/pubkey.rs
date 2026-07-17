//! Base58 Solana public key validation. No wasm dependency.

pub const PUBKEY_LEN: usize = 32;

/// A validated 32-byte Solana public key. `Display`/[`Pubkey::as_str`] give
/// back the canonical base58 encoding of the decoded bytes — not necessarily
/// byte-identical to the caller's input string, so two inputs that decode to
/// the same bytes always compare and print identically.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Pubkey {
    bytes: [u8; PUBKEY_LEN],
    base58: String,
}

impl Pubkey {
    pub fn bytes(&self) -> &[u8; PUBKEY_LEN] {
        &self.bytes
    }

    pub fn as_str(&self) -> &str {
        &self.base58
    }

    pub fn into_bytes(self) -> [u8; PUBKEY_LEN] {
        self.bytes
    }
}

impl std::fmt::Display for Pubkey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.base58)
    }
}

/// Parse and validate a base58 Solana address: must decode to exactly 32
/// bytes. Rejects anything else (wrong length, invalid alphabet, empty,
/// leading/trailing whitespace beyond a simple trim) so callers never hand a
/// malformed address to an RPC endpoint or trust a caller-forged identity.
pub fn parse_pubkey(s: &str) -> Result<Pubkey, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err("empty pubkey".to_string());
    }
    let decoded = bs58::decode(trimmed)
        .into_vec()
        .map_err(|e| format!("invalid base58 pubkey: {e}"))?;
    let bytes: [u8; PUBKEY_LEN] = decoded
        .try_into()
        .map_err(|v: Vec<u8>| format!("pubkey must be {PUBKEY_LEN} bytes, got {}", v.len()))?;
    Ok(Pubkey {
        bytes,
        base58: bs58::encode(bytes).into_string(),
    })
}

/// Decode a fixed 32-byte pubkey field embedded in raw account data (e.g. an
/// authority slot in a Mint) into its base58 form. `bytes` must be exactly
/// 32 bytes; the caller is responsible for slicing the right span.
pub fn bytes_to_base58(bytes: &[u8; PUBKEY_LEN]) -> String {
    bs58::encode(bytes).into_string()
}

/// Whether a 32-byte field is the all-zero sentinel Solana programs use for
/// "no pubkey present" (e.g. `MaybeNull<Address>` / the legacy
/// `OptionalNonZeroPubkey` pattern in spl-token-2022 extension structs).
pub fn is_zero_pubkey(bytes: &[u8; PUBKEY_LEN]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_a_valid_zero_pubkey() {
        let addr = bs58::encode([0u8; 32]).into_string();
        let pk = parse_pubkey(&addr).expect("valid pubkey");
        assert_eq!(pk.bytes(), &[0u8; 32]);
        assert_eq!(pk.as_str(), addr);
        assert!(is_zero_pubkey(pk.bytes()));
    }

    #[test]
    fn rejects_wrong_length() {
        // 34 leading-zero-byte characters decode to 34 zero bytes, not 32.
        assert!(parse_pubkey(&"1".repeat(34)).is_err());
    }

    #[test]
    fn rejects_invalid_base58() {
        assert!(parse_pubkey("not-base58-!!!").is_err());
    }

    #[test]
    fn rejects_empty() {
        assert!(parse_pubkey("").is_err());
        assert!(parse_pubkey("   ").is_err());
    }

    #[test]
    fn nonzero_pubkey_is_not_zero() {
        let mut bytes = [0u8; 32];
        bytes[31] = 1;
        let addr = bs58::encode(bytes).into_string();
        let pk = parse_pubkey(&addr).expect("valid pubkey");
        assert!(!is_zero_pubkey(pk.bytes()));
    }
}
