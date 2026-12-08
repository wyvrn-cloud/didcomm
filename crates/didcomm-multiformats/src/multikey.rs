//! Multikey encoding: a multicodec-wrapped key, base58btc-encoded with its multibase
//! prefix -- the `"z6Mk..."`/`"z6LS..."` strings used in `publicKeyMultibase` fields and
//! `did:peer:2` key elements. Combines [`multicodec`] and [`multibase`] rather than
//! adding a third concept; there's no equivalent standalone module in
//! `didcomm_messaging` (Python inlines this same combination at each call site), but
//! enough call sites need exactly this pairing here to be worth naming.

use crate::{multibase, multicodec};

/// Error decoding a multikey string.
#[derive(Debug, thiserror::Error)]
pub enum MultikeyError {
    #[error(transparent)]
    Multibase(#[from] multibase::DecodeError),
    #[error(transparent)]
    Multicodec(#[from] multicodec::MulticodecError),
    #[error("multikey of {0} characters is longer than any key ({MAX_MULTIKEY_LEN})")]
    TooLong(usize),
}

/// The longest multikey taken: well past the longest key DIDComm uses (an
/// uncompressed P-521 key, about 185 characters). base58 decoding is quadratic in
/// the length, so a megabyte "key" from a peer cost over a minute of CPU on the
/// thread that decoded it (security review 2026-12, LIB-1; re-review, LIB-R1).
pub const MAX_MULTIKEY_LEN: usize = 512;

/// Encode a raw public key as a multikey string, e.g. `encode(multicodec::X25519_PUB,
/// &bytes)` -> `"z6LS..."`.
pub fn encode(codec: multicodec::Multicodec, key_bytes: &[u8]) -> String {
    format!(
        "z{}",
        multibase::encode_base58btc(multicodec::wrap(codec, key_bytes))
    )
}

/// Decode a multikey string into its multicodec and the raw key bytes it wraps.
/// Refuses one longer than [`MAX_MULTIKEY_LEN`] before decoding it.
pub fn decode(multikey: &str) -> Result<(multicodec::Multicodec, Vec<u8>), MultikeyError> {
    if multikey.len() > MAX_MULTIKEY_LEN {
        return Err(MultikeyError::TooLong(multikey.len()));
    }
    let decoded = multibase::decode_self_describing(multikey)?;
    let (codec, key_bytes) = multicodec::unwrap(&decoded)?;
    Ok((codec, key_bytes.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        let encoded = encode(multicodec::X25519_PUB, &[1, 2, 3]);
        let (codec, bytes) = decode(&encoded).unwrap();
        assert_eq!(codec, multicodec::X25519_PUB);
        assert_eq!(bytes, vec![1, 2, 3]);
    }

    #[test]
    fn a_multikey_longer_than_any_key_is_refused_before_decoding() {
        // A few seconds of base58 decoding if it were decoded.
        let huge = format!("z{}", "2".repeat(200_000));
        let started = std::time::Instant::now();
        assert!(matches!(decode(&huge), Err(MultikeyError::TooLong(_))));
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        let longest_real = encode(multicodec::ED25519_PUB, &[0xff; 133]);
        assert!(longest_real.len() <= MAX_MULTIKEY_LEN);
        assert!(decode(&longest_real).is_ok());
    }
}
