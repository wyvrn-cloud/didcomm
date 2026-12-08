//! Base64url encoding, matching `didcomm_messaging.multiformats.multibase.Base64UrlEncoder`.
//!
//! DIDComm's JWE envelopes use unpadded, URL-safe base64 everywhere (the `protected`
//! header, `iv`, `ciphertext`, `tag`, `encrypted_key`, embedded JWK fields, ...).
//!
//! Backed by the [`multibase`](https://github.com/multiformats/rust-multibase) crate --
//! the canonical Rust implementation maintained by the multiformats project itself (not
//! reimplemented here). Its top-level `encode`/`decode` functions are multibase-aware
//! (they read/write the leading base-identifier character, e.g. `u` for base64url), which
//! JWE fields don't use -- JWE base64url values have no such prefix. `Base::encode`/
//! `Base::decode` are the prefix-free per-encoding primitives the crate exposes for
//! exactly this case, so those are what this module wraps.
//!
//! `base58btc` is also here now (used for `did:peer:2`'s `alsoKnownAs`/did:peer:3
//! derivation, and later for multikey-encoded DID material generally) via the same
//! crate (`multibase::Base::Base58Btc`), not a separate library. (There is a standalone
//! `multicodec` crate on crates.io, but it's unmaintained since 2018; the multicodec
//! prefix table itself stays a small hand-rolled lookup, matching
//! `didcomm_messaging.multiformats.multicodec`.)

use multibase::Base;

/// Error decoding a base64url or base58btc string.
#[derive(Debug, thiserror::Error)]
#[error("invalid multibase value: {0}")]
pub struct DecodeError(#[from] multibase::Error);

/// Encode bytes as unpadded, URL-safe base64.
pub fn encode(value: impl AsRef<[u8]>) -> String {
    Base::Base64Url.encode(value)
}

/// Decode an unpadded, URL-safe base64 string.
pub fn decode(value: impl AsRef<str>) -> Result<Vec<u8>, DecodeError> {
    Ok(Base::Base64Url.decode(value)?)
}

/// Encode bytes as base58btc (no multibase prefix character).
pub fn encode_base58btc(value: impl AsRef<[u8]>) -> String {
    Base::Base58Btc.encode(value)
}

/// Decode a base58btc string (no multibase prefix character).
pub fn decode_base58btc(value: impl AsRef<str>) -> Result<Vec<u8>, DecodeError> {
    Ok(Base::Base58Btc.decode(value)?)
}

/// Decode a self-describing multibase string, e.g. a DID document's
/// `publicKeyMultibase` value, which (unlike a JWE field) does carry its leading
/// base-identifier character (`z` for base58btc, `u` for base64url, ...). Uses the
/// `multibase` crate's own top-level `decode`, which reads that character to pick the
/// encoding -- unlike this module's other functions, which are for contexts (JWE
/// fields) where the encoding is already known and no prefix character is present.
pub fn decode_self_describing(value: impl AsRef<str>) -> Result<Vec<u8>, DecodeError> {
    let (_base, bytes) = multibase::decode(value.as_ref())?;
    Ok(bytes)
}

/// Decode a base58btc string (no multibase prefix character) in time that, though
/// still quadratic, is about twenty times less than [`decode_base58btc`]'s: five
/// characters at a time into 32-bit limbs, rather than one into bytes. For values
/// that may be long, a long-form `did:peer:4`'s document (security review 2026-12,
/// LIB-1); the same bytes as [`decode_base58btc`].
pub fn decode_base58btc_long(value: impl AsRef<str>) -> Result<Vec<u8>, DecodeError> {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut digit = [u8::MAX; 128];
    for (index, &character) in ALPHABET.iter().enumerate() {
        digit[character as usize] = index as u8;
    }
    let input = value.as_ref().as_bytes();
    let zeros = input
        .iter()
        .take_while(|&&character| character == b'1')
        .count();
    // Little-endian limbs of the number the characters after the leading ones spell.
    let mut limbs: Vec<u32> = Vec::with_capacity(input.len() * 733 / 4000 + 1);
    for chunk in input[zeros..].chunks(5) {
        let mut multiplier: u64 = 1;
        let mut addend: u64 = 0;
        for &character in chunk {
            let value = *digit
                .get(character as usize)
                .filter(|&&value| value != u8::MAX)
                .ok_or(DecodeError(multibase::Error::InvalidBaseString))?;
            multiplier *= 58;
            addend = addend * 58 + value as u64;
        }
        let mut carry = addend;
        for limb in limbs.iter_mut() {
            let product = *limb as u64 * multiplier + carry;
            *limb = product as u32;
            carry = product >> 32;
        }
        while carry > 0 {
            limbs.push(carry as u32);
            carry >>= 32;
        }
    }
    let mut bytes = vec![0u8; zeros];
    let significant: Vec<u8> = limbs
        .iter()
        .rev()
        .flat_map(|limb| limb.to_be_bytes())
        .skip_while(|&byte| byte == 0)
        .collect();
    bytes.extend(significant);
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_omits_padding() {
        let encoded = encode(b"Hello world!");
        assert_eq!(encoded, "SGVsbG8gd29ybGQh");
        assert!(!encoded.contains('='));
        assert_eq!(decode(&encoded).unwrap(), b"Hello world!");
    }

    #[test]
    fn the_long_base58_decoder_gives_the_same_bytes() {
        let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
        for length in [0usize, 1, 2, 5, 31, 32, 33, 100, 1000, 4097] {
            let mut bytes: Vec<u8> = (0..length)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    seed as u8
                })
                .collect();
            if length > 3 {
                bytes[0] = 0;
                bytes[1] = 0;
            }
            let encoded = encode_base58btc(&bytes);
            assert_eq!(decode_base58btc_long(&encoded).unwrap(), bytes, "{length}");
            assert_eq!(
                decode_base58btc_long(&encoded).unwrap(),
                decode_base58btc(&encoded).unwrap()
            );
        }
        assert!(decode_base58btc_long("0OIl").is_err());
        assert!(decode_base58btc_long("abc\u{e9}").is_err());
    }
}
