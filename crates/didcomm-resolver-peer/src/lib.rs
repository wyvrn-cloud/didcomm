//! `did:peer` resolution, mirroring `didcomm_messaging.resolver.peer`: `did:peer:2`
//! (resolution and generation) and `did:peer:4` (resolution of the long form; the short
//! form is a hash-only reference that can't be resolved without already knowing the
//! long form or document from elsewhere -- see `peer4`'s module docs).

pub mod peer2;
pub mod peer4;

pub use peer2::*;

/// The longest `did:peer` resolved. Its document is base58 (did:peer:4) or carries
/// base58 keys (did:peer:2), and base58 decoding is quadratic in the length, so a
/// crafted DID of a megabyte cost over a minute of CPU on every message naming it
/// (security review 2026-12, LIB-1). A long-form did:peer:4 for an account of
/// several devices is a few KiB; 32 KiB is room for dozens.
pub const MAX_PEER_DID_LEN: usize = 32 * 1024;

/// How a DID too long to resolve is named in an error: its start and its length,
/// not the whole of it.
pub(crate) fn too_long(did: &str) -> String {
    let start: String = did.chars().take(48).collect();
    format!(
        "{start}... ({} bytes, more than {MAX_PEER_DID_LEN})",
        did.len()
    )
}
