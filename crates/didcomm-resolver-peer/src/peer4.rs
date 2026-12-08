//! `did:peer:4` resolution, mirroring the `did_peer_4` Python package.
//!
//! Unlike `did:peer:2`, a `did:peer:4` comes in two forms: the **long** form
//! (`did:peer:4<hash>:<encoded-document>`) embeds the whole document -- self-certifying
//! and resolvable on its own, exactly like `did:peer:2` -- while the **short** form
//! (`did:peer:4<hash>`) is just that hash, with no document attached. A short-form DID
//! genuinely *cannot* be resolved from the identifier alone (there's nothing to decode
//! -- that's the point, it's a stable, compact reference once you already have the
//! document from elsewhere), which is why `resolve` here only accepts the long form,
//! matching `did_peer_4.resolve`'s own restriction (and why `Peer4::is_resolvable`
//! accepting the short pattern too, matching `didcomm_messaging.resolver.peer.Peer4`,
//! is a real, faithfully-reproduced asymmetry rather than a bug: a party who's already
//! resolved the long form and cached the document under its short form can still route
//! by it, even though this resolver can't cold-resolve one on its own).
//!
//! Generation (`encode`/`encode_short`, and the input-document validation Python's
//! `validate_input_document` performs for it) mirrors `did_peer_4.encode`/`encode_short`/
//! `validate_input_document` exactly -- this workspace generates did:peer:4 identities
//! (see [`generate`], and `didcomm-quickstart`/`wyvrn-mediator-identity`, which call it).

use async_trait::async_trait;
use didcomm_core::resolver::{DIDResolver, ResolutionError};
use didcomm_multiformats::multibase;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

/// `didcomm_messaging.multiformats.multicodec`'s SHA-256 multihash prefix -- the same
/// constant `peer2::peer2to3` uses, here for the long-form DID's embedded document hash.
const MULTIHASH_SHA256: [u8; 2] = [0x12, 0x20];
/// did_peer_4's `MULTICODEC_JSON` -- not one of `didcomm_multiformats::multicodec`'s key
/// codecs, so it's not in that shared table; this is the only place it's used.
const MULTICODEC_JSON: [u8; 2] = [0x80, 0x04];

const BASE58_ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Errors resolving a `did:peer:4` DID.
#[derive(Debug, thiserror::Error)]
pub enum Peer4Error {
    #[error("invalid did:peer:4: {0}")]
    InvalidDid(String),
    #[error("cannot decode a document from a short-form did:peer:4: {0}")]
    ShortForm(String),
    #[error("hash does not match the encoded document for did:peer:4: {0}")]
    HashMismatch(String),
    #[error("unsupported multicodec in did:peer:4 encoded document")]
    UnsupportedMulticodec,
    #[error("invalid multibase value in did:peer:4: {0}")]
    Multibase(#[from] multibase::DecodeError),
    #[error("invalid JSON in did:peer:4 encoded document: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid did:peer:4 input document: {0}")]
    InvalidInputDocument(String),
}

fn is_base58(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| BASE58_ALPHABET.contains(&b))
}

/// Check whether a string has the shape of a short-form `did:peer:4`:
/// `did:peer:4zQm<44 base58 chars>`.
pub fn is_did_peer_4_short(did: &str) -> bool {
    did.strip_prefix("did:peer:4zQm")
        .is_some_and(|rest| rest.len() == 44 && is_base58(rest))
}

/// Check whether a string has the shape of a long-form `did:peer:4`:
/// `did:peer:4zQm<44 base58 chars>:z<6+ base58 chars>`.
pub fn is_did_peer_4_long(did: &str) -> bool {
    let Some(rest) = did.strip_prefix("did:peer:4zQm") else {
        return false;
    };
    let Some((hash, doc)) = rest.split_once(':') else {
        return false;
    };
    hash.len() == 44
        && is_base58(hash)
        && doc.len() >= 7
        && doc.starts_with('z')
        && is_base58(&doc[1..])
}

fn hash_encoded_doc(encoded_doc: &str) -> String {
    let digest = Sha256::digest(encoded_doc.as_bytes());
    let mut raw = MULTIHASH_SHA256.to_vec();
    raw.extend_from_slice(&digest);
    format!("z{}", multibase::encode_base58btc(raw))
}

/// The keys did_peer_4's `validate_input_document` checks for an embedded (dict-shaped,
/// not a bare string reference) resource: must have a relative (`#`-prefixed) string
/// `id` and a `type`.
const RESOURCE_KEYS: &[&str] = &[
    "verificationMethod",
    "authentication",
    "assertionMethod",
    "keyAgreement",
    "capabilityDelegation",
    "capabilityInvocation",
    "service",
];

/// Superficial input-document validation, mirroring `did_peer_4.valid.validate_input_document`
/// -- catches mistakes that would produce an invalid DID, not a general document schema
/// check (see that Python docstring, reproduced here almost verbatim).
fn validate_input_document(document: &Value) -> Result<(), Peer4Error> {
    let Value::Object(map) = document else {
        return Err(Peer4Error::InvalidInputDocument(
            "document must be a Mapping".into(),
        ));
    };
    if map.is_empty() {
        return Err(Peer4Error::InvalidInputDocument(
            "document must not be empty".into(),
        ));
    }
    if map.contains_key("id") {
        return Err(Peer4Error::InvalidInputDocument(
            "id must not be present in input document".into(),
        ));
    }
    if let Some(also_known_as) = map.get("alsoKnownAs") {
        if !also_known_as.is_array() {
            return Err(Peer4Error::InvalidInputDocument(
                "alsoKnownAs must be a list".into(),
            ));
        }
    }
    for key in RESOURCE_KEYS {
        let Some(value) = map.get(*key) else { continue };
        let Some(items) = value.as_array() else {
            return Err(Peer4Error::InvalidInputDocument(format!(
                "{key} must be a list"
            )));
        };
        for (index, resource) in items.iter().enumerate() {
            // A plain string reference (into a verification relationship array) isn't a
            // resource to validate here -- only embedded (object-shaped) ones are.
            let Value::Object(resource) = resource else {
                continue;
            };
            let Some(id) = resource.get("id") else {
                return Err(Peer4Error::InvalidInputDocument(format!(
                    "{key}[{index}]: resource must have an id"
                )));
            };
            let Some(id) = id.as_str() else {
                return Err(Peer4Error::InvalidInputDocument(format!(
                    "{key}[{index}]: resource id must be a string"
                )));
            };
            if !id.starts_with('#') {
                return Err(Peer4Error::InvalidInputDocument(format!(
                    "{key}[{index}]: resource id must be relative"
                )));
            }
            if !resource.contains_key("type") {
                return Err(Peer4Error::InvalidInputDocument(format!(
                    "{key}[{index}]: resource must have a type"
                )));
            }
        }
    }
    Ok(())
}

/// Encode a document as did_peer_4's `_encode_doc` does: multicodec-JSON-tag it, then
/// base58btc-multibase-encode -- compact JSON (no extra whitespace) to match Python's
/// `json.dumps(document, separators=(",", ":"))` byte-for-byte, which matters here since
/// the result is hashed (see [`hash_encoded_doc`]) and embedded verbatim in the DID.
fn encode_doc(document: &Value) -> Result<String, Peer4Error> {
    let mut raw = MULTICODEC_JSON.to_vec();
    raw.extend_from_slice(&serde_json::to_vec(document)?);
    Ok(format!("z{}", multibase::encode_base58btc(raw)))
}

/// Encode an input document into a long-form `did:peer:4`, mirroring `did_peer_4.encode`
/// (with `validate=True`, the only mode this workspace needs).
pub fn encode(document: Value) -> Result<String, Peer4Error> {
    validate_input_document(&document)?;
    let encoded_doc = encode_doc(&document)?;
    let hash = hash_encoded_doc(&encoded_doc);
    Ok(format!("did:peer:4{hash}:{encoded_doc}"))
}

/// Encode an input document into a short-form `did:peer:4`, mirroring
/// `did_peer_4.encode_short` -- which, unlike [`encode`], performs no input validation at
/// all (faithfully reproduced here, not an oversight on this port's part).
pub fn encode_short(document: Value) -> Result<String, Peer4Error> {
    let encoded_doc = encode_doc(&document)?;
    let hash = hash_encoded_doc(&encoded_doc);
    Ok(format!("did:peer:4{hash}"))
}

/// A verification key's purpose in a generated `did:peer:4` input document, mirroring
/// [`crate::peer2::KeyPurpose`]'s did:peer:2 equivalent (kept as a separate type since
/// did:peer:4 has no compact single-char code -- this just names which verification
/// relationship array a key's `#id` reference is pushed onto).
pub use crate::KeyPurpose;

/// Build a did:peer:4 input document from multikey-encoded verification keys and service
/// blocks, then [`encode`] it -- the did:peer:4 equivalent of [`crate::peer2::generate`],
/// with the same `(purpose, material)`/`services` shape so callers can swap between the
/// two DID methods with a near-identical call site. `material` is each key's multikey
/// string (already multicodec-wrapped and base58btc-encoded), matching `peer2::generate`.
/// Includes a standard `@context` (unlike the raw [`encode`]/[`decode`] pair, which never
/// add or expect one) so a generated document's shape matches what `peer2::resolve`
/// already produces for its own callers. A `services` entry with no `id` of its own gets
/// one assigned (`#service`, `#service-1`, ...) -- [`validate_input_document`] requires
/// every embedded resource to have one (matching did_peer_4's own validation), and every
/// existing caller in this workspace already builds its service block the same
/// id-less way `peer2::generate` has always tolerated (it assigns ids at *resolve* time
/// instead -- did:peer:4 needs them up front, in the input document itself).
pub fn generate(keys: &[(KeyPurpose, &str)], services: &[Value]) -> Result<String, Peer4Error> {
    generate_also_known_as(keys, services, &[])
}

/// [`generate`], for a DID whose document says what else its subject is known as
/// (`alsoKnownAs`): a public `did:web` it can be looked up by, say. With none
/// given this is exactly [`generate`] -- the same document, so the same DID.
pub fn generate_also_known_as(
    keys: &[(KeyPurpose, &str)],
    services: &[Value],
    also_known_as: &[&str],
) -> Result<String, Peer4Error> {
    generate_dated(keys, services, also_known_as, Dates::default())
}

/// When a document was first made and when it was last changed: schema.org's
/// `dateCreated` and `dateModified`, each an XML Schema `dateTime`
/// (`2026-10-12T10:00:00Z`).
///
/// DID Core has `created` and `updated`, but as metadata *about* a document, which a
/// method with a history (`did:webvh`) reads off it. A `did:peer:4` has no history
/// and is nothing but its document, so the document is where they have to be.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Dates<'a> {
    pub created: Option<&'a str>,
    pub modified: Option<&'a str>,
}

/// The `@context` entry that says what `dateCreated` and `dateModified` mean.
pub const DATE_CREATED_TERM: &str = "https://schema.org/dateCreated";
pub const DATE_MODIFIED_TERM: &str = "https://schema.org/dateModified";

/// [`generate_also_known_as`], for a document that says when it was made and last
/// changed. With neither date this is exactly [`generate_also_known_as`] -- the
/// same document, so the same DID. A document that is otherwise the same as an
/// earlier one but changed at another time is another DID: its subject never
/// arrives back at a DID it has left.
pub fn generate_dated(
    keys: &[(KeyPurpose, &str)],
    services: &[Value],
    also_known_as: &[&str],
    dates: Dates<'_>,
) -> Result<String, Peer4Error> {
    generate_with_credential_keys(keys, &[], services, also_known_as, dates)
}

/// A device's credential key (multi-device/1.0, "A device's credential key"): its
/// multikey, and the Device DID it belongs to.
#[derive(Debug, Clone, Copy)]
pub struct CredentialKey<'a> {
    pub multikey: &'a str,
    pub controller: &'a str,
}

/// [`generate_dated`], with devices' credential keys besides: each a `Multikey`
/// under `assertionMethod` only, `controller` its device's Device DID, id `#cred-`
/// and the multikey's last 8 characters. With none this is exactly
/// [`generate_dated`]'s document, so the same DID.
pub fn generate_with_credential_keys(
    keys: &[(KeyPurpose, &str)],
    credential_keys: &[CredentialKey<'_>],
    services: &[Value],
    also_known_as: &[&str],
    dates: Dates<'_>,
) -> Result<String, Peer4Error> {
    generate_with_unbound_keys(keys, credential_keys, &[], services, also_known_as, dates)
}

/// A key the document lists under no verification relationship (multi-device/1.0's
/// recovery keys): its fragment, without the `#` (the key's own id, which stays the
/// same from one version of the document to the next), and its multikey.
#[derive(Debug, Clone, Copy)]
pub struct UnboundKey<'a> {
    pub id: &'a str,
    pub multikey: &'a str,
}

/// Whether `id` may be an unbound key's fragment: 1 to 128 of RFC 3986's unreserved
/// characters (letters, digits, `-`, `.`, `_`, `~`), so it is a DID URL fragment as
/// it stands, needing no escaping.
fn is_plain_fragment(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// [`generate_with_credential_keys`], with keys the document lists but binds to no
/// verification relationship besides: multi-device/1.0's recovery keys, which settle a
/// change of the document's roster and serve for nothing else. Each is a `Multikey` in
/// `verificationMethod` only, `#<its id>`, with no `controller` of its own, so that
/// resolving gives it the DID's, as every other method here. Per DID Core 1.0 §5.3, a
/// method no relationship names "cannot be used for that verification relationship":
/// it authenticates, asserts and agrees keys for nothing. An id that isn't a plain
/// fragment ([`is_plain_fragment`]), is given twice, or is another method's or
/// service's id is refused. With none this is exactly [`generate_with_credential_keys`]'s
/// document, so the same DID.
pub fn generate_with_unbound_keys(
    keys: &[(KeyPurpose, &str)],
    credential_keys: &[CredentialKey<'_>],
    unbound_keys: &[UnboundKey<'_>],
    services: &[Value],
    also_known_as: &[&str],
    dates: Dates<'_>,
) -> Result<String, Peer4Error> {
    let mut verification_method =
        Vec::with_capacity(keys.len() + credential_keys.len() + unbound_keys.len());
    let mut relationships: Map<String, Value> = Map::new();

    for (index, (purpose, material)) in keys.iter().enumerate() {
        let id = format!("#key-{}", index + 1);
        verification_method.push(json!({
            "id": id,
            "type": "Multikey",
            "publicKeyMultibase": material,
        }));
        let rel_name = purpose.relationship_name();
        relationships
            .entry(rel_name)
            .or_insert_with(|| Value::Array(Vec::new()))
            .as_array_mut()
            .expect("just inserted as an array")
            .push(Value::String(id));
    }

    for key in credential_keys {
        let tail: String = key
            .multikey
            .chars()
            .rev()
            .take(8)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        let id = format!("#cred-{tail}");
        verification_method.push(json!({
            "id": id,
            "type": "Multikey",
            "controller": key.controller,
            "publicKeyMultibase": key.multikey,
        }));
        relationships
            .entry("assertionMethod")
            .or_insert_with(|| Value::Array(Vec::new()))
            .as_array_mut()
            .expect("just inserted as an array")
            .push(Value::String(id));
    }

    for key in unbound_keys {
        if !is_plain_fragment(key.id) {
            return Err(Peer4Error::InvalidInputDocument(format!(
                "{:?} is not a plain fragment for a verification method",
                key.id
            )));
        }
        let id = format!("#{}", key.id);
        if verification_method
            .iter()
            .any(|method| method["id"] == id.as_str())
        {
            return Err(Peer4Error::InvalidInputDocument(format!(
                "{id} names two verification methods"
            )));
        }
        verification_method.push(json!({
            "id": id,
            "type": "Multikey",
            "publicKeyMultibase": key.multikey,
        }));
    }

    let mut unidentified_index = 0usize;
    let services: Vec<Value> = services
        .iter()
        .cloned()
        .map(|service| {
            let Value::Object(mut service) = service else {
                return service;
            };
            if !service.contains_key("id") {
                let id = if unidentified_index == 0 {
                    "#service".to_string()
                } else {
                    format!("#service-{unidentified_index}")
                };
                service.insert("id".into(), Value::String(id));
                unidentified_index += 1;
            }
            Value::Object(service)
        })
        .collect();

    let mut context = vec![
        json!("https://www.w3.org/ns/did/v1"),
        json!("https://w3id.org/security/multikey/v1"),
    ];
    let mut terms = Map::new();
    if dates.created.is_some() {
        terms.insert("dateCreated".into(), json!(DATE_CREATED_TERM));
    }
    if dates.modified.is_some() {
        terms.insert("dateModified".into(), json!(DATE_MODIFIED_TERM));
    }
    if !terms.is_empty() {
        context.push(Value::Object(terms));
    }

    let mut document = Map::new();
    document.insert("@context".into(), Value::Array(context));
    if !also_known_as.is_empty() {
        document.insert("alsoKnownAs".into(), json!(also_known_as));
    }
    if let Some(created) = dates.created {
        document.insert("dateCreated".into(), json!(created));
    }
    if let Some(modified) = dates.modified {
        document.insert("dateModified".into(), json!(modified));
    }
    for key in unbound_keys {
        let id = format!("#{}", key.id);
        if services.iter().any(|service| service["id"] == id.as_str()) {
            return Err(Peer4Error::InvalidInputDocument(format!(
                "{id} is a service's id"
            )));
        }
    }
    if !verification_method.is_empty() {
        document.insert(
            "verificationMethod".into(),
            Value::Array(verification_method),
        );
    }
    document.extend(relationships);
    if !services.is_empty() {
        document.insert("service".into(), Value::Array(services));
    }

    encode(Value::Object(document))
}

fn decode_doc(encoded_doc: &str) -> Result<Value, Peer4Error> {
    // base58btc, as a long-form did:peer:4 always is, by the quicker decoder.
    let decoded = match encoded_doc.strip_prefix('z') {
        Some(base58) => multibase::decode_base58btc_long(base58)?,
        None => multibase::decode_self_describing(encoded_doc)?,
    };
    let value = decoded
        .strip_prefix(MULTICODEC_JSON.as_slice())
        .ok_or(Peer4Error::UnsupportedMulticodec)?;
    Ok(serde_json::from_slice(value)?)
}

/// Decode a long-form `did:peer:4` into its (uncontextualized -- no `id` set yet)
/// document, mirroring `did_peer_4.decode`.
pub fn decode(did: &str) -> Result<Value, Peer4Error> {
    if did.len() > crate::MAX_PEER_DID_LEN {
        return Err(Peer4Error::InvalidDid(crate::too_long(did)));
    }
    if !did.starts_with("did:peer:4") {
        return Err(Peer4Error::InvalidDid(did.to_string()));
    }
    if is_did_peer_4_short(did) {
        return Err(Peer4Error::ShortForm(did.to_string()));
    }
    if !is_did_peer_4_long(did) {
        return Err(Peer4Error::InvalidDid(did.to_string()));
    }

    let (hash, encoded_doc) = did["did:peer:4".len()..].split_once(':').unwrap();
    if hash_encoded_doc(encoded_doc) != hash {
        return Err(Peer4Error::HashMismatch(did.to_string()));
    }
    decode_doc(encoded_doc)
}

/// The short form of a long-form `did:peer:4` (everything up to the last `:`).
pub fn long_to_short(did: &str) -> Result<String, Peer4Error> {
    if !is_did_peer_4_long(did) {
        return Err(Peer4Error::InvalidDid(did.to_string()));
    }
    Ok(did[..did.rfind(':').unwrap()].to_string())
}

/// Set `id` (and `controller`, on every verification method that doesn't already have
/// one -- including ones embedded directly in a verification relationship array) to
/// `did`, mirroring `contextualize_document`.
fn contextualize_document(did: &str, mut document: Value) -> Value {
    let set_controller = |vm: &mut Value| {
        if let Value::Object(map) = vm {
            map.entry("controller")
                .or_insert_with(|| Value::String(did.to_string()));
        }
    };

    if let Some(Value::Array(vms)) = document.get_mut("verificationMethod") {
        for vm in vms {
            set_controller(vm);
        }
    }
    for relationship in [
        "authentication",
        "assertionMethod",
        "keyAgreement",
        "capabilityInvocation",
        "capabilityDelegation",
    ] {
        if let Some(Value::Array(entries)) = document.get_mut(relationship) {
            for entry in entries {
                // Only embedded verification methods (objects) get a controller set;
                // plain string references are left alone, matching
                // _operate_on_embedded's ref/vm split in Python.
                set_controller(entry);
            }
        }
    }

    if let Value::Object(map) = &mut document {
        map.insert("id".to_string(), Value::String(did.to_string()));
    }
    document
}

/// Resolve a long-form `did:peer:4` into its DID Document, mirroring `did_peer_4.resolve`.
pub fn resolve(did: &str) -> Result<Value, Peer4Error> {
    let decoded = decode(did)?;
    let mut document = contextualize_document(did, decoded);
    let short = long_to_short(did)?;
    push_also_known_as(&mut document, short);
    Ok(document)
}

/// Resolve the short-form document variant of a long-form `did:peer:4` (the document
/// contextualized with the *short* DID as its `id`, with the long form recorded in
/// `alsoKnownAs` instead), mirroring `did_peer_4.resolve_short`.
pub fn resolve_short(did: &str) -> Result<Value, Peer4Error> {
    let decoded = decode(did)?;
    let short = long_to_short(did)?;
    let mut document = contextualize_document(&short, decoded);
    push_also_known_as(&mut document, did.to_string());
    Ok(document)
}

fn push_also_known_as(document: &mut Value, value: String) {
    if let Value::Object(map) = document {
        match map.get_mut("alsoKnownAs") {
            Some(Value::Array(existing)) => existing.push(Value::String(value)),
            _ => {
                map.insert(
                    "alsoKnownAs".to_string(),
                    Value::Array(vec![Value::String(value)]),
                );
            }
        }
    }
}

/// `did:peer:4` as a [`DIDResolver`](didcomm_core::resolver::DIDResolver). `resolve`
/// only succeeds for the long form -- see this module's docs for why that's not a
/// limitation of this port specifically.
#[derive(Debug, Default, Clone, Copy)]
pub struct Peer4;

// Split by target to match didcomm-core::resolver::DIDResolver's own signature
// there (`?Send` on wasm32) -- see that trait's doc comment. This resolver does no
// I/O so its own future is trivially Send either way, but the impl's macro-generated
// method signature still has to match the trait's exactly, not just be compatible.
#[cfg(not(target_arch = "wasm32"))]
#[async_trait]
impl DIDResolver for Peer4 {
    async fn resolve(&self, did: &str) -> Result<Value, ResolutionError> {
        resolve(did).map_err(|e| ResolutionError::Resolution(e.to_string()))
    }

    async fn is_resolvable(&self, did: &str) -> bool {
        is_did_peer_4_long(did) || is_did_peer_4_short(did)
    }
}

#[cfg(target_arch = "wasm32")]
#[async_trait(?Send)]
impl DIDResolver for Peer4 {
    async fn resolve(&self, did: &str) -> Result<Value, ResolutionError> {
        resolve(did).map_err(|e| ResolutionError::Resolution(e.to_string()))
    }

    async fn is_resolvable(&self, did: &str) -> bool {
        is_did_peer_4_long(did) || is_did_peer_4_short(did)
    }
}

/// The short forms of the `did:peer:4`s whose long form this party has seen, so that
/// a message naming one by its short form can be packed and unpacked: the DID's
/// method spec lets two parties who have both seen the long form use the short one
/// from then on. Shared: clones see what any of them is told.
///
/// Bounded (security review 2026-12, MED-2): at most [`MOST_SHORT_FORM_BYTES`] of
/// DIDs by default, the least recently used let go first, so that long forms a
/// stranger hands over (a mediator is handed one with every DID registered) can't
/// grow it without end. One let go is as if never seen, as after a restart.
///
/// [`resolving_over`](Self::resolving_over) puts it in front of another resolver.
#[derive(Debug, Clone)]
pub struct ShortForms {
    long_forms: std::sync::Arc<std::sync::Mutex<Remembered>>,
}

/// How many bytes of DIDs (short and long forms) a [`ShortForms`] keeps by default.
pub const MOST_SHORT_FORM_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug)]
struct Remembered {
    /// Short form -> (long form, when last used).
    entries: std::collections::HashMap<String, (String, u64)>,
    uses: u64,
    bytes: usize,
    most_bytes: usize,
}

impl Default for ShortForms {
    fn default() -> Self {
        Self::with_capacity_bytes(MOST_SHORT_FORM_BYTES)
    }
}

impl ShortForms {
    /// One that keeps at most `most_bytes` of DIDs, short and long forms together.
    pub fn with_capacity_bytes(most_bytes: usize) -> Self {
        Self {
            long_forms: std::sync::Arc::new(std::sync::Mutex::new(Remembered {
                entries: std::collections::HashMap::new(),
                uses: 0,
                bytes: 0,
                most_bytes,
            })),
        }
    }

    fn remembered(&self) -> std::sync::MutexGuard<'_, Remembered> {
        self.long_forms
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Remembers `long` (a long-form `did:peer:4`, checked against its own hash) and
    /// gives back its short form. To make room, the least recently used go first;
    /// one bigger than the whole is given its short form but not kept.
    pub fn remember(&self, long: &str) -> Result<String, Peer4Error> {
        decode(long)?;
        let short = long_to_short(long)?;
        let size = short.len() + long.len();
        let mut remembered = self.remembered();
        remembered.uses += 1;
        let used = remembered.uses;
        if let Some(entry) = remembered.entries.get_mut(&short) {
            entry.1 = used;
            return Ok(short);
        }
        if size > remembered.most_bytes {
            return Ok(short);
        }
        while remembered.bytes + size > remembered.most_bytes {
            let oldest = remembered
                .entries
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(short, _)| short.clone());
            let Some(oldest) = oldest else { break };
            if let Some((long, _)) = remembered.entries.remove(&oldest) {
                remembered.bytes -= oldest.len() + long.len();
            }
        }
        remembered.bytes += size;
        remembered
            .entries
            .insert(short.clone(), (long.to_string(), used));
        Ok(short)
    }

    /// The long form remembered for `short`, if any (and so used just now).
    pub fn long_form(&self, short: &str) -> Option<String> {
        let mut remembered = self.remembered();
        remembered.uses += 1;
        let used = remembered.uses;
        let entry = remembered.entries.get_mut(short)?;
        entry.1 = used;
        Some(entry.0.clone())
    }

    /// How many short forms are remembered.
    pub fn len(&self) -> usize {
        self.remembered().entries.len()
    }

    /// Whether none is.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// A resolver answering for the remembered short forms (with
    /// [`resolve_short`]'s document: the short DID as its `id`, so its keys are
    /// named by it), and asking `inner` about everything else.
    pub fn resolving_over(&self, inner: Box<dyn DIDResolver>) -> ShortFormResolver {
        ShortFormResolver {
            short_forms: self.clone(),
            inner,
        }
    }
}

/// See [`ShortForms::resolving_over`].
pub struct ShortFormResolver {
    short_forms: ShortForms,
    inner: Box<dyn DIDResolver>,
}

impl ShortFormResolver {
    fn remembered(&self, did: &str) -> Option<Result<Value, ResolutionError>> {
        let long = self.short_forms.long_form(did)?;
        Some(resolve_short(&long).map_err(|e| ResolutionError::Resolution(e.to_string())))
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[async_trait]
impl DIDResolver for ShortFormResolver {
    async fn resolve(&self, did: &str) -> Result<Value, ResolutionError> {
        match self.remembered(did) {
            Some(document) => document,
            None => self.inner.resolve(did).await,
        }
    }

    async fn is_resolvable(&self, did: &str) -> bool {
        self.short_forms.long_form(did).is_some() || self.inner.is_resolvable(did).await
    }
}

#[cfg(target_arch = "wasm32")]
#[async_trait(?Send)]
impl DIDResolver for ShortFormResolver {
    async fn resolve(&self, did: &str) -> Result<Value, ResolutionError> {
        match self.remembered(did) {
            Some(document) => document,
            None => self.inner.resolve(did).await,
        }
    }

    async fn is_resolvable(&self, did: &str) -> bool {
        self.short_forms.long_form(did).is_some() || self.inner.is_resolvable(did).await
    }
}

/// The same key named by a long-form `did:peer:4`'s short form (`kid` with the DID
/// part shortened), for holding a secret under both: whoever has seen the long form
/// may address it by either. `None` for a kid of any other DID.
pub fn short_form_kid(kid: &str) -> Option<String> {
    let (did, fragment) = kid.split_once('#')?;
    let short = long_to_short(did).ok()?;
    Some(format!("{short}#{fragment}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    // A real did:peer:4 (long and short form) and its resolved documents, produced by
    // the actual did_peer_4 Python package's own encode()/resolve()/resolve_short() --
    // see /fixtures/did-peer-4.
    const FIXTURE: &str = include_str!("../../../fixtures/did-peer-4/fixture.json");

    #[test]
    fn a_did_longer_than_any_real_one_is_refused_before_it_is_decoded() {
        // A megabyte of base58 with a correct hash: decoding it took over a minute.
        let encoded = format!("z{}", "2".repeat(1024 * 1024));
        let did = format!("did:peer:4{}:{encoded}", hash_encoded_doc(&encoded));
        let started = std::time::Instant::now();
        assert!(
            matches!(decode(&did), Err(Peer4Error::InvalidDid(message)) if message.len() < 200)
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        assert!(matches!(
            crate::peer2::resolve(&format!("did:peer:2.Ez{}", "2".repeat(64 * 1024))),
            Err(crate::PeerError::InvalidDid(_))
        ));
    }

    #[test]
    fn a_credential_key_is_asserted_with_its_device_as_controller() {
        let ka = "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc";
        let plain = generate_dated(
            &[(KeyPurpose::KeyAgreement, ka)],
            &[],
            &[],
            Dates {
                created: None,
                modified: None,
            },
        )
        .unwrap();
        let none = generate_with_credential_keys(
            &[(KeyPurpose::KeyAgreement, ka)],
            &[],
            &[],
            &[],
            Dates {
                created: None,
                modified: None,
            },
        )
        .unwrap();
        assert_eq!(plain, none, "no credential keys: the same DID as before");
        let key = CredentialKey {
            multikey: "zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169",
            controller: "did:peer:4zQmPhone",
        };
        let did = generate_with_credential_keys(
            &[(KeyPurpose::KeyAgreement, ka)],
            &[key],
            &[],
            &[],
            Dates {
                created: None,
                modified: None,
            },
        )
        .unwrap();
        let document = resolve(&did).unwrap();
        let method = document["verificationMethod"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| {
                m["id"]
                    .as_str()
                    .unwrap()
                    .ends_with("#cred-PFU2169".trim_start_matches('#'))
            })
            .cloned();
        let method = method.unwrap_or_else(|| document["verificationMethod"][1].clone());
        assert_eq!(method["controller"], "did:peer:4zQmPhone");
        assert!(method["id"].as_str().unwrap().ends_with("#cred-TPFU2169"));
        assert_eq!(document["assertionMethod"].as_array().unwrap().len(), 1);
        assert!(document.get("authentication").is_none());
    }

    #[test]
    fn an_unbound_key_is_listed_with_the_dids_controller_and_named_by_no_relationship() {
        let ka = "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc";
        let auth = "z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";
        let keys = [
            (KeyPurpose::Authentication, auth),
            (KeyPurpose::KeyAgreement, ka),
        ];
        let none = generate_with_credential_keys(&keys, &[], &[], &[], Dates::default()).unwrap();
        assert_eq!(
            generate_with_unbound_keys(&keys, &[], &[], &[], &[], Dates::default()).unwrap(),
            none,
            "no unbound keys: the same DID as before"
        );
        let recovery = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        let unbound = |id| {
            [UnboundKey {
                id,
                multikey: recovery,
            }]
        };
        let did = generate_with_unbound_keys(
            &keys,
            &[],
            &unbound("recovery-1a2b3c4d"),
            &[],
            &[],
            Dates::default(),
        )
        .unwrap();
        assert_ne!(did, none);
        let document = resolve(&did).unwrap();
        let method = document["verificationMethod"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["publicKeyMultibase"] == recovery)
            .cloned()
            .expect("listed");
        assert!(method["id"]
            .as_str()
            .unwrap()
            .ends_with("#recovery-1a2b3c4d"));
        assert_eq!(method["controller"], did.as_str());
        // Not a plain fragment, another method's id, or given twice: refused.
        for bad in ["", "has space", "a#b", "key-1"] {
            assert!(
                generate_with_unbound_keys(&keys, &[], &unbound(bad), &[], &[], Dates::default())
                    .is_err(),
                "{bad:?}"
            );
        }
        let twice = [
            UnboundKey {
                id: "passkey-1",
                multikey: recovery,
            },
            UnboundKey {
                id: "passkey-1",
                multikey: auth,
            },
        ];
        assert!(
            generate_with_unbound_keys(&keys, &[], &twice, &[], &[], Dates::default()).is_err()
        );
        for relationship in [
            "authentication",
            "assertionMethod",
            "keyAgreement",
            "capabilityInvocation",
            "capabilityDelegation",
        ] {
            let named = document[relationship]
                .as_array()
                .map(|list| {
                    list.iter().any(|entry| {
                        entry
                            .as_str()
                            .is_some_and(|id| id.ends_with("#recovery-1a2b3c4d"))
                    })
                })
                .unwrap_or(false);
            assert!(!named, "{relationship} must not name it");
        }
    }

    #[test]
    fn resolves_the_long_form_to_the_same_document_as_the_python_reference() {
        let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
        let long_did = fixture["long_did"].as_str().unwrap();

        assert!(is_did_peer_4_long(long_did));
        assert!(!is_did_peer_4_short(long_did));
        assert_eq!(resolve(long_did).unwrap(), fixture["long_document"]);
    }

    #[test]
    fn resolves_short_to_the_same_document_as_the_python_reference() {
        let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
        let long_did = fixture["long_did"].as_str().unwrap();

        assert_eq!(long_to_short(long_did).unwrap(), fixture["short_did"]);
        assert_eq!(resolve_short(long_did).unwrap(), fixture["short_document"]);
    }

    #[test]
    fn encode_and_encode_short_produce_the_exact_same_did_as_the_python_reference() {
        let fixture: Value = serde_json::from_str(FIXTURE).unwrap();

        // Byte-identical, not just semantically equivalent -- did:peer:4 identifiers
        // must match exactly for anything downstream to work, and the hash embedded in
        // the DID is only valid for the exact encoded-document bytes it was computed
        // over.
        assert_eq!(
            encode(fixture["input_document"].clone()).unwrap(),
            fixture["long_did"].as_str().unwrap()
        );
        assert_eq!(
            encode_short(fixture["input_document"].clone()).unwrap(),
            fixture["short_did"].as_str().unwrap()
        );

        // And resolving what encode() just produced reproduces the same document,
        // closing the loop between this module's own encode() and resolve().
        let did = encode(fixture["input_document"].clone()).unwrap();
        assert_eq!(resolve(&did).unwrap(), fixture["long_document"]);
    }

    #[test]
    fn encode_rejects_an_input_document_with_an_id_already_set() {
        let mut doc = json!({"verificationMethod": [{"id": "#key-1", "type": "Multikey", "publicKeyMultibase": "z6Mk"}]});
        doc["id"] = json!("did:peer:4zSomethingAlreadySet");
        assert!(matches!(
            encode(doc),
            Err(Peer4Error::InvalidInputDocument(_))
        ));
    }

    #[test]
    fn encode_rejects_an_embedded_resource_missing_a_type() {
        let doc = json!({"verificationMethod": [{"id": "#key-1", "publicKeyMultibase": "z6Mk"}]});
        assert!(matches!(
            encode(doc),
            Err(Peer4Error::InvalidInputDocument(_))
        ));
    }

    #[test]
    fn generate_builds_a_resolvable_did_from_keys_and_services() {
        let did = generate(
            &[
                (
                    KeyPurpose::Authentication,
                    "z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
                ),
                (
                    KeyPurpose::KeyAgreement,
                    "z6LSbuUXWSgPfpiDBjUK6E7yiCKMN2eKJsjSFse4wUxU4wuc",
                ),
            ],
            &[json!({
                "type": "DIDCommMessaging",
                "serviceEndpoint": {
                    "uri": "http://example.com/didcomm",
                    "accept": ["didcomm/v2"],
                    "routingKeys": [],
                },
            })],
        )
        .unwrap();

        assert!(is_did_peer_4_long(&did));
        let doc = resolve(&did).unwrap();
        assert_eq!(doc["id"], did);
        assert_eq!(
            doc["verificationMethod"][0]["publicKeyMultibase"],
            "z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"
        );
        assert_eq!(doc["authentication"][0], "#key-1");
        assert_eq!(doc["keyAgreement"][0], "#key-2");
    }

    #[test]
    fn rejects_short_form_for_decode_and_resolve() {
        let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
        let short_did = fixture["short_did"].as_str().unwrap();

        assert!(is_did_peer_4_short(short_did));
        assert!(matches!(decode(short_did), Err(Peer4Error::ShortForm(_))));
        assert!(resolve(short_did).is_err());
    }

    #[test]
    fn is_resolvable_accepts_both_forms_even_though_resolve_only_accepts_long() {
        let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
        pollster::block_on(async {
            let resolver = Peer4;
            assert!(
                resolver
                    .is_resolvable(fixture["long_did"].as_str().unwrap())
                    .await
            );
            assert!(
                resolver
                    .is_resolvable(fixture["short_did"].as_str().unwrap())
                    .await
            );
            assert!(resolver
                .resolve(fixture["short_did"].as_str().unwrap())
                .await
                .is_err());
        });
    }

    #[test]
    fn a_short_form_resolves_once_its_long_form_has_been_seen() {
        let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
        let long_did = fixture["long_did"].as_str().unwrap();
        let short_did = fixture["short_did"].as_str().unwrap();
        let short_forms = ShortForms::default();
        let resolver = short_forms.resolving_over(Box::new(Peer4));
        pollster::block_on(async {
            assert!(resolver.resolve(short_did).await.is_err());
            assert_eq!(short_forms.remember(long_did).unwrap(), short_did);
            assert_eq!(
                resolver.resolve(short_did).await.unwrap(),
                fixture["short_document"]
            );
            // The long form still goes to the resolver underneath.
            assert_eq!(
                resolver.resolve(long_did).await.unwrap(),
                fixture["long_document"]
            );
        });
        // Only a long form that matches its own hash is taken.
        let (hash, document) = long_did.rsplit_once(':').unwrap();
        assert!(short_forms
            .remember(&format!("{hash}:{}", &document[..document.len() - 1]))
            .is_err());
        assert_eq!(
            short_form_kid(&format!("{long_did}#key-2")).unwrap(),
            format!("{short_did}#key-2")
        );
        assert_eq!(short_form_kid("did:web:example.com#key-1"), None);
    }

    /// A DID of its own for each `n`.
    fn long_form_numbered(n: usize) -> String {
        generate(
            &[(
                KeyPurpose::Authentication,
                "z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
            )],
            &[json!({
                "type": "DIDCommMessaging",
                "serviceEndpoint": {"uri": format!("https://example.com/{n}"), "accept": ["didcomm/v2"]},
            })],
        )
        .unwrap()
    }

    /// Security review 2026-12, MED-2: bounded, the least recently used let go
    /// first, a lookup counting as a use.
    #[test]
    fn short_forms_are_bounded_and_let_the_least_recently_used_go() {
        let dids: Vec<String> = (0..4).map(long_form_numbered).collect();
        let size = |did: &str| did.len() + long_to_short(did).unwrap().len();
        // Room for three of these (they are all about the same size).
        let room = dids.iter().take(3).map(|d| size(d)).sum::<usize>() + 8;
        let short_forms = ShortForms::with_capacity_bytes(room);
        let shorts: Vec<String> = dids[..3]
            .iter()
            .map(|d| short_forms.remember(d).unwrap())
            .collect();
        assert_eq!(short_forms.len(), 3);
        // 0 is used, so 1 is now the least recently used.
        assert_eq!(
            short_forms.long_form(&shorts[0]).as_deref(),
            Some(dids[0].as_str())
        );
        short_forms.remember(&dids[3]).unwrap();
        assert_eq!(short_forms.len(), 3);
        assert_eq!(short_forms.long_form(&shorts[1]), None);
        assert!(short_forms.long_form(&shorts[0]).is_some());
        assert!(short_forms.long_form(&shorts[2]).is_some());
        // Remembering one again takes no more room.
        short_forms.remember(&dids[3]).unwrap();
        assert_eq!(short_forms.len(), 3);
        // One bigger than the whole: its short form, not kept.
        let tiny = ShortForms::with_capacity_bytes(10);
        assert_eq!(tiny.remember(&dids[0]).unwrap(), shorts[0]);
        assert!(tiny.is_empty());
    }
}
