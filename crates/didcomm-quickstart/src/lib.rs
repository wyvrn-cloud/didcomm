//! Batteries-included DID generation and default setup, mirroring the non-transport
//! parts of `didcomm_messaging.quickstart` (`generate_did`, `setup_default`).
//!
//! What made the Python original worth having wasn't just that it exists -- it's that
//! it's short and heavily commented enough to teach you how to assemble the same pieces
//! yourself. `setup_default` wires together one specific crypto backend, one specific
//! set of DID resolvers, and an in-memory secrets store; as your application grows past
//! what those defaults cover, the intent is that you read this module, copy the parts
//! you need, and swap in your own choices -- your own secrets storage, a different
//! resolver set, maybe eventually a different crypto backend -- rather than being stuck
//! with what's wired up here. Every dependency this crate pulls in is one you can drop
//! once you've outgrown it: nothing else in this workspace depends on
//! `didcomm-quickstart`.
//!
//! `quickstart.py`'s transport-touching functions (`send_http_message`, `setup_relay`)
//! aren't ported here -- they're `aiohttp` calls, and the equivalent for a Rust/wasm/
//! Python binding is each binding's own idiomatic HTTP client, not one shared
//! abstraction (see `PLAN.md` §6's table for where that line is drawn).

use askar_crypto::{
    alg::{ed25519::Ed25519KeyPair, x25519::X25519KeyPair},
    repr::{KeyGen, KeyPublicBytes},
};
use didcomm_core::messaging::DIDCommMessaging;
use didcomm_core::resolver::{DIDResolver, PrefixResolver};
use didcomm_core::secrets::InMemorySecretsManager;
use didcomm_crypto_askar::{AskarCryptoService, AskarSecretKey};
use didcomm_multiformats::{multicodec, multikey};
use didcomm_resolver_jwk::JwkResolver;
use didcomm_resolver_key::KeyResolver;
use didcomm_resolver_peer::{peer4::Peer4, KeyPurpose, Peer2};
#[cfg(feature = "did-web")]
use didcomm_resolver_web::DidWeb;
#[cfg(feature = "did-webvh")]
use didcomm_resolver_webvh::DidWebVh;
use serde_json::json;

/// Errors generating a DID or setting up a default `DIDCommMessaging`.
#[derive(Debug, thiserror::Error)]
pub enum QuickstartError {
    #[error("key generation failed: {0}")]
    Askar(#[from] askar_crypto::Error),
    #[error("failed to construct did:peer:4: {0}")]
    Peer(#[from] didcomm_resolver_peer::peer4::Peer4Error),
}

/// A freshly generated `did:peer:4`, with its raw key material.
pub struct GeneratedDid {
    pub did: String,
    /// For the DID's "authentication" verification relationship. `AskarCryptoService`'s
    /// own `CryptoService` methods are all keyAgreement-based and don't touch this, but
    /// its separate `SigningService` implementation (`didcomm-core::crypto`) can
    /// sign/verify with a key like this one -- intended for `from_prior` DID rotation.
    pub verification_key: Ed25519KeyPair,
    /// For the DID's "keyAgreement" verification relationship. This is the key
    /// DIDComm v2 pack/unpack actually uses.
    pub key_agreement_key: X25519KeyPair,
}

/// Generate a fresh `did:peer:4` with one authentication key and one key-agreement key,
/// and a service endpoint queued for later pickup (`"didcomm:transport/queue"`) rather
/// than a live transport address -- swap it for a real endpoint, or route through a
/// mediator via [`didcomm_core::routing::RoutingService`], before actually using this
/// DID. Mirrors `quickstart.generate_did`, generating `did:peer:4` rather than the
/// Python original's `did:peer:2` -- the reference mediator this workspace's `did:web`
/// support (`wyvrn-mediator-identity`) is modeled on calls `did:peer:2` deprecated and
/// prefers `did:peer:4` underneath, and this workspace now generates one everywhere for
/// the same reason. `did:peer:2` *resolution* stays fully supported (via
/// [`Peer2`]/[`didcomm_resolver_peer::resolve`]) for interop with peers, and any
/// already-existing identity on disk, that still use it.
pub fn generate_did() -> Result<GeneratedDid, QuickstartError> {
    generate_did_with_endpoint("didcomm:transport/queue")
}

/// Like [`generate_did`], but with a caller-chosen `serviceEndpoint.uri` instead of the
/// unset-transport placeholder -- for a DID meant to be directly reachable (a real HTTP(S)
/// endpoint) or routed through a specific mediator (that mediator's own DID as the
/// endpoint, which [`didcomm_core::routing::RoutingService`]'s own resolution recognizes
/// as "needs forwarding," the same way a bare HTTP(S) URL means "reachable directly").
/// This exact pattern -- generate, then hand-register the extra endpoint -- had been
/// hand-duplicated across this workspace's own test fixtures and interop harnesses often
/// enough (`didcomm-mediator-core`, `wyvrn-mediator-protocols`, `wyvrn-mediator-legacy`,
/// the `didcomm-v2-test-util` interop script, ...) that it belongs here instead.
pub fn generate_did_with_endpoint(endpoint_uri: &str) -> Result<GeneratedDid, QuickstartError> {
    let verification_key = Ed25519KeyPair::random()?;
    let key_agreement_key = X25519KeyPair::random()?;
    let did = did_for_keys(&verification_key, &key_agreement_key, endpoint_uri)?;

    Ok(GeneratedDid {
        did,
        verification_key,
        key_agreement_key,
    })
}

/// The `did:peer:4` [`generate_did_with_endpoint`] would produce for these *existing*
/// keys -- the same document shape (authentication key at `#key-1`, key-agreement key
/// at `#key-2`, one `DIDCommMessaging` service), so the same keys and endpoint always
/// give the same DID. For an agent that persists its keys and needs its DIDs back
/// after a restart, or one that presents the same keys under more than one endpoint
/// (directly reachable, and routed through a mediator).
pub fn did_for_keys(
    verification_key: &Ed25519KeyPair,
    key_agreement_key: &X25519KeyPair,
    endpoint_uri: &str,
) -> Result<String, QuickstartError> {
    did_for_keys_accepting(
        verification_key,
        key_agreement_key,
        endpoint_uri,
        didcomm_diddoc::DIDCOMM_V2_ACCEPT,
    )
}

/// [`did_for_keys`], with `accept` as the `DIDCommMessaging` service's `accept` list
/// rather than [`didcomm_diddoc::DIDCOMM_V2_ACCEPT`], in order of preference: e.g.
/// `["didcomm/v2"]` for an agent that should only ever be sent plain DIDComm v2.
/// Different `accept` lists make different DIDs for the same keys and endpoint.
pub fn did_for_keys_accepting(
    verification_key: &Ed25519KeyPair,
    key_agreement_key: &X25519KeyPair,
    endpoint_uri: &str,
    accept: &[&str],
) -> Result<String, QuickstartError> {
    let verification_material = multikey::encode(
        multicodec::ED25519_PUB,
        &verification_key.with_public_bytes(<[u8]>::to_vec),
    );
    let key_agreement_material = multikey::encode(
        multicodec::X25519_PUB,
        &key_agreement_key.with_public_bytes(<[u8]>::to_vec),
    );

    Ok(didcomm_resolver_peer::peer4::generate(
        &[
            (KeyPurpose::Authentication, verification_material.as_str()),
            (KeyPurpose::KeyAgreement, key_agreement_material.as_str()),
        ],
        &[json!({
            "type": "DIDCommMessaging",
            "serviceEndpoint": {
                "uri": endpoint_uri,
                "accept": accept,
                "routingKeys": [],
            },
        })],
    )?)
}

/// Mint an Identity DID document from *existing* public keys -- one `authentication`
/// entry per trusted device, one `keyAgreement` entry per any enrolled device (see
/// `wyvrn-protocols`' `multi-device/1.0`: one document, several independent
/// per-device keys of each kind, never a shared secret). Unlike
/// [`generate_did`]/[`generate_did_with_endpoint`], this never generates a key itself
/// -- every device generates and keeps its own locally; this only builds the shared
/// document listing everyone's already-generated *public* half. Callers get their own
/// public multikey strings from [`authentication_public_multikey`]/
/// [`key_agreement_public_multikey`], or from a sibling device's own announcement.
///
/// `key_agreement_public_multikeys` must not be empty (a document with no keyAgreement
/// entries can't receive anything); `authentication_public_multikeys` may be, for an
/// identity with no trusted device yet.
pub fn generate_multi_device_did(
    authentication_public_multikeys: &[&str],
    key_agreement_public_multikeys: &[&str],
    endpoint_uri: &str,
) -> Result<String, QuickstartError> {
    generate_multi_device_did_also_known_as(
        authentication_public_multikeys,
        key_agreement_public_multikeys,
        endpoint_uri,
        &[],
    )
}

/// [`generate_multi_device_did`], for an identity that also goes by other DIDs: the
/// public address it can be looked up by (a `did:web` hosted for it). They go in
/// the document's `alsoKnownAs`, which is how a `did:peer:4` vouches for a public
/// address that names it. With none given the document, and so the DID, is exactly
/// [`generate_multi_device_did`]'s.
pub fn generate_multi_device_did_also_known_as(
    authentication_public_multikeys: &[&str],
    key_agreement_public_multikeys: &[&str],
    endpoint_uri: &str,
    also_known_as: &[&str],
) -> Result<String, QuickstartError> {
    generate_multi_device_did_dated(
        authentication_public_multikeys,
        key_agreement_public_multikeys,
        endpoint_uri,
        also_known_as,
        None,
        None,
    )
}

/// [`generate_multi_device_did_also_known_as`], for a document that says when the
/// identity was made (`date_created`) and when this document of it was
/// (`date_modified`): schema.org's `dateCreated` and `dateModified`, each a
/// `dateTime` such as `2026-10-12T10:00:00Z`. With neither, the document and so
/// the DID are exactly [`generate_multi_device_did_also_known_as`]'s.
///
/// `date_modified` is what keeps an identity from arriving back at a DID it has
/// left: a `did:peer:4` is a hash of its document, so undoing a change (taking a
/// public address and giving it up, adding a device and removing it) would
/// otherwise give the very document, and DID, it had before -- one its contacts
/// have down as left behind.
pub fn generate_multi_device_did_dated(
    authentication_public_multikeys: &[&str],
    key_agreement_public_multikeys: &[&str],
    endpoint_uri: &str,
    also_known_as: &[&str],
    date_created: Option<&str>,
    date_modified: Option<&str>,
) -> Result<String, QuickstartError> {
    generate_multi_device_did_with_credential_keys(
        authentication_public_multikeys,
        key_agreement_public_multikeys,
        &[],
        endpoint_uri,
        also_known_as,
        date_created,
        date_modified,
    )
}

/// [`generate_multi_device_did_dated`], with the devices' credential keys
/// (multi-device/1.0, "A device's credential key"): `(multikey, Device DID)` each,
/// listed under `assertionMethod` with their device as `controller`. With none, the
/// document and so the DID are exactly [`generate_multi_device_did_dated`]'s.
pub fn generate_multi_device_did_with_credential_keys(
    authentication_public_multikeys: &[&str],
    key_agreement_public_multikeys: &[&str],
    credential_keys: &[(&str, &str)],
    endpoint_uri: &str,
    also_known_as: &[&str],
    date_created: Option<&str>,
    date_modified: Option<&str>,
) -> Result<String, QuickstartError> {
    generate_multi_device_did_with_recovery_keys(
        authentication_public_multikeys,
        key_agreement_public_multikeys,
        credential_keys,
        &[],
        endpoint_uri,
        also_known_as,
        date_created,
        date_modified,
    )
}

/// [`generate_multi_device_did_with_credential_keys`], with the account's recovery
/// keys (multi-device/1.0, "Recovery keys in the document"): `(id, multikey)` each,
/// listed in `verificationMethod` only as `#<id>` (the key's own id, so stable from
/// one version of the document to the next), named by no verification relationship,
/// so usable for none (DID Core 1.0 §5.3). With none, the document and
/// so the DID are exactly [`generate_multi_device_did_with_credential_keys`]'s.
#[allow(clippy::too_many_arguments)]
pub fn generate_multi_device_did_with_recovery_keys(
    authentication_public_multikeys: &[&str],
    key_agreement_public_multikeys: &[&str],
    credential_keys: &[(&str, &str)],
    recovery_keys: &[(&str, &str)],
    endpoint_uri: &str,
    also_known_as: &[&str],
    date_created: Option<&str>,
    date_modified: Option<&str>,
) -> Result<String, QuickstartError> {
    let mut keys: Vec<(KeyPurpose, &str)> = Vec::with_capacity(
        authentication_public_multikeys.len() + key_agreement_public_multikeys.len(),
    );
    for material in authentication_public_multikeys {
        keys.push((KeyPurpose::Authentication, material));
    }
    for material in key_agreement_public_multikeys {
        keys.push((KeyPurpose::KeyAgreement, material));
    }
    let credential_keys: Vec<didcomm_resolver_peer::peer4::CredentialKey<'_>> = credential_keys
        .iter()
        .map(
            |(multikey, controller)| didcomm_resolver_peer::peer4::CredentialKey {
                multikey,
                controller,
            },
        )
        .collect();
    Ok(didcomm_resolver_peer::peer4::generate_with_unbound_keys(
        &keys,
        &credential_keys,
        &recovery_keys
            .iter()
            .map(|(id, multikey)| didcomm_resolver_peer::peer4::UnboundKey { id, multikey })
            .collect::<Vec<_>>(),
        &[json!({
            "type": "DIDCommMessaging",
            "serviceEndpoint": {
                "uri": endpoint_uri,
                "accept": didcomm_diddoc::DIDCOMM_V2_ACCEPT,
                "routingKeys": [],
            },
        })],
        also_known_as,
        didcomm_resolver_peer::peer4::Dates {
            created: date_created,
            modified: date_modified,
        },
    )?)
}

/// The multikey-encoded public half of a freshly generated Ed25519 authentication
/// keypair -- what a device announces to others so a trusted device can list it in a
/// shared Identity DID document (see [`generate_multi_device_did`]), without ever
/// exposing the secret itself.
pub fn authentication_public_multikey(key: &Ed25519KeyPair) -> String {
    multikey::encode(
        multicodec::ED25519_PUB,
        &key.with_public_bytes(<[u8]>::to_vec),
    )
}

/// The multikey-encoded public half of a freshly generated X25519 keyAgreement
/// keypair -- see [`authentication_public_multikey`], same idea for the other key
/// type.
pub fn key_agreement_public_multikey(key: &X25519KeyPair) -> String {
    multikey::encode(
        multicodec::X25519_PUB,
        &key.with_public_bytes(<[u8]>::to_vec),
    )
}

/// The concrete `DIDCommMessaging` type [`setup_default`] returns.
pub type DefaultDIDCommMessaging =
    DIDCommMessaging<AskarCryptoService, InMemorySecretsManager<AskarSecretKey>>;

/// Wire up a ready-to-use `DIDCommMessaging`: the `askar-crypto` backend, an in-memory
/// secrets manager pre-loaded with `generated`'s key-agreement key, and a resolver
/// covering `did:peer:2`, `did:peer:4`, `did:jwk`, `did:key`, and (with this crate's default
/// features -- see the `did-web`/`did-webvh` features) `did:web` and `did:webvh`.
/// Mirrors `quickstart.setup_default`.
///
/// Only the key-agreement key gets registered as a secret -- the verification key
/// `generated` also carries isn't usable by `AskarCryptoService` yet (see
/// [`GeneratedDid`]'s docs), so there's nothing useful to register it for today.
///
/// Assumes `generated`'s own document lays its key-agreement key out at `#key-2` --
/// true for anything this crate's own `generate_did`/`generate_did_with_endpoint`
/// produces (a fixed one-authentication-key, one-keyAgreement-key document), but
/// **not** for a multi-device/1.0 Identity DID document, which lists one entry of
/// each per *enrolled device* and gives a joining device's own entry whatever kid its
/// position in that list happens to land on. Use [`setup_with_key_agreement_kid`]
/// there instead -- see its own doc comment for why guessing `#key-2` unconditionally
/// silently fails (a real bug found via a live two-device enrollment run: pack()
/// would flow all the way through key resolution and then fail deep inside
/// `askar-crypto` with an opaque "Encryption error", because the secret registered
/// under `#key-2` was some *other* device's key, not the caller's own).
pub fn setup_default(generated: &GeneratedDid) -> DefaultDIDCommMessaging {
    setup_with_key_agreement_kid(
        generated.key_agreement_key.clone(),
        &format!("{}#key-2", generated.did),
    )
}

/// Like [`setup_default`], but registers `key_agreement_key` under `key_agreement_kid`
/// exactly as given, rather than assuming it's always `#key-2`. A caller resolving a
/// multi-device/1.0 Identity DID document should look up which verification method id
/// actually matches its own public key first (`DidDocument::find_verification_method_id_by_public_key`,
/// or `DidcommMessaging::resolveVerificationMethodKid` from JS) and pass that here --
/// see [`setup_default`]'s doc comment for the bug this exists to avoid.
pub fn setup_with_key_agreement_kid(
    key_agreement_key: X25519KeyPair,
    key_agreement_kid: &str,
) -> DefaultDIDCommMessaging {
    let secrets = InMemorySecretsManager::new();
    // A did:peer:4's key is also held by its short form, for whoever has seen the
    // long form and addresses it by the short one (peer4::ShortForms).
    if let Some(short_kid) = didcomm_resolver_peer::peer4::short_form_kid(key_agreement_kid) {
        secrets.add_secret(AskarSecretKey::new(short_kid, key_agreement_key.clone()));
    }
    secrets.add_secret(AskarSecretKey::new(key_agreement_kid, key_agreement_key));

    let resolver = default_resolver();

    DIDCommMessaging::new(AskarCryptoService, secrets, resolver)
}

/// The resolver [`setup_default`] wires in: `did:peer:2`, `did:peer:4`, `did:jwk`,
/// `did:key`, and (with this crate's default features) `did:web` and `did:webvh`.
/// Exposed on its own for code that resolves DIDs outside a `DIDCommMessaging` -- a
/// DIDComm v1 stack, say, whose services name routing keys as `did:key` URLs.
pub fn default_resolver() -> Box<dyn DIDResolver> {
    // `mut` and the pushes below are only exercised when at least one of the
    // did-web/did-webvh features is on -- harmless either way, so just silence the
    // warning rather than duplicating this list per feature combination.
    #[allow(unused_mut)]
    let mut resolvers: Vec<(&str, Box<dyn DIDResolver>)> = vec![
        ("did:peer:2", Box::new(Peer2) as Box<dyn DIDResolver>),
        ("did:peer:4", Box::new(Peer4) as Box<dyn DIDResolver>),
        ("did:jwk:", Box::new(JwkResolver) as Box<dyn DIDResolver>),
        ("did:key:", Box::new(KeyResolver) as Box<dyn DIDResolver>),
    ];
    #[cfg(feature = "did-webvh")]
    resolvers.push(("did:webvh:", Box::new(DidWebVh) as Box<dyn DIDResolver>));
    #[cfg(feature = "did-web")]
    resolvers.push(("did:web:", Box::new(DidWeb::new()) as Box<dyn DIDResolver>));

    Box::new(PrefixResolver::new(resolvers))
}

/// `did` read again now, past any document held: what an app calls, once for a
/// message, when that message names a key of `did` its document doesn't list
/// (multi-device/1.0, "A receiver of an address"). As JSON, for the bindings:
///
/// - `{"document": {...}, "retryAfterMs": null}`: read again just now, and verified;
/// - `{"document": null, "retryAfterMs": n}`: a `did:webvh` read less than a minute
///   ago, which may be read again in `n` ms (a held-back message may be tried then,
///   for up to 10 minutes from its arrival);
/// - `{"document": null, "retryAfterMs": null}`: a DID whose resolver keeps nothing
///   and so has nothing fresher (a `did:peer`, say).
///
/// An error when the read fails: the host can't be reached, or it serves a log that
/// doesn't continue the one held. Never the document held: a key it doesn't list is
/// never taken while the log can't be read.
pub async fn resolve_did_again(
    did: &str,
) -> Result<serde_json::Value, didcomm_core::resolver::ResolutionError> {
    #[cfg(feature = "did-webvh")]
    if did.starts_with("did:webvh:") {
        return Ok(match didcomm_resolver_webvh::read_again(did).await? {
            didcomm_resolver_webvh::ReadAgain::Read(document) => {
                json!({ "document": document, "retryAfterMs": null })
            }
            didcomm_resolver_webvh::ReadAgain::NotYet { retry_after_ms } => {
                json!({ "document": null, "retryAfterMs": retry_after_ms })
            }
        });
    }
    let document = default_resolver().resolve_fresh(did).await?;
    Ok(json!({ "document": document, "retryAfterMs": null }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_account_of_twenty_trusted_phones_resolves() {
        // Every device trusted and with a credential key naming its Device DID, two
        // recovery keys and a public address: as long as a Wyvrn account's DID gets.
        let ka = "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc";
        let au = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        let endpoint = "https://mediator.wyvrn.app";
        let device = generate_multi_device_did(&[au], &[ka], endpoint).unwrap();
        let credentials: Vec<(&str, &str)> = (0..20).map(|_| (au, device.as_str())).collect();
        let did = generate_multi_device_did_with_recovery_keys(
            &[au; 20],
            &[ka; 20],
            &credentials,
            &[("recovery-1", au), ("recovery-2", au)],
            endpoint,
            &["did:web:id.wyvrn.app:someone"],
            Some("2026-10-12T10:00:00Z"),
            Some("2026-12-07T10:00:00Z"),
        )
        .unwrap();
        assert!(did.len() > 32 * 1024 && did.len() < didcomm_resolver_peer::MAX_PEER_DID_LEN);
        let started = std::time::Instant::now();
        assert!(didcomm_resolver_peer::peer4::resolve(&did).is_ok());
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn generates_a_did_peer_4_with_a_key_agreement_key() {
        let generated = generate_did().unwrap();
        assert!(generated.did.starts_with("did:peer:4"));
        let doc = didcomm_resolver_peer::peer4::resolve(&generated.did).unwrap();
        assert!(doc["keyAgreement"]
            .as_array()
            .is_some_and(|a| !a.is_empty()));
    }

    #[test]
    fn generate_did_with_endpoint_uses_the_given_endpoint() {
        let generated = generate_did_with_endpoint("did:example:mediator").unwrap();
        let doc = didcomm_resolver_peer::peer4::resolve(&generated.did).unwrap();
        assert_eq!(
            doc["service"][0]["serviceEndpoint"]["uri"],
            "did:example:mediator"
        );
    }

    #[test]
    fn generate_multi_device_did_lists_every_given_key() {
        let device_a = X25519KeyPair::random().unwrap();
        let device_b = X25519KeyPair::random().unwrap();
        let trusted_device_auth = Ed25519KeyPair::random().unwrap();

        let did = generate_multi_device_did(
            &[&authentication_public_multikey(&trusted_device_auth)],
            &[
                &key_agreement_public_multikey(&device_a),
                &key_agreement_public_multikey(&device_b),
            ],
            "did:example:mediator",
        )
        .unwrap();

        let doc = didcomm_resolver_peer::peer4::resolve(&did).unwrap();
        assert_eq!(doc["authentication"].as_array().unwrap().len(), 1);
        assert_eq!(doc["keyAgreement"].as_array().unwrap().len(), 2);
        assert_eq!(
            doc["service"][0]["serviceEndpoint"]["uri"],
            "did:example:mediator"
        );
    }

    #[test]
    fn a_multi_device_did_can_name_what_else_it_goes_by_and_is_unchanged_when_it_names_nothing() {
        let auth = authentication_public_multikey(&Ed25519KeyPair::random().unwrap());
        let key_agreement = key_agreement_public_multikey(&X25519KeyPair::random().unwrap());
        let plain =
            generate_multi_device_did(&[&auth], &[&key_agreement], "https://example.com/didcomm")
                .unwrap();
        // Nothing named: the very same DID, so no existing identity moves.
        let unnamed = generate_multi_device_did_also_known_as(
            &[&auth],
            &[&key_agreement],
            "https://example.com/didcomm",
            &[],
        )
        .unwrap();
        assert_eq!(plain, unnamed);

        let named = generate_multi_device_did_also_known_as(
            &[&auth],
            &[&key_agreement],
            "https://example.com/didcomm",
            &["did:web:id.example:alice"],
        )
        .unwrap();
        assert_ne!(plain, named);
        let document = didcomm_resolver_peer::peer4::resolve(&named).unwrap();
        let also_known_as: Vec<&str> = document["alsoKnownAs"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        // (The resolved document also lists the DID's own short form there.)
        assert!(
            also_known_as.contains(&"did:web:id.example:alice"),
            "{also_known_as:?}"
        );
        // Its keys are where they were: the same ids, so the same key ids to send by.
        let unnamed_document = didcomm_resolver_peer::peer4::resolve(&plain).unwrap();
        assert_eq!(document["keyAgreement"].as_array().unwrap().len(), 1);
        let fragment = |doc: &serde_json::Value| {
            doc["keyAgreement"][0]
                .as_str()
                .or(doc["keyAgreement"][0]["id"].as_str())
                .unwrap()
                .rsplit('#')
                .next()
                .unwrap()
                .to_string()
        };
        assert_eq!(fragment(&document), fragment(&unnamed_document));
    }

    #[test]
    fn a_dated_multi_device_did_never_comes_back_to_one_it_was() {
        let auth = authentication_public_multikey(&Ed25519KeyPair::random().unwrap());
        let key_agreement = key_agreement_public_multikey(&X25519KeyPair::random().unwrap());
        let mint = |also_known_as: &[&str], created: Option<&str>, modified: Option<&str>| {
            generate_multi_device_did_dated(
                &[&auth],
                &[&key_agreement],
                "https://example.com/didcomm",
                also_known_as,
                created,
                modified,
            )
            .unwrap()
        };
        // No dates: the very same DID as before there were any, so no existing identity moves.
        assert_eq!(
            mint(&[], None, None),
            generate_multi_device_did(&[&auth], &[&key_agreement], "https://example.com/didcomm")
                .unwrap()
        );

        let created = Some("2026-10-01T09:00:00Z");
        let first = mint(&[], created, Some("2026-10-01T09:00:00Z"));
        let named = mint(
            &["did:web:id.example:alice"],
            created,
            Some("2026-10-12T10:00:00Z"),
        );
        // The name given up again: the same keys, endpoint and names as `first`, at a later time.
        let back = mint(&[], created, Some("2026-10-12T10:05:00Z"));
        assert_ne!(first, named);
        assert_ne!(back, first);

        let document = didcomm_resolver_peer::peer4::resolve(&back).unwrap();
        assert_eq!(document["dateCreated"], "2026-10-01T09:00:00Z");
        assert_eq!(document["dateModified"], "2026-10-12T10:05:00Z");
        // Each term is said to be schema.org's.
        let terms = document["@context"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry.is_object())
            .unwrap();
        assert_eq!(terms["dateCreated"], "https://schema.org/dateCreated");
        assert_eq!(terms["dateModified"], "https://schema.org/dateModified");
        // And it is still a document to send to and from: its keys are where they were.
        let plain = didcomm_resolver_peer::peer4::resolve(&mint(&[], None, None)).unwrap();
        assert_eq!(
            document["keyAgreement"],
            plain["keyAgreement"]
                .as_array()
                .map(|ids| {
                    serde_json::Value::Array(
                        ids.iter()
                            .map(|id| {
                                serde_json::json!(id.as_str().unwrap().replace(
                                    plain["id"].as_str().unwrap(),
                                    document["id"].as_str().unwrap()
                                ))
                            })
                            .collect(),
                    )
                })
                .unwrap()
        );
    }

    #[test]
    fn generate_multi_device_did_allows_no_trusted_device_yet() {
        let device_a = X25519KeyPair::random().unwrap();
        let did = generate_multi_device_did(
            &[],
            &[&key_agreement_public_multikey(&device_a)],
            "did:example:mediator",
        )
        .unwrap();
        let doc = didcomm_resolver_peer::peer4::resolve(&did).unwrap();
        assert!(doc["authentication"]
            .as_array()
            .map(Vec::is_empty)
            .unwrap_or(true));
        assert_eq!(doc["keyAgreement"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn generate_multi_device_did_reproduces_generate_did_with_endpoints_own_did_for_the_same_single_key_pair(
    ) {
        // wyvrn-chat's migration of an existing single-device identity into the
        // multi-device shape depends on this holding: re-minting a document with
        // exactly the same one authentication + one keyAgreement key (and the same
        // endpoint) through the new multi-device path must produce the byte-identical
        // DID generate_did_with_endpoint already produced -- so migrating never needs
        // a from_prior rotation just to keep using the identity's existing address.
        let original = generate_did_with_endpoint("did:example:mediator").unwrap();

        let remade = generate_multi_device_did(
            &[&authentication_public_multikey(&original.verification_key)],
            &[&key_agreement_public_multikey(&original.key_agreement_key)],
            "did:example:mediator",
        )
        .unwrap();

        assert_eq!(remade, original.did);
    }

    #[test]
    fn setup_default_can_pack_and_unpack_to_itself() {
        // Not a realistic scenario (packing a message to your own DID), but it proves
        // setup_default's resolver + secrets wiring is internally consistent: the
        // did:peer:4 it generates resolves to a document whose key-agreement key
        // matches the secret it registered.
        let generated = generate_did().unwrap();
        let dmp = setup_default(&generated);

        pollster::block_on(async {
            let packed = dmp
                .pack(
                    &json!({"type": "https://didcomm.org/basicmessage/2.0/message", "body": {}}),
                    &generated.did,
                    None,
                )
                .await
                .unwrap();
            let unpacked = dmp.unpack(&packed.message).await.unwrap();
            assert_eq!(
                unpacked.message().unwrap()["type"],
                "https://didcomm.org/basicmessage/2.0/message"
            );
        });
    }

    #[test]
    fn a_dated_multi_device_did_is_one_to_pack_to_and_unpack_as() {
        let mut generated = generate_did().unwrap();
        generated.did = generate_multi_device_did_dated(
            &[&authentication_public_multikey(&generated.verification_key)],
            &[&key_agreement_public_multikey(&generated.key_agreement_key)],
            "did:example:mediator",
            &[],
            Some("2026-10-01T09:00:00Z"),
            Some("2026-10-12T10:05:00Z"),
        )
        .unwrap();
        let dmp = setup_default(&generated);

        pollster::block_on(async {
            let message =
                json!({"type": "https://didcomm.org/basicmessage/2.0/message", "body": {}});
            let packed = dmp
                .pack(&message, &generated.did, Some(&generated.did))
                .await
                .unwrap();
            let unpacked = dmp.unpack(&packed.message).await.unwrap();
            assert_eq!(
                unpacked.message().unwrap()["type"],
                "https://didcomm.org/basicmessage/2.0/message"
            );
        });
    }

    #[test]
    fn two_who_have_seen_each_others_long_form_can_send_between_short_forms() {
        let alice = generate_did().unwrap();
        let bob = generate_did().unwrap();
        let knows = |generated: &GeneratedDid, other: &GeneratedDid| {
            let mut dmp = setup_default(generated);
            let short_forms = didcomm_resolver_peer::peer4::ShortForms::default();
            short_forms.remember(&other.did).unwrap();
            short_forms.remember(&generated.did).unwrap();
            let resolver = std::mem::replace(&mut dmp.resolver, default_resolver());
            dmp.resolver = Box::new(short_forms.resolving_over(resolver));
            (dmp, short_forms)
        };
        let (alice_dmp, alice_short_forms) = knows(&alice, &bob);
        let (bob_dmp, _) = knows(&bob, &alice);
        let alice_short = alice_short_forms.remember(&alice.did).unwrap();
        let bob_short = alice_short_forms.remember(&bob.did).unwrap();

        pollster::block_on(async {
            let message =
                json!({"type": "https://didcomm.org/basicmessage/2.0/message", "body": {}});
            let short = alice_dmp
                .pack_direct(&message, &bob_short, Some(&alice_short))
                .await
                .unwrap()
                .message;
            let long = alice_dmp
                .pack_direct(&message, &bob.did, Some(&alice.did))
                .await
                .unwrap()
                .message;
            assert!(
                short.len() * 3 < long.len(),
                "{} vs {}",
                short.len(),
                long.len()
            );

            let unpacked = bob_dmp.unpack(&short).await.unwrap();
            assert_eq!(
                unpacked.sender_kid.as_deref(),
                Some(format!("{alice_short}#key-2").as_str())
            );
            assert_eq!(unpacked.recipient_kid, format!("{bob_short}#key-2"));
            assert_eq!(unpacked.message().unwrap()["from"], alice_short.as_str());

            // Someone who never saw Alice's long form can't tell who sent it.
            assert!(setup_default(&bob).unpack(&short).await.is_err());
        });
    }

    #[test]
    fn an_authcrypt_naming_a_huge_did_key_as_its_sender_is_refused_at_once() {
        // security review 2026-12 (re-review), LIB-R1: a stranger's authcrypt whose
        // skid/apu is a did:key of hundreds of kilobytes was resolved, base58 and
        // all, before anything was decrypted. Under the DID limit (the did:key's own
        // limit catches it) and over it (the resolvers' common limit does).
        use didcomm_multiformats::multibase;
        let alice = generate_did().unwrap();
        let bob = generate_did().unwrap();
        pollster::block_on(async {
            let message =
                json!({"type": "https://didcomm.org/basicmessage/2.0/message", "body": {}});
            let sender = setup_default(&alice);
            let packed = sender
                .packaging
                .pack(
                    &sender.crypto,
                    sender.resolver.as_ref(),
                    &sender.secrets,
                    message.to_string().as_bytes(),
                    &[&bob.did],
                    Some(&alice.did),
                    didcomm_core::crypto::Encoding::Json,
                )
                .await
                .unwrap();
            for length in [60_000, 200_000] {
                let skid = format!("did:key:z6Mk{}#x", "2".repeat(length));
                let mut jwe: serde_json::Value = serde_json::from_slice(&packed).unwrap();
                let protected = multibase::decode(jwe["protected"].as_str().unwrap()).unwrap();
                let mut protected: serde_json::Value = serde_json::from_slice(&protected).unwrap();
                protected["skid"] = json!(skid);
                protected["apu"] = json!(multibase::encode(&skid));
                jwe["protected"] = json!(multibase::encode(protected.to_string()));
                let forged = serde_json::to_vec(&jwe).unwrap();

                // Refused for its length, before any base58 (which would take
                // seconds at these sizes, and then fail on the codec instead).
                let error = setup_default(&bob).unpack(&forged).await.unwrap_err();
                assert!(
                    error.to_string().contains("longer than any"),
                    "{length}: {error}"
                );
            }
        });
    }
}
