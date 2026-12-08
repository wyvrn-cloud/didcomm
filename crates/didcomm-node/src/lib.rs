//! Node.js (napi-rs) bindings for `wyvrn-didcomm`, published as `didcomm-node` -- the
//! Node-side equivalent of `didcomm-quickstart`'s "hit the ground running" flow:
//!
//! ```js
//! const { generateDid, DidcommMessaging } = require("didcomm-node");
//!
//! const me = generateDid();
//! const dmp = DidcommMessaging.setupDefault(me);
//!
//! const packed = await dmp.pack({ type: "https://didcomm.org/basicmessage/2.0/message", body: { content: "hi" } }, someOtherDid);
//! // packed.message is a Buffer ready to send; packed.targetServices tells you where
//!
//! const unpacked = await dmp.unpack(receivedBytes);
//! console.log(unpacked.message); // a plain JS object, not a JSON string
//! ```
//!
//! Like the Rust `didcomm-quickstart` crate this wraps, the point isn't that this is the
//! *only* way to use the library from Node -- napi-rs's generated `.d.ts` covers this
//! crate's full public surface, so once an application's needs outgrow
//! `generateDid`/`setupDefault`'s fixed defaults, its `DidcommMessaging` methods
//! (`pack`/`unpack`) work the same way against a resolver/secrets setup built by hand in
//! Rust and exposed the same way, if this crate grows that surface later.
//!
//! Unlike `didcomm-wasm`, this is a native addon (no wasm32 Send-future limitation, no
//! wasm-targeting bug in `didwebvh-rs`), so it depends on `didcomm-quickstart` with its
//! default features -- `did:web` and `did:webvh` both work here.

use std::sync::Arc;

use askar_crypto::{
    alg::{ed25519::Ed25519KeyPair, x25519::X25519KeyPair},
    jwk::{FromJwk, ToJwk},
};
use didcomm_core::messaging::{HeaderPolicy, SenderPrivacy};
use didcomm_quickstart::{DefaultDIDCommMessaging, GeneratedDid as CoreGeneratedDid};
use napi::bindgen_prelude::*;
use napi_derive::napi;

fn to_napi_err(e: impl std::fmt::Display) -> napi::Error {
    napi::Error::from_reason(e.to_string())
}

/// A freshly generated `did:peer:4` and its raw key material (as JWK JSON strings, so
/// they're plain, storable data rather than opaque handles) -- the Node-facing mirror of
/// [`didcomm_quickstart::GeneratedDid`].
#[napi]
pub struct GeneratedDid {
    did: String,
    verification_secret_jwk: String,
    key_agreement_secret_jwk: String,
}

#[napi]
impl GeneratedDid {
    #[napi(getter)]
    pub fn did(&self) -> String {
        self.did.clone()
    }

    #[napi(getter, js_name = "verificationSecretJwk")]
    pub fn verification_secret_jwk(&self) -> String {
        self.verification_secret_jwk.clone()
    }

    #[napi(getter, js_name = "keyAgreementSecretJwk")]
    pub fn key_agreement_secret_jwk(&self) -> String {
        self.key_agreement_secret_jwk.clone()
    }
}

/// Generate a fresh `did:peer:4`, ready to hand to
/// [`DidcommMessaging.setupDefault`](DidcommMessaging::setup_default). Mirrors
/// `didcomm_quickstart::generate_did`.
#[napi(js_name = "generateDid")]
pub fn generate_did() -> napi::Result<GeneratedDid> {
    generated_did_from_core(didcomm_quickstart::generate_did().map_err(to_napi_err)?)
}

/// Like [`generate_did`], but with a caller-chosen `serviceEndpoint.uri` instead of the
/// unset-transport placeholder -- for a DID meant to be directly reachable, or routed
/// through a specific mediator (that mediator's own DID as the endpoint). Mirrors
/// `didcomm_quickstart::generate_did_with_endpoint`.
#[napi(js_name = "generateDidWithEndpoint")]
pub fn generate_did_with_endpoint(endpoint_uri: String) -> napi::Result<GeneratedDid> {
    generated_did_from_core(
        didcomm_quickstart::generate_did_with_endpoint(&endpoint_uri).map_err(to_napi_err)?,
    )
}

/// The identity [`generate_did_with_endpoint`] made, back from the two secret JWKs it
/// gave (`verificationSecretJwk`, `keyAgreementSecretJwk`), with `endpointUri` as its
/// service: the same keys and endpoint always give the same `did:peer:4`. For an app
/// that stores its keys and must keep its DID across restarts; a new endpoint (a
/// mediator's routing DID, say) gives the same keys' DID there. Mirrors
/// `didcomm_quickstart::did_for_keys`.
#[napi(js_name = "restoreDid")]
pub fn restore_did(
    verification_secret_jwk: String,
    key_agreement_secret_jwk: String,
    endpoint_uri: String,
) -> napi::Result<GeneratedDid> {
    let verification_key =
        Ed25519KeyPair::from_jwk(&verification_secret_jwk).map_err(to_napi_err)?;
    let key_agreement_key =
        X25519KeyPair::from_jwk(&key_agreement_secret_jwk).map_err(to_napi_err)?;
    let did =
        didcomm_quickstart::did_for_keys(&verification_key, &key_agreement_key, &endpoint_uri)
            .map_err(to_napi_err)?;
    generated_did_from_core(CoreGeneratedDid {
        did,
        verification_key,
        key_agreement_key,
    })
}

fn generated_did_from_core(generated: CoreGeneratedDid) -> napi::Result<GeneratedDid> {
    let verification_secret_jwk = generated
        .verification_key
        .to_jwk_secret(None)
        .map_err(to_napi_err)?;
    let key_agreement_secret_jwk = generated
        .key_agreement_key
        .to_jwk_secret(None)
        .map_err(to_napi_err)?;
    Ok(GeneratedDid {
        did: generated.did,
        verification_secret_jwk: String::from_utf8(verification_secret_jwk.to_vec())
            .map_err(to_napi_err)?,
        key_agreement_secret_jwk: String::from_utf8(key_agreement_secret_jwk.to_vec())
            .map_err(to_napi_err)?,
    })
}

/// One entry of [`PackResult::target_services`]: a resolved DIDComm v2 service endpoint
/// to actually deliver the packed message to.
#[napi(object)]
pub struct TargetService {
    pub uri: String,
    pub accept: Vec<String>,
    #[napi(js_name = "routingKeys")]
    pub routing_keys: Vec<String>,
}

/// Return value of [`DidcommMessaging::pack`].
#[napi(object)]
pub struct PackResult {
    pub message: Buffer,
    #[napi(js_name = "targetServices")]
    pub target_services: Vec<TargetService>,
}

/// Return value of [`DidcommMessaging::unpack`].
#[napi(object)]
pub struct UnpackResult {
    /// A plain JS value (not a JSON string).
    pub message: serde_json::Value,
    pub encrypted: bool,
    pub authenticated: bool,
    /// It came encrypted to this agent, or is a bare signed message whose `to`
    /// names one of its DIDs. A bare signed message to someone else is `false`,
    /// not `authenticated` and has no `authenticatedAs`, though `signerKid`
    /// verified (security review 2026-12, LIB-3).
    #[napi(js_name = "addressedToMe")]
    pub addressed_to_me: bool,
    #[napi(js_name = "recipientKid")]
    pub recipient_kid: String,
    #[napi(js_name = "senderKid")]
    pub sender_kid: Option<String>,
    /// The sender was hidden from the recipient's mediator: the message came as
    /// anoncrypt(authcrypt(plaintext)), `senderKid` the inner layer's.
    #[napi(js_name = "senderProtected")]
    pub sender_protected: bool,
    /// The key that signed it, for a signed message (security review WYV-59).
    #[napi(js_name = "signerKid")]
    pub signer_kid: Option<String>,
    /// The one DID it proves it is from: the authcrypt sender's, else the
    /// signer's of a message addressed to this agent. What to act on, rather than
    /// `authenticated` alone.
    #[napi(js_name = "authenticatedAs")]
    pub authenticated_as: Option<String>,
    /// More than 300 s past its `expires_time`. Returned all the same (DIDComm v2.1:
    /// expiry is the sender's to act on); the handler decides what that means.
    pub expired: bool,
    /// Its `expires_time` isn't an integer of epoch seconds: malformed, for an
    /// `e.p.msg` problem-report.
    #[napi(js_name = "expiresTimeInvalid")]
    pub expires_time_invalid: bool,
}

/// A ready-to-use DIDComm v2 messaging instance. Mirrors
/// A verified `from_prior` (DIDComm v2.1, DID Rotation), from
/// [`DidcommMessaging::verify_rotation`]: `newDid` is `null` when the JWT has no `sub`
/// ("Ending a Relationship"), and the relationship with `priorDid` is to be ended.
#[napi(object, use_nullable = true)]
pub struct RotationResult {
    #[napi(js_name = "priorDid")]
    pub prior_did: String,
    #[napi(js_name = "newDid")]
    pub new_did: Option<String>,
    /// When it was made, Unix seconds.
    pub iat: i64,
}

/// Read `did` again now, past the document held: once for a message naming a key
/// its document doesn't list. JSON text, `{"document", "retryAfterMs"}`; see
/// `didcomm_quickstart::resolve_did_again`. At most once a minute per `did:webvh`;
/// rejects when the read fails.
#[napi(js_name = "resolveDidAgain")]
pub async fn resolve_did_again(did: String) -> napi::Result<String> {
    didcomm_quickstart::resolve_did_again(&did)
        .await
        .map(|answer| answer.to_string())
        .map_err(to_napi_err)
}

/// `didcomm_core::messaging::DIDCommMessaging`, specialized to the `askar-crypto` backend
/// and the default resolver set (`did:peer:2`, `did:peer:4`, `did:jwk`, `did:web`,
/// `did:webvh`).
#[napi]
pub struct DidcommMessaging {
    inner: Arc<DefaultDIDCommMessaging>,
}

#[napi]
impl DidcommMessaging {
    /// Wire up a default `DidcommMessaging` from a [`GeneratedDid`]. Mirrors
    /// `didcomm_quickstart::setup_default`.
    #[napi(factory, js_name = "setupDefault")]
    pub fn setup_default(generated: &GeneratedDid) -> napi::Result<DidcommMessaging> {
        let key_agreement_key =
            X25519KeyPair::from_jwk(&generated.key_agreement_secret_jwk).map_err(to_napi_err)?;
        let verification_key =
            Ed25519KeyPair::from_jwk(&generated.verification_secret_jwk).map_err(to_napi_err)?;
        let core_generated = CoreGeneratedDid {
            did: generated.did.clone(),
            verification_key,
            key_agreement_key,
        };
        let dmp = didcomm_quickstart::setup_default(&core_generated);
        Ok(DidcommMessaging {
            inner: Arc::new(dmp),
        })
    }

    /// `true` packs messages exactly as given -- the same plaintext
    /// `didcomm-messaging-python` produces. `false` (the default) fills in a missing
    /// `id`, `from` (authcrypt only), `to` and `created_time`, and refuses a `from` or
    /// `to` that contradicts the `pack` call (see `didcomm_core::messaging::HeaderPolicy`).
    #[napi(getter, js_name = "verbatimHeaders")]
    pub fn verbatim_headers(&self) -> bool {
        self.inner.header_policy() == HeaderPolicy::Verbatim
    }

    #[napi(setter, js_name = "verbatimHeaders")]
    pub fn set_verbatim_headers(&self, verbatim: bool) {
        self.inner.set_header_policy(if verbatim {
            HeaderPolicy::Verbatim
        } else {
            HeaderPolicy::Complete
        });
    }

    /// Pack a message (a plain JS value, not a JSON string) to a recipient DID,
    /// optionally authenticated by a sender DID/kid. `senderPrivacy`: `"standard"`
    /// (the default, authcrypt) or `"protected"`, which wraps an authcrypted message
    /// in anoncrypt to the same recipient so that its mediator can't read the sender
    /// (anoncrypt(authcrypt(plaintext))). Changes nothing without `frm`.
    #[napi]
    pub async fn pack(
        &self,
        message: serde_json::Value,
        to: String,
        frm: Option<String>,
        sender_privacy: Option<String>,
    ) -> napi::Result<PackResult> {
        let privacy: SenderPrivacy = sender_privacy
            .as_deref()
            .unwrap_or("standard")
            .parse()
            .map_err(napi::Error::from_reason)?;
        let inner = self.inner.clone();
        let result = inner
            .pack_with_privacy(&message, &to, frm.as_deref(), privacy)
            .await
            .map_err(to_napi_err)?;

        Ok(PackResult {
            message: result.message.into(),
            target_services: result
                .target_services
                .into_iter()
                .map(|service| TargetService {
                    uri: service.uri,
                    accept: service.accept,
                    routing_keys: service.routing_keys,
                })
                .collect(),
        })
    }

    /// Sign a `from_prior` DID rotation JWT (multi-device/1.0 Key Rotation): `sub` is
    /// `newDid`, `iss` is `priorDid`, signed by `signingSecretJwk` (an Ed25519 JWK)
    /// under `signingKid`, an `authentication` key the *prior* DID's own document
    /// lists. `iatSeconds` is Unix seconds (see
    /// `didcomm_core::rotation::build_from_prior`). As `didcomm-wasm`'s `buildFromPrior`.
    #[napi(js_name = "buildFromPrior")]
    pub async fn build_from_prior(
        &self,
        prior_did: String,
        new_did: String,
        signing_secret_jwk: String,
        signing_kid: String,
        iat_seconds: i64,
    ) -> napi::Result<String> {
        let inner = self.inner.clone();
        let key = Ed25519KeyPair::from_jwk(&signing_secret_jwk).map_err(to_napi_err)?;
        let signing_key = didcomm_crypto_askar::AskarSigningKey::new(signing_kid, key);
        didcomm_core::rotation::build_from_prior(
            &inner.crypto,
            &prior_did,
            &new_did,
            &signing_key,
            iat_seconds,
        )
        .await
        .map_err(to_napi_err)
    }

    /// Verify a `from_prior` JWT (DIDComm v2.1, DID Rotation: EdDSA, ES256 or ES256K by
    /// the key's type), resolving its `iss` through this instance's resolver to check
    /// the signing key is one of the prior DID's `authentication` keys. Also takes one
    /// that ends the relationship (no `sub`): then `newDid` is `null`. Rejects if it
    /// is malformed or doesn't verify. As `didcomm-wasm`'s `verifyRotation`.
    #[napi(js_name = "verifyRotation")]
    pub async fn verify_rotation(&self, jwt: String) -> napi::Result<RotationResult> {
        let inner = self.inner.clone();
        let verified =
            didcomm_core::rotation::verify_rotation(&inner.crypto, inner.resolver.as_ref(), &jwt)
                .await
                .map_err(to_napi_err)?;
        Ok(RotationResult {
            prior_did: verified.prior_did,
            new_did: verified.new_did,
            iat: verified.iat,
        })
    }

    /// Unpack a received message.
    #[napi]
    pub async fn unpack(&self, encoded: Buffer) -> napi::Result<UnpackResult> {
        let inner = self.inner.clone();
        let result = inner
            .unpack_verified(encoded.as_ref())
            .await
            .map_err(to_napi_err)?;
        let message = result.message().map_err(to_napi_err)?;

        Ok(UnpackResult {
            message,
            encrypted: result.encrypted,
            authenticated: result.authenticated,
            addressed_to_me: result.addressed_to_me,
            authenticated_as: result.authenticated_as().map(str::to_string),
            recipient_kid: result.recipient_kid,
            sender_kid: result.sender_kid,
            sender_protected: result.sender_protected,
            signer_kid: result.signer_kid,
            expired: result.expired,
            expires_time_invalid: result.expires_time_invalid,
        })
    }
}
