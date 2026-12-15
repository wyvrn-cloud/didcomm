//! `V1DIDCommMessaging`, mirroring `didcomm_messaging.v1.messaging`: the DID-based
//! layer on top of [`V1PackagingService`] -- resolving a recipient DID to its
//! `recipientKeys`/`routingKeys` (DIDComm v1's own service shape, see
//! [`didcomm_diddoc::Service::didcomm_v1_endpoint`]) and wrapping in
//! `routing/1.0/forward` envelopes per mediator hop, the v1 equivalent of what
//! [`didcomm_core::routing::RoutingService`] does for v2 (a different, older wire
//! format, but the same idea: wrap once per layer of mediation).

use askar_crypto::{alg::ed25519::Ed25519KeyPair, repr::KeyPublicBytes};
use didcomm_core::crypto::{multikey_bytes_from_verification_method, SecretsManager};
use didcomm_core::resolver::{DIDResolver, ResolutionError};
use didcomm_diddoc::{DidDocError, DidDocument, VerificationMethod};
use didcomm_multiformats::multibase;
use serde_json::{json, Value};

use crate::packaging::{V1PackagingService, V1SecretKey, V1UnpackResult};
use crate::V1Error;

/// Errors from [`V1DIDCommMessaging::pack`]/[`unpack`](V1DIDCommMessaging::unpack).
#[derive(Debug, thiserror::Error)]
pub enum V1MessagingError {
    #[error(transparent)]
    Resolution(#[from] ResolutionError),
    #[error(transparent)]
    DidDoc(#[from] DidDocError),
    #[error(transparent)]
    Crypto(#[from] didcomm_core::crypto::CryptoServiceError),
    #[error(transparent)]
    V1(#[from] V1Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Askar(#[from] askar_crypto::Error),
    #[error(transparent)]
    Multibase(#[from] multibase::DecodeError),
    #[error("unable to send message to DID {0}: no DIDComm v1 service found")]
    NoV1Service(String),
    #[error("unable to send message to endpoint {0}")]
    UnsupportedEndpoint(String),
    #[error("no sender key found for kid {0}")]
    NoSenderKey(String),
    /// The recipient's service lists more than [`MAX_ROUTING_KEYS`] distinct
    /// routing keys, each one more forward around the message: refused before any is
    /// resolved or wrapped (security review WYV-66).
    #[error("the service lists {0} routing keys; at most {MAX_ROUTING_KEYS} are followed")]
    TooManyRoutingKeys(usize),
}

/// The most distinct routing keys followed: each is one more `forward` layer (and
/// a v1 route is one service's list, so this is also the most layers). A real
/// mediator lists one or two. The same cap as didcomm-core's per-hop one.
pub const MAX_ROUTING_KEYS: usize = didcomm_core::routing::MAX_ROUTING_KEYS_PER_HOP;

/// `keys` with repeats dropped (the first place kept): wrapping twice for one key
/// only costs a layer, so the route is kept rather than refused. More than
/// [`MAX_ROUTING_KEYS`] is refused.
fn distinct_routing_keys(keys: &[String]) -> Result<Vec<String>, V1MessagingError> {
    let mut distinct: Vec<String> = Vec::with_capacity(keys.len().min(MAX_ROUTING_KEYS + 1));
    for key in keys {
        if !distinct.contains(key) {
            distinct.push(key.clone());
        }
    }
    if distinct.len() > MAX_ROUTING_KEYS {
        return Err(V1MessagingError::TooManyRoutingKeys(distinct.len()));
    }
    Ok(distinct)
}

/// Resolved recipient information for sending a v1 message, mirroring `Target` in
/// Python. `recipient_keys`/`routing_keys` are already-dereferenced kids (bare base58
/// verkeys), not DID URLs.
#[derive(Debug, Clone)]
pub struct Target {
    pub recipient_keys: Vec<String>,
    pub routing_keys: Vec<String>,
    pub endpoint: String,
    /// Name the recipient in the forward to its mediator as a bare verkey rather
    /// than a `did:key`: as the recipient names its own key. Mediators match a
    /// forward's `to` as text: a Credo mediator only against bare verkeys, an
    /// ACA-Py one (a public one tested 2026-12-15 among them) against the text the key was
    /// registered as, which is a `did:key` from anyone who names keys so.
    pub forward_to_verkey: bool,
}

/// Either a DID to resolve, or an already-resolved [`Target`] (e.g. cached from an
/// earlier resolution) -- mirrors Python's `Union[str, Target]` parameter to `pack`.
pub enum PackTo<'a> {
    Did(&'a str),
    Target(Target),
}

/// The result of packing a v1 message: the bytes to send, and the endpoint to send
/// them to.
#[derive(Debug, Clone)]
pub struct V1PackResult {
    pub message: Vec<u8>,
    pub target_endpoint: String,
}

fn vm_to_v1_kid(vm: &VerificationMethod) -> Result<String, V1MessagingError> {
    let key_bytes = multikey_bytes_from_verification_method(vm)
        .map_err(didcomm_core::crypto::CryptoServiceError::from)?;
    Ok(multibase::encode_base58btc(key_bytes))
}

/// Dereferences a key reference from a service's `recipientKeys`/
/// `routingKeys` list to its v1 kid -- a local `#fragment` (or one
/// explicitly qualified with `doc`'s own DID) resolves against `doc`
/// directly, anything else (e.g. a `did:key:...` URI, the shape a real
/// wallet's own service actually uses for both fields) is independently
/// resolved. Both fields share this logic: an earlier version only applied
/// it to `routing_keys`, leaving `recipient_keys` local-only, which broke
/// resolving any real-world document (including this workspace's own
/// generated ones, once they started emitting absolute `did:key:`
/// recipientKeys to match observed real-wallet documents) whose
/// recipientKeys use the same absolute shape routingKeys already handled.
async fn vm_ref_to_v1_kid(
    resolver: &dyn DIDResolver,
    doc: &DidDocument,
    key_ref: &str,
) -> Result<String, V1MessagingError> {
    let is_local = key_ref.starts_with('#') || key_ref.split('#').next() == Some(doc.id.as_str());
    let vm = if is_local {
        doc.dereference_verification_method(key_ref)
            .ok_or_else(|| V1MessagingError::NoV1Service(key_ref.to_string()))?
    } else {
        resolver
            .resolve_and_dereference_verification_method(key_ref)
            .await?
    };
    vm_to_v1_kid(&vm)
}

async fn did_to_target(resolver: &dyn DIDResolver, did: &str) -> Result<Target, V1MessagingError> {
    let doc = resolver.resolve_and_parse(did).await?;
    let service = doc
        .service
        .iter()
        .find_map(|s| s.didcomm_v1_endpoint())
        .ok_or_else(|| V1MessagingError::NoV1Service(did.to_string()))?;

    let forward_to_verkey = service
        .recipient_keys
        .first()
        .is_some_and(|key_ref| names_key_as_verkey(&doc, key_ref));
    let mut recipient_keys = Vec::with_capacity(service.recipient_keys.len());
    for recipient_key in &service.recipient_keys {
        recipient_keys.push(vm_ref_to_v1_kid(resolver, &doc, recipient_key).await?);
    }

    let mut routing_keys = Vec::new();
    for routing_key in &distinct_routing_keys(&service.routing_keys)? {
        routing_keys.push(vm_ref_to_v1_kid(resolver, &doc, routing_key).await?);
    }

    let endpoint = service.service_endpoint;
    if !endpoint.starts_with("http") && !endpoint.starts_with("ws") {
        return Err(V1MessagingError::UnsupportedEndpoint(endpoint));
    }

    Ok(Target {
        recipient_keys,
        routing_keys,
        endpoint,
        forward_to_verkey,
    })
}

/// Whether `doc` names the key `key_ref` points at as a bare base58 verkey: the
/// reference is one (not a `did:key`), or the method it names holds the key as
/// `publicKeyBase58` (as Credo's DID documents do), not as a multikey or JWK.
fn names_key_as_verkey(doc: &DidDocument, key_ref: &str) -> bool {
    if !key_ref.contains(':') && !key_ref.starts_with('#') {
        return true;
    }
    let is_local = key_ref.starts_with('#') || key_ref.split('#').next() == Some(doc.id.as_str());
    is_local
        && doc
            .dereference_verification_method(key_ref)
            .is_some_and(|vm| vm.public_key_base58.is_some())
}

fn kid_to_public_key(kid: &str) -> Result<Ed25519KeyPair, V1MessagingError> {
    let bytes = crate::decode_verkey(kid)?;
    Ok(Ed25519KeyPair::from_public_bytes(&bytes)?)
}

/// A `routing/1.0/forward` of `message` to the key `to` (a bare base58 verkey), which
/// it names as a bare verkey (`as_verkey`) or a `did:key`. RFC 0094 shows a bare
/// verkey. Mediators match `to` as text and drop a forward they don't recognise
/// with a 200: a Credo mediator only knows bare verkeys, an ACA-Py one (a
/// public one, tested 2026-12-15) the text the key was registered as. So `to` is
/// named as the recipient names its own key ([`Target::forward_to_verkey`]).
fn forward_wrap(to: &str, as_verkey: bool, message: &[u8]) -> Result<Vec<u8>, V1MessagingError> {
    let message_json: Value = serde_json::from_slice(message)?;
    let to_bytes = crate::decode_verkey(to)?;
    let to = if as_verkey {
        multibase::encode_base58btc(&to_bytes)
    } else {
        format!(
            "did:key:z{}",
            multibase::encode_base58btc(didcomm_multiformats::multicodec::wrap(
                didcomm_multiformats::multicodec::ED25519_PUB,
                &to_bytes
            ))
        )
    };
    let forward = json!({
        "@id": uuid::Uuid::new_v4().to_string(),
        "@type": "https://didcomm.org/routing/1.0/forward",
        "to": to,
        "msg": message_json,
    });
    Ok(serde_json::to_vec(&forward)?)
}

/// Main entry point for DIDComm v1 messaging, mirroring `V1DIDCommMessaging`: owns a
/// resolver and delegates crypto/secrets to a [`V1PackagingService`].
pub struct V1DIDCommMessaging<S: SecretsManager<SecretKey = V1SecretKey>> {
    pub secrets: S,
    pub resolver: Box<dyn DIDResolver>,
    pub packaging: V1PackagingService,
}

impl<S: SecretsManager<SecretKey = V1SecretKey>> V1DIDCommMessaging<S> {
    pub fn new(secrets: S, resolver: Box<dyn DIDResolver>) -> Self {
        Self {
            secrets,
            resolver,
            packaging: V1PackagingService,
        }
    }

    /// Pack a message for `to` (a DID to resolve, or an already-resolved [`Target`]),
    /// optionally authenticated by `frm` (a DID or a bare kid).
    pub async fn pack(
        &self,
        message: &[u8],
        to: PackTo<'_>,
        frm: Option<&str>,
    ) -> Result<V1PackResult, V1MessagingError> {
        let target = match to {
            PackTo::Did(did) => did_to_target(self.resolver.as_ref(), did).await?,
            PackTo::Target(target) => target,
        };

        let sender_kid = match frm {
            Some(frm) if frm.starts_with("did:") => {
                let sender_target = did_to_target(self.resolver.as_ref(), frm).await?;
                Some(
                    sender_target
                        .recipient_keys
                        .into_iter()
                        .next()
                        .ok_or_else(|| V1MessagingError::NoV1Service(frm.to_string()))?,
                )
            }
            Some(frm) => Some(frm.to_string()),
            None => None,
        };
        let sender_secret = match &sender_kid {
            Some(kid) => Some(
                self.secrets
                    .get_secret_by_kid(kid)
                    .await
                    .ok_or_else(|| V1MessagingError::NoSenderKey(kid.clone()))?,
            ),
            None => None,
        };

        let recipient_keys = target
            .recipient_keys
            .iter()
            .map(|k| kid_to_public_key(k))
            .collect::<Result<Vec<_>, _>>()?;
        let mut packed = self
            .packaging
            .pack(&recipient_keys, sender_secret.as_ref(), message)?;

        if !target.routing_keys.is_empty() {
            let mut forward_to = target.recipient_keys[0].clone();
            // The recipient's key as it names it; a mediator's (further hops) as a did:key.
            let mut as_verkey = target.forward_to_verkey;
            for routing_key in &distinct_routing_keys(&target.routing_keys)? {
                let wrapped = forward_wrap(&forward_to, as_verkey, &packed)?;
                let key = kid_to_public_key(routing_key)?;
                packed = self.packaging.pack(&[key], None, &wrapped)?;
                forward_to = routing_key.clone();
                as_verkey = false;
            }
        }

        Ok(V1PackResult {
            message: packed,
            target_endpoint: target.endpoint,
        })
    }

    /// Unpack a received v1 message.
    pub async fn unpack(&self, encoded_message: &[u8]) -> Result<V1UnpackResult, V1MessagingError> {
        Ok(self
            .packaging
            .unpack(&self.secrets, encoded_message)
            .await?)
    }
}
