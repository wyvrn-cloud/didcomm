//! `DIDResolver` trait and `PrefixResolver`, mirroring `didcomm_messaging.resolver`.
//!
//! Resolving a DID is inherently an `async` operation for most real DID methods
//! (`did:web`, `did:webvh`, ... all need a network fetch) even though the ones
//! implemented so far (`did:peer:2`) don't -- so the trait is `async` from the start
//! rather than becoming a breaking change later. `async-trait` is used for the trait
//! object support `PrefixResolver` needs (dynamic dispatch over a mix of resolvers);
//! revisit if/when native `async fn` in dyn-safe traits covers this without it.
//!
//! The trait (and `PrefixResolver`'s impl of it) is defined twice, gated by
//! `target_arch`, rather than once: on native targets it's `Send + Sync` (needed for
//! e.g. `wyvrn-mediator-service` to hold one across `tokio::spawn`ed tasks), but
//! `wasm32-unknown-unknown` can't offer that for a resolver that does real network
//! I/O -- `reqwest`'s wasm implementation goes through JS `Promise`/`JsFuture`, which
//! aren't (and can't be) `Send`, since wasm is single-threaded and JS values can't
//! cross real threads. `didcomm-resolver-web`'s `DidWeb` is the one resolver this
//! actually affects (found by tracing every real `impl DIDResolver` in the
//! workspace -- `Peer2`/`Peer4`/`JwkResolver` do no I/O, so their futures are
//! trivially `Send` regardless of target and need no such split themselves).
//! `PrefixResolver` aggregates whichever resolvers are registered, so it needs the
//! same relaxation transitively once `DidWeb` might be one of them. Two full trait
//! definitions is more repetition than a clever `cfg_attr` trick would need, but this
//! trait is small (~40 lines) and the duplication is easy to keep in sync by eye --
//! not worth extra macro machinery for.

use async_trait::async_trait;
use didcomm_diddoc::{DidDocError, DidDocument, Resource, VerificationMethod};
use serde_json::Value;

/// Errors resolving or dereferencing a DID.
#[derive(Debug, thiserror::Error)]
pub enum ResolutionError {
    #[error("no resolver registered for DID: {0}")]
    MethodNotSupported(String),
    #[error("error resolving DID: {0}")]
    Resolution(String),
    #[error("error parsing resolved DID document: {0}")]
    DidDoc(#[from] DidDocError),
    #[error("DID URL must be absolute (include a DID), got: {0}")]
    RelativeDidUrl(String),
    #[error("resource not found for DID URL: {0}")]
    NotFound(String),
    #[error("resource is not a verification method: {0}")]
    NotAVerificationMethod(String),
    /// The [fetch gate](set_fetch_gate) refused to let a resolver go to the network
    /// for this DID (a server's per-address budget for unauthenticated senders, say):
    /// not a fault of the DID. A server answers it with HTTP 429 or an
    /// `e.p.me.res` problem-report (DIDComm v2.1, Problem Reports: scope `e.p`,
    /// descriptor `me.res`, "a required resource is inadequate or unavailable"),
    /// never by dropping the message unanswered.
    #[error("fetching {did} was refused: {reason}")]
    FetchRefused { did: String, reason: String },
}

impl ResolutionError {
    /// Whether this is [`ResolutionError::FetchRefused`].
    pub fn is_fetch_refused(&self) -> bool {
        matches!(self, Self::FetchRefused { .. })
    }
}

/// Asked before a resolver fetches a DID over the network (did:web's `did.json`,
/// did:webvh's log), never for one it answers from its cache or locally. `Err` with
/// a reason refuses the fetch: the resolution fails with
/// [`ResolutionError::FetchRefused`], which is not cached as a failed lookup.
///
/// This is the hook for a server to charge fetches made on behalf of
/// unauthenticated senders against a budget per client address (security review
/// WYV-73): the sender key of an authcrypted message is resolved before anything is
/// decrypted, so anyone can make a server fetch. The library has no idea of
/// addresses or budgets; a server sets a gate once, and inside it looks up whose
/// request is being handled -- typically a task-local set around the `unpack` of
/// each incoming request (the resolution runs on the same task), with nothing set
/// for the server's own outbound work, which the gate then lets through. The gate
/// is called with a resolver's lock held: it must be quick and must not resolve.
pub type FetchGate = std::sync::Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

static FETCH_GATE: std::sync::RwLock<Option<FetchGate>> = std::sync::RwLock::new(None);

/// Sets (or, with `None`, removes) the process-wide [`FetchGate`].
pub fn set_fetch_gate(gate: Option<FetchGate>) {
    *FETCH_GATE
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = gate;
}

/// For resolvers that fetch: asks the [`FetchGate`], if one is set, whether `did`
/// may be fetched now.
pub fn check_fetch(did: &str) -> Result<(), ResolutionError> {
    let gate = FETCH_GATE
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    match gate {
        Some(gate) => gate(did).map_err(|reason| ResolutionError::FetchRefused {
            did: did.to_string(),
            reason,
        }),
        None => Ok(()),
    }
}

/// The longest DID resolved, by any resolver: the longest `did:peer` taken (a
/// Wyvrn account's did:peer:4 with about 40 devices). A DID arrives in an
/// authcrypt `skid`, a JWS `kid` or a `from_prior` before anything is decrypted or
/// verified, and resolvers decode it (base58 for `did:key` and `did:peer`, which is
/// quadratic), so no resolver is handed one longer than this (security review
/// 2026-12 (re-review), LIB-R1).
pub const MAX_DID_LEN: usize = 64 * 1024;

/// Refuses a DID longer than [`MAX_DID_LEN`], naming its start and length.
pub fn check_did_len(did: &str) -> Result<(), ResolutionError> {
    if did.len() <= MAX_DID_LEN {
        return Ok(());
    }
    let start: String = did.chars().take(48).collect();
    Err(ResolutionError::Resolution(format!(
        "{start}... is {} bytes, longer than any DID resolved ({MAX_DID_LEN})",
        did.len()
    )))
}

#[cfg(not(target_arch = "wasm32"))]
mod imp {
    use super::*;

    /// Resolves a DID to a DID Document. Implementations exist per DID method
    /// (`didcomm-resolver-peer`, `didcomm-resolver-web`, ...); `PrefixResolver`
    /// combines several of them by matching on the DID's method prefix.
    #[async_trait]
    pub trait DIDResolver: Send + Sync {
        /// Resolve a DID to its DID Document, as raw JSON.
        async fn resolve(&self, did: &str) -> Result<Value, ResolutionError>;

        /// Check whether this resolver can handle the given DID, without fully
        /// resolving it.
        async fn is_resolvable(&self, did: &str) -> bool;

        /// The DID resolved again, past any document this resolver keeps, when the
        /// one it gave lacks something asked of it (a key named by a message); `None`
        /// when it has nothing fresher to offer, which is every resolver that keeps
        /// nothing. One that fetches may also answer `None` when it fetched this DID
        /// too recently to ask again, so that someone naming keys the DID doesn't
        /// have can't make it fetch over and over.
        async fn resolve_fresh(&self, did: &str) -> Result<Option<Value>, ResolutionError> {
            let _ = did;
            Ok(None)
        }

        /// Resolve a DID and parse the result into a [`DidDocument`].
        async fn resolve_and_parse(&self, did: &str) -> Result<DidDocument, ResolutionError> {
            check_did_len(did)?;
            let doc = self.resolve(did).await?;
            Ok(DidDocument::deserialize(doc)?)
        }

        /// Resolve a DID URL's DID and dereference the identifier within it.
        async fn resolve_and_dereference(
            &self,
            did_url: &str,
        ) -> Result<Resource, ResolutionError> {
            let did = did_url
                .split_once('#')
                .map(|(did, _)| did)
                .filter(|did| !did.is_empty())
                .ok_or_else(|| ResolutionError::RelativeDidUrl(did_url.to_string()))?;
            let doc = self.resolve_and_parse(did).await?;
            if let Some(found) = doc.dereference(did_url) {
                return Ok(found);
            }
            // Not in the document held: it may be out of date. Asked once more, as
            // the resolver allows.
            match self.resolve_fresh(did).await? {
                Some(fresh) => DidDocument::deserialize(fresh)?
                    .dereference(did_url)
                    .ok_or_else(|| ResolutionError::NotFound(did_url.to_string())),
                None => Err(ResolutionError::NotFound(did_url.to_string())),
            }
        }

        /// Resolve a DID URL and require it to dereference to a verification method.
        async fn resolve_and_dereference_verification_method(
            &self,
            did_url: &str,
        ) -> Result<VerificationMethod, ResolutionError> {
            match self.resolve_and_dereference(did_url).await? {
                Resource::VerificationMethod(vm) => Ok(vm),
                Resource::Service(_) => {
                    Err(ResolutionError::NotAVerificationMethod(did_url.to_string()))
                }
            }
        }
    }

    #[async_trait]
    impl DIDResolver for PrefixResolver {
        async fn is_resolvable(&self, did: &str) -> bool {
            match self.resolver_for(did) {
                Some(resolver) => resolver.is_resolvable(did).await,
                None => false,
            }
        }

        async fn resolve(&self, did: &str) -> Result<Value, ResolutionError> {
            check_did_len(did)?;
            match self.resolver_for(did) {
                Some(resolver) => resolver.resolve(did).await,
                None => Err(ResolutionError::MethodNotSupported(did.to_string())),
            }
        }

        async fn resolve_fresh(&self, did: &str) -> Result<Option<Value>, ResolutionError> {
            check_did_len(did)?;
            match self.resolver_for(did) {
                Some(resolver) => resolver.resolve_fresh(did).await,
                None => Err(ResolutionError::MethodNotSupported(did.to_string())),
            }
        }
    }
}

#[cfg(target_arch = "wasm32")]
mod imp {
    use super::*;

    /// See this module's own doc comment for why this is `?Send` and has no
    /// `Send + Sync` bound here specifically (identical otherwise to the native
    /// version in the `not(target_arch = "wasm32")` build of this same module).
    #[async_trait(?Send)]
    pub trait DIDResolver {
        async fn resolve(&self, did: &str) -> Result<Value, ResolutionError>;

        async fn is_resolvable(&self, did: &str) -> bool;

        async fn resolve_fresh(&self, did: &str) -> Result<Option<Value>, ResolutionError> {
            let _ = did;
            Ok(None)
        }

        async fn resolve_and_parse(&self, did: &str) -> Result<DidDocument, ResolutionError> {
            check_did_len(did)?;
            let doc = self.resolve(did).await?;
            Ok(DidDocument::deserialize(doc)?)
        }

        async fn resolve_and_dereference(
            &self,
            did_url: &str,
        ) -> Result<Resource, ResolutionError> {
            let did = did_url
                .split_once('#')
                .map(|(did, _)| did)
                .filter(|did| !did.is_empty())
                .ok_or_else(|| ResolutionError::RelativeDidUrl(did_url.to_string()))?;
            let doc = self.resolve_and_parse(did).await?;
            if let Some(found) = doc.dereference(did_url) {
                return Ok(found);
            }
            // Not in the document held: it may be out of date. Asked once more, as
            // the resolver allows.
            match self.resolve_fresh(did).await? {
                Some(fresh) => DidDocument::deserialize(fresh)?
                    .dereference(did_url)
                    .ok_or_else(|| ResolutionError::NotFound(did_url.to_string())),
                None => Err(ResolutionError::NotFound(did_url.to_string())),
            }
        }

        async fn resolve_and_dereference_verification_method(
            &self,
            did_url: &str,
        ) -> Result<VerificationMethod, ResolutionError> {
            match self.resolve_and_dereference(did_url).await? {
                Resource::VerificationMethod(vm) => Ok(vm),
                Resource::Service(_) => {
                    Err(ResolutionError::NotAVerificationMethod(did_url.to_string()))
                }
            }
        }
    }

    #[async_trait(?Send)]
    impl DIDResolver for PrefixResolver {
        async fn is_resolvable(&self, did: &str) -> bool {
            match self.resolver_for(did) {
                Some(resolver) => resolver.is_resolvable(did).await,
                None => false,
            }
        }

        async fn resolve(&self, did: &str) -> Result<Value, ResolutionError> {
            check_did_len(did)?;
            match self.resolver_for(did) {
                Some(resolver) => resolver.resolve(did).await,
                None => Err(ResolutionError::MethodNotSupported(did.to_string())),
            }
        }

        async fn resolve_fresh(&self, did: &str) -> Result<Option<Value>, ResolutionError> {
            check_did_len(did)?;
            match self.resolver_for(did) {
                Some(resolver) => resolver.resolve_fresh(did).await,
                None => Err(ResolutionError::MethodNotSupported(did.to_string())),
            }
        }
    }
}

pub use imp::DIDResolver;

/// Delegates to sub-resolvers by DID method prefix, mirroring
/// `didcomm_messaging.resolver.PrefixResolver`. Prefixes are checked in the order
/// they were registered, first match wins (matching Python dict iteration order).
pub struct PrefixResolver {
    resolvers: Vec<(String, Box<dyn DIDResolver>)>,
}

impl PrefixResolver {
    pub fn new(resolvers: Vec<(impl Into<String>, Box<dyn DIDResolver>)>) -> Self {
        Self {
            resolvers: resolvers
                .into_iter()
                .map(|(prefix, resolver)| (prefix.into(), resolver))
                .collect(),
        }
    }

    fn resolver_for<'a>(&'a self, did: &str) -> Option<&'a dyn DIDResolver> {
        self.resolvers
            .iter()
            .find(|(prefix, _)| did.starts_with(prefix.as_str()))
            .map(|(_, resolver)| resolver.as_ref())
    }
}
