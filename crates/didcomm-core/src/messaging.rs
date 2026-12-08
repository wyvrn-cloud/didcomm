//! `DIDCommMessaging`, mirroring `didcomm_messaging.messaging` -- the main entry point
//! tying `PackagingService` and `RoutingService` together: `pack` a message straight to
//! a recipient DID (getting back the bytes to send *and* where to send them), `unpack`
//! a received one.
//!
//! Unlike `didcomm_messaging.messaging` (which packs whatever plaintext it's handed,
//! byte-for-byte), `pack` completes a message's standard headers by default -- see
//! [`HeaderPolicy`] -- and `unpack` checks an authcrypted message's `from` against the
//! key that actually encrypted it.

use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, Ordering};

use didcomm_diddoc::DidCommV2ServiceEndpoint;
use serde_json::Value;

use crate::crypto::{CryptoService, SecretKey as _, SecretsManager};
use crate::packaging::{PackagingError, PackagingService};
use crate::plaintext::Binaries;
use crate::resolver::DIDResolver;
use crate::routing::{RoutingError, RoutingService};

/// Errors from `DIDCommMessaging::pack`/`unpack`.
#[derive(Debug, thiserror::Error)]
pub enum MessagingError {
    #[error(transparent)]
    Packaging(#[from] PackagingError),
    #[error(transparent)]
    Routing(#[from] RoutingError),
    #[error("invalid message JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Plaintext(#[from] crate::plaintext::PlaintextError),
    #[error(transparent)]
    Signed(#[from] crate::signed::SignedError),
    /// [`DIDCommMessaging::unpack`] found a signed message; only
    /// [`DIDCommMessaging::unpack_verified`] (which needs a `SigningService`) can check
    /// its signature, and an unchecked one is never returned as if it were plaintext.
    #[error("message is signed; unpack it with unpack_verified")]
    SignedNeedsVerification,
    /// A plaintext header contradicts the `pack` call (or, on `unpack`, the key that
    /// actually authenticated the message).
    #[error("invalid `{header}` header: {reason}")]
    Header {
        header: &'static str,
        reason: String,
    },
}

impl MessagingError {
    /// Whether this failed because the [fetch gate](crate::resolver::set_fetch_gate)
    /// refused to resolve a DID ([`ResolutionError::FetchRefused`]): for a server
    /// to answer with HTTP 429 or an `e.p.me.res` problem-report rather than as a
    /// message that couldn't be opened.
    ///
    /// [`ResolutionError::FetchRefused`]: crate::resolver::ResolutionError::FetchRefused
    pub fn is_fetch_refused(&self) -> bool {
        use crate::packaging::PackagingError as P;
        match self {
            Self::Packaging(P::Resolution(e))
            | Self::Signed(crate::signed::SignedError::Resolution(e)) => e.is_fetch_refused(),
            Self::Routing(RoutingError::Resolution(e))
            | Self::Routing(RoutingError::Packaging(P::Resolution(e))) => e.is_fetch_refused(),
            _ => false,
        }
    }
}

/// How far past its `expires_time` a message is still not called expired: clocks
/// differ.
pub const EXPIRY_GRACE_SECS: u64 = 300;

/// What a message's `expires_time` header says, as [`UnpackResult::expired`] and
/// [`UnpackResult::expires_time_invalid`] report it.
///
/// DIDComm Messaging v2.1, Message Headers: `expires_time` is "for the sender to
/// express when they will consider the message to be expired"; by default that the
/// sender gives up on a response after then, and "protocols can nuance this". No
/// rule tells a recipient to discard the message, so `unpack` never refuses one: it
/// says so, and each protocol's handler decides (an expired request can be ignored,
/// or answered with an `e.p.req.time` problem-report; content is kept).
///
/// The header is an integer of UTC epoch seconds. Anything else (a string, a
/// fraction, a negative number) is malformed: the message is still returned, with
/// `expires_time_invalid` set, so that the caller has the sender and thread to answer
/// with an `e.p.msg` problem-report. A missing or `null` header is neither.
fn expiry(message: &Value) -> (bool, bool) {
    match message.get("expires_time") {
        None | Some(Value::Null) => (false, false),
        Some(value) => match value.as_u64() {
            Some(expires_time) => (
                now_epoch_secs() > expires_time.saturating_add(EXPIRY_GRACE_SECS),
                false,
            ),
            None => (false, true),
        },
    }
}

/// How [`DIDCommMessaging::pack`] (and [`pack_as`](DIDCommMessaging::pack_as) /
/// [`pack_direct`](DIDCommMessaging::pack_direct)) treat a message's standard
/// [plaintext headers](https://identity.foundation/didcomm-messaging/spec/v2.1/#message-headers).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HeaderPolicy {
    /// The default. Fill in whichever of these is missing (absent or `null`), never
    /// overwriting one the caller set:
    ///
    /// - `id`: a fresh UUIDv4.
    /// - `from`: the sender's DID (`frm` without any `#fragment`), only when
    ///   authcrypting -- the spec makes `from` REQUIRED there, and real
    ///   implementations (e.g. the Indicio public mediator) reject an authcrypted
    ///   message without it.
    /// - `to`: `[<recipient DID>]` (`to` without any `#fragment`).
    /// - `created_time`: now, in UTC epoch seconds.
    ///
    /// And refuse to pack a message that contradicts the call: a `from` that isn't the
    /// authcrypting sender's DID, or a `to` that isn't an array listing the recipient.
    /// Only applies to JSON-object messages; anything else is packed as given.
    #[default]
    Complete,
    /// Pack the message exactly as given -- the same plaintext
    /// `didcomm-messaging-python` would produce. For callers that need byte-for-byte
    /// parity with it (wire-compat fixtures, drop-in-replacement use of the bindings).
    Verbatim,
}

/// Whether an authcrypted message hides its sender from the hop before the
/// recipient (DIDComm v2.1, "Protecting the Sender Identity").
///
/// An authcrypt envelope names the sender's key in its readable protected header
/// (`skid`, and `apu`), so the recipient's mediator, once it has taken off its own
/// forward layer, can read who wrote to the recipient.
/// [`Protected`](Self::Protected) wraps the authcrypt envelope in an anoncrypt one
/// to the same recipient keys, anoncrypt(authcrypt(plaintext)), which the spec
/// allows for exactly this; the mediator then stores only that outer layer.
///
/// Only authcrypt is affected: an anoncrypted message (no sender) or a signed one
/// (anoncrypt(sign(plaintext))) names no sender outside, and is packed as it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SenderPrivacy {
    /// The default: authcrypt(plaintext), as every DIDComm v2 implementation reads.
    #[default]
    Standard,
    /// anoncrypt(authcrypt(plaintext)). Larger by a second envelope, and read only by
    /// implementations that take the nested combination (this one does).
    Protected,
}

impl std::str::FromStr for SenderPrivacy {
    type Err = String;

    /// `"standard"` or `"protected"`, as the bindings take it.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "standard" => Ok(Self::Standard),
            "protected" => Ok(Self::Protected),
            other => Err(format!(
                "unknown sender privacy {other:?}: \"standard\" or \"protected\""
            )),
        }
    }
}

/// The result of packing a message: the (possibly forward-wrapped) bytes to send, and
/// the service(s) to send them to.
#[derive(Debug, Clone)]
pub struct PackResult {
    pub message: Vec<u8>,
    pub target_services: Vec<DidCommV2ServiceEndpoint>,
}

impl PackResult {
    /// The first matching endpoint URI for a given protocol (e.g. `"http"`, `"ws"`).
    pub fn get_endpoint(&self, protocol: &str) -> Option<&str> {
        self.get_service(protocol).map(|s| s.uri.as_str())
    }

    /// The first matching service for a given protocol.
    pub fn get_service(&self, protocol: &str) -> Option<&DidCommV2ServiceEndpoint> {
        self.filter_services_by_protocol(protocol)
            .into_iter()
            .next()
    }

    /// All services whose URI starts with the given protocol prefix.
    pub fn filter_services_by_protocol(&self, protocol: &str) -> Vec<&DidCommV2ServiceEndpoint> {
        self.target_services
            .iter()
            .filter(|s| s.uri.starts_with(protocol))
            .collect()
    }
}

/// The result of unpacking a message.
#[derive(Debug, Clone)]
pub struct UnpackResult {
    /// The plaintext message, always as JSON bytes -- a `didcomm-plain+cbor` plaintext
    /// is converted to its JSON view (see [`crate::plaintext`]), so callers handle one
    /// shape whichever encoding arrived; `plaintext_encoding` says which one that was.
    pub unpacked: Vec<u8>,
    pub encrypted: bool,
    /// The sender is proved, to this agent as the message's recipient: an
    /// authcrypt sender, or a signer of a message [`addressed_to_me`](Self::addressed_to_me).
    /// A bare signed message addressed to someone else is not (its signature still
    /// verifies: see `signer_kid`).
    pub authenticated: bool,
    /// The message was meant for this agent: it came encrypted to one of its keys
    /// (and, signed inside, names that recipient in `to`), or it is a bare signed
    /// message whose `to` names a DID this agent holds a key-agreement secret for.
    /// `false` for a plaintext, and for a bare signed message to someone else:
    /// one handed on to this agent, which it may check the origin of as a third
    /// party but mustn't act on as sent to it (DIDComm v2.1, "DIDComm Signed
    /// Messages": `to` is there against surreptitious forwarding; security review
    /// 2026-12, LIB-3).
    pub addressed_to_me: bool,
    pub recipient_kid: String,
    pub sender_kid: Option<String>,
    /// The authcrypt sender was hidden from the hop before the recipient: the message
    /// came as anoncrypt(authcrypt(plaintext)) ([`SenderPrivacy::Protected`]), and
    /// `sender_kid` is the inner layer's. Always `false` when `sender_kid` is `None`.
    pub sender_protected: bool,
    /// The kid that signed the message, for a signed one ([`DIDCommMessaging::unpack_verified`]).
    pub signer_kid: Option<String>,
    pub plaintext_encoding: crate::crypto::Encoding,
    /// The message is more than [`EXPIRY_GRACE_SECS`] past its `expires_time`. It is
    /// returned all the same (the spec has the sender, not the recipient, act on
    /// expiry): what to do about it is the protocol handler's call.
    pub expired: bool,
    /// Its `expires_time` is not an integer of epoch seconds: a malformed message,
    /// for the caller to answer with an `e.p.msg` problem-report (DIDComm v2.1,
    /// Problem Reports). Never also `expired`.
    pub expires_time_invalid: bool,
    /// Attachment bytes kept out of `unpacked`: what
    /// [`unpack_keeping_binaries`](DIDCommMessaging::unpack_keeping_binaries) (or
    /// [`unpack_verified_keeping_binaries`](DIDCommMessaging::unpack_verified_keeping_binaries))
    /// moved out of a CBOR plaintext (see [`crate::plaintext::decode_keeping_binaries`]).
    /// Always empty from `unpack` and `unpack_verified`, and for a JSON plaintext.
    pub binaries: Binaries,
}

impl UnpackResult {
    /// The unpacked message, parsed as JSON.
    pub fn message(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::from_slice(&self.unpacked)
    }

    /// The one DID the message proves to this agent it is from (WYV-59): the
    /// authcrypt sender's, else the signer's -- the signer's only when the message
    /// was [`addressed_to_me`](Self::addressed_to_me) (security review 2026-12,
    /// LIB-3). What to act on, rather than `authenticated` alone.
    pub fn authenticated_as(&self) -> Option<&str> {
        let kid = match &self.sender_kid {
            Some(sender) => sender,
            None if self.addressed_to_me => self.signer_kid.as_ref()?,
            None => return None,
        };
        Some(did_of(kid))
    }
}

/// Main entry point for DIDComm v2 messaging: owns a crypto backend, secrets manager,
/// and resolver, and packs/unpacks messages by DID.
pub struct DIDCommMessaging<C: CryptoService, S: SecretsManager<SecretKey = C::SecretKey>> {
    pub crypto: C,
    pub secrets: S,
    pub resolver: Box<dyn DIDResolver>,
    pub packaging: PackagingService,
    pub routing: RoutingService,
    /// `true` = [`HeaderPolicy::Verbatim`]. Atomic so the policy can change through a
    /// shared reference (e.g. a binding holding this behind an `Arc`/`Rc`); see
    /// [`header_policy`](Self::header_policy).
    verbatim_headers: AtomicBool,
}

impl<C, S> DIDCommMessaging<C, S>
where
    C: CryptoService,
    S: SecretsManager<SecretKey = C::SecretKey>,
{
    pub fn new(crypto: C, secrets: S, resolver: Box<dyn DIDResolver>) -> Self {
        Self {
            crypto,
            secrets,
            resolver,
            packaging: PackagingService,
            routing: RoutingService,
            verbatim_headers: AtomicBool::new(false),
        }
    }

    /// How `pack` treats standard headers; see [`HeaderPolicy`]. Defaults to
    /// [`HeaderPolicy::Complete`].
    pub fn header_policy(&self) -> HeaderPolicy {
        if self.verbatim_headers.load(Ordering::Relaxed) {
            HeaderPolicy::Verbatim
        } else {
            HeaderPolicy::Complete
        }
    }

    /// Change the [`header_policy`](Self::header_policy), e.g. to
    /// [`HeaderPolicy::Verbatim`] to opt out. Takes `&self`, so it works on a shared
    /// instance; messages already being packed keep the policy they started with.
    pub fn set_header_policy(&self, header_policy: HeaderPolicy) {
        self.verbatim_headers
            .store(header_policy == HeaderPolicy::Verbatim, Ordering::Relaxed);
    }

    /// Builder-style [`set_header_policy`](Self::set_header_policy).
    pub fn with_header_policy(self, header_policy: HeaderPolicy) -> Self {
        self.set_header_policy(header_policy);
        self
    }

    /// `message` with its standard headers completed and checked per
    /// [`header_policy`](Self::header_policy) -- borrowed unchanged under
    /// [`HeaderPolicy::Verbatim`] or for a non-object message.
    pub fn complete_headers<'m>(
        &self,
        message: &'m Value,
        to: &str,
        frm: Option<&str>,
    ) -> Result<Cow<'m, Value>, MessagingError> {
        if self.header_policy() == HeaderPolicy::Verbatim || !message.is_object() {
            return Ok(Cow::Borrowed(message));
        }
        let mut message = message.clone();
        let headers = message.as_object_mut().expect("checked is_object above");
        // A header set to `null` counts as missing.
        let present = |v: Option<&Value>| v.filter(|v| !v.is_null()).cloned();

        if present(headers.get("id")).is_none() {
            headers.insert("id".into(), Value::String(uuid::Uuid::new_v4().to_string()));
        }

        if let Some(frm) = frm {
            let sender = did_of(frm);
            match present(headers.get("from")) {
                None => {
                    headers.insert("from".into(), Value::String(sender.to_string()));
                }
                Some(Value::String(from)) if did_of(&from) == sender => {}
                Some(other) => {
                    return Err(MessagingError::Header {
                        header: "from",
                        reason: format!("{other} is not the authcrypting sender {sender}"),
                    })
                }
            }
        }

        let recipient = did_of(to);
        match present(headers.get("to")) {
            None => {
                headers.insert(
                    "to".into(),
                    Value::Array(vec![Value::String(recipient.to_string())]),
                );
            }
            Some(Value::Array(list)) => {
                if !list
                    .iter()
                    .any(|d| d.as_str().map(did_of) == Some(recipient))
                {
                    return Err(MessagingError::Header {
                        header: "to",
                        reason: format!("does not list the recipient {recipient}"),
                    });
                }
            }
            Some(other) => {
                return Err(MessagingError::Header {
                    header: "to",
                    reason: format!("must be an array of DIDs, got {other}"),
                })
            }
        }

        if present(headers.get("created_time")).is_none() {
            headers.insert("created_time".into(), Value::from(now_epoch_secs()));
        }

        Ok(Cow::Owned(message))
    }

    /// The encoding `to`'s own resolved `DIDCommMessaging` endpoint asks for (its
    /// `accept` list, see [`Encoding::for_accept`](crate::crypto::Encoding::for_accept)),
    /// falling back to JSON when it can't be resolved or has no endpoint.
    pub async fn negotiate_encoding(&self, to: &str) -> crate::crypto::Encoding {
        self.routing
            .resolve_services(self.resolver.as_ref(), to)
            .await
            .ok()
            .and_then(|services| {
                services
                    .first()
                    .map(|s| crate::crypto::Encoding::for_accept(&s.accept))
            })
            .unwrap_or_default()
    }

    /// Pack a message to a recipient DID (or DID URL to a specific verification
    /// method), optionally authenticated by a sender.
    ///
    /// Chooses the `didcomm/v2+cbor` profile (COSE envelope, CBOR plaintext) over plain JSON iff `to`'s
    /// own resolved `DIDCommMessaging` service endpoint advertises it (the same
    /// endpoint [`RoutingService::prepare_forward`] resolves again immediately
    /// afterward for delivery/forwarding -- not shared with this call since the
    /// encoding decision has to happen *before* packing, while forwarding only matters
    /// once packing is already done). Resolution failing here (or `to` simply having no
    /// resolvable service endpoint at all, e.g. a bare key-agreement DID URL) falls back
    /// to JSON rather than erroring -- this is an optimization, not a requirement, and
    /// the real failure (if `to` truly can't be resolved at all) surfaces on its own
    /// moments later from the packing/key-resolution this wraps.
    pub async fn pack(
        &self,
        message: &serde_json::Value,
        to: &str,
        frm: Option<&str>,
    ) -> Result<PackResult, MessagingError> {
        self.pack_with_privacy(message, to, frm, SenderPrivacy::Standard)
            .await
    }

    /// [`pack`](Self::pack), choosing whether an authcrypted message hides its sender
    /// from the recipient's mediator ([`SenderPrivacy`]).
    pub async fn pack_with_privacy(
        &self,
        message: &serde_json::Value,
        to: &str,
        frm: Option<&str>,
        privacy: SenderPrivacy,
    ) -> Result<PackResult, MessagingError> {
        let encoding = self.negotiate_encoding(to).await;
        self.pack_as_with_privacy(message, to, frm, encoding, privacy)
            .await
    }

    /// Like [`pack`](Self::pack), but skips content negotiation entirely and always
    /// uses `encoding` -- for a caller who knows their message must use a specific
    /// encoding regardless of what the recipient might otherwise support. The one real
    /// case so far: a message a client sends directly over a raw WebSocket connection
    /// (bypassing HTTP) to its mediator has to stay JSON no matter what, since
    /// `wyvrn-mediator-socketdock`'s inbound webhook relay (matching the real
    /// SocketDock's own contract, which this doesn't control or get to change) encodes
    /// the message as a JSON string field, lossily re-decoding it as UTF-8 text on the
    /// way -- fine for JSON, silently corrupting for a binary `didcomm/v2+cbor`
    /// envelope, which negotiation would otherwise happily choose since the mediator's
    /// own diddoc advertises it.
    pub async fn pack_as(
        &self,
        message: &serde_json::Value,
        to: &str,
        frm: Option<&str>,
        encoding: crate::crypto::Encoding,
    ) -> Result<PackResult, MessagingError> {
        self.pack_as_with_privacy(message, to, frm, encoding, SenderPrivacy::Standard)
            .await
    }

    /// [`pack_as`](Self::pack_as), choosing whether an authcrypted message hides its
    /// sender from the recipient's mediator ([`SenderPrivacy`]).
    pub async fn pack_as_with_privacy(
        &self,
        message: &serde_json::Value,
        to: &str,
        frm: Option<&str>,
        encoding: crate::crypto::Encoding,
        privacy: SenderPrivacy,
    ) -> Result<PackResult, MessagingError> {
        self.pack_binaries_as(message, Binaries::new(), to, frm, encoding, privacy)
            .await
    }

    /// [`pack`](Self::pack), with attachment bytes held beside `message` rather than
    /// in it: each top-level attachment whose `id` is in `binaries` carries those
    /// bytes, as raw `data.binary` if `to` takes the `didcomm/v2+cbor` profile (no
    /// base64 made at all), as `data.base64` if it takes only plain DIDComm v2. See
    /// [`crate::plaintext::encode_with_binaries`].
    pub async fn pack_with_binaries(
        &self,
        message: &serde_json::Value,
        binaries: Binaries,
        to: &str,
        frm: Option<&str>,
    ) -> Result<PackResult, MessagingError> {
        let encoding = self.negotiate_encoding(to).await;
        self.pack_binaries_as(
            message,
            binaries,
            to,
            frm,
            encoding,
            SenderPrivacy::Standard,
        )
        .await
    }

    async fn pack_binaries_as(
        &self,
        message: &serde_json::Value,
        binaries: Binaries,
        to: &str,
        frm: Option<&str>,
        encoding: crate::crypto::Encoding,
        privacy: SenderPrivacy,
    ) -> Result<PackResult, MessagingError> {
        let message = self.complete_headers(message, to, frm)?;
        let message_bytes =
            crate::plaintext::encode_with_binaries(message.as_ref(), binaries, encoding)?;
        self.encrypt_and_route(&message_bytes, to, frm, encoding, privacy)
            .await
    }

    /// A plaintext message, unencrypted and unsigned (`application/didcomm-plain+*`):
    /// `message` with its headers completed per [`header_policy`](Self::header_policy),
    /// encoded in `encoding`. The spec's building block, "rarely transmitted
    /// directly, since it lacks security guarantees": nothing is resolved, and
    /// nothing routes it.
    pub fn pack_plaintext(
        &self,
        message: &serde_json::Value,
        to: &str,
        encoding: crate::crypto::Encoding,
    ) -> Result<Vec<u8>, MessagingError> {
        let message = self.complete_headers(message, to, None)?;
        Ok(crate::plaintext::encode(message.as_ref(), encoding)?)
    }

    /// Encrypt an already-encoded plaintext (or signed message) to `to` in `encoding`,
    /// then forward-wrap it for `to`'s mediator chain -- the shared second half of
    /// [`pack_as`](Self::pack_as) and `pack_signed`.
    ///
    /// With [`SenderPrivacy::Protected`] and a sender, the authcrypt envelope is
    /// anoncrypted again to the same recipient keys before the forward wrapping:
    /// anoncrypt(authcrypt(plaintext)).
    async fn encrypt_and_route(
        &self,
        message_bytes: &[u8],
        to: &str,
        frm: Option<&str>,
        encoding: crate::crypto::Encoding,
        privacy: SenderPrivacy,
    ) -> Result<PackResult, MessagingError> {
        let mut encoded = self
            .packaging
            .pack(
                &self.crypto,
                self.resolver.as_ref(),
                &self.secrets,
                message_bytes,
                &[to],
                frm,
                encoding,
            )
            .await?;
        if privacy == SenderPrivacy::Protected && frm.is_some() {
            encoded = self
                .packaging
                .pack(
                    &self.crypto,
                    self.resolver.as_ref(),
                    &self.secrets,
                    &encoded,
                    &[to],
                    None,
                    encoding,
                )
                .await?;
        }
        let (forward, target_services) = self
            .routing
            .prepare_forward(
                &self.crypto,
                &self.packaging,
                self.resolver.as_ref(),
                &self.secrets,
                to,
                &encoded,
            )
            .await?;
        Ok(PackResult {
            message: forward,
            target_services,
        })
    }

    /// Pack a message directly to `to`, bypassing forward-wrapping even if `to`'s own
    /// resolved service endpoint points at another DID (a mediator) rather than a real
    /// transport URI. For a caller replying synchronously to whoever it's already
    /// talking to over an already-open channel (the same HTTP request/response, or a
    /// live WebSocket) -- exactly [`pack`](Self::pack)'s own "0-hop" case, forced,
    /// since "forward this to a mediator" makes no sense for a reply going straight
    /// back down the leg it arrived on. Needed specifically because a self-mediated
    /// identity's own document legitimately advertises the mediator's DID as its
    /// endpoint (so *other* senders correctly route through it) -- but when the
    /// mediator itself is the one replying, resolving that same endpoint would
    /// otherwise make it wrap its own reply in a `routing/2.0/forward` addressed back
    /// to itself, which [`prepare_forward`](crate::routing::RoutingService::prepare_forward)
    /// has no way to distinguish from a real, different next hop. Chooses encoding the
    /// same way `pack` does (negotiated against `to`'s own advertised accept list).
    /// `target_services` on the result is always empty -- irrelevant here, since the
    /// caller already knows how it's delivering this (the connection it's replying
    /// over), not resolving one fresh.
    pub async fn pack_direct(
        &self,
        message: &serde_json::Value,
        to: &str,
        frm: Option<&str>,
    ) -> Result<PackResult, MessagingError> {
        self.pack_direct_with_binaries(message, Binaries::new(), to, frm)
            .await
    }

    /// [`pack_direct`](Self::pack_direct), with attachment bytes held beside `message`
    /// as [`pack_with_binaries`](Self::pack_with_binaries) takes them: for a reply on
    /// the connection carrying a large attachment.
    pub async fn pack_direct_with_binaries(
        &self,
        message: &serde_json::Value,
        binaries: Binaries,
        to: &str,
        frm: Option<&str>,
    ) -> Result<PackResult, MessagingError> {
        let encoding = self.negotiate_encoding(to).await;
        let message = self.complete_headers(message, to, frm)?;
        let message_bytes =
            crate::plaintext::encode_with_binaries(message.as_ref(), binaries, encoding)?;
        let encoded = self
            .packaging
            .pack(
                &self.crypto,
                self.resolver.as_ref(),
                &self.secrets,
                &message_bytes,
                &[to],
                frm,
                encoding,
            )
            .await?;
        Ok(PackResult {
            message: encoded,
            target_services: Vec::new(),
        })
    }

    /// Unpack a received message: decrypt it, and parse its plaintext (either
    /// encoding) into the JSON view [`UnpackResult::unpacked`] carries.
    ///
    /// For an authcrypted message whose plaintext carries a `from` header, `from` must
    /// be the DID that owns the sender key: the spec requires recipients to verify that
    /// the sender key is authorized by `from` (`didcomm-messaging-python` doesn't). A
    /// missing `from` is still accepted, since peers built on that library routinely
    /// omit it. Applies regardless of [`header_policy`](Self::header_policy), which only
    /// governs what *this* side sends.
    ///
    /// A signed payload (`anoncrypt(sign(plaintext))`) is refused with
    /// [`MessagingError::SignedNeedsVerification`] -- use
    /// [`unpack_verified`](Self::unpack_verified).
    ///
    /// Takes each combination the spec allows inside one hop but those with a
    /// signature: a plaintext (`encrypted` and `authenticated` false), anoncrypt,
    /// authcrypt, and anoncrypt(authcrypt(plaintext)) (`sender_protected`). Any other
    /// nesting is refused (see [`PackagingService::unpack`]).
    pub async fn unpack(&self, encoded_message: &[u8]) -> Result<UnpackResult, MessagingError> {
        self.unpack_inner(encoded_message, false).await
    }

    /// [`unpack`](Self::unpack), keeping a CBOR plaintext's attachment bytes out of the
    /// JSON view: they come back in [`UnpackResult::binaries`], by attachment `id`, and
    /// no base64 is made for them (see [`crate::plaintext::decode_keeping_binaries`]).
    /// A JSON plaintext's attachments keep their `data.base64`;
    /// [`Binaries::attachment_bytes`] reads either.
    pub async fn unpack_keeping_binaries(
        &self,
        encoded_message: &[u8],
    ) -> Result<UnpackResult, MessagingError> {
        self.unpack_inner(encoded_message, true).await
    }

    async fn unpack_inner(
        &self,
        encoded_message: &[u8],
        keep_binaries: bool,
    ) -> Result<UnpackResult, MessagingError> {
        if crate::signed::is_signed(encoded_message) {
            return Err(MessagingError::SignedNeedsVerification);
        }
        if !crate::envelope::is_encrypted(encoded_message) {
            return plaintext_result(encoded_message, keep_binaries);
        }
        let (unpacked, metadata) = self
            .packaging
            .unpack(
                &self.crypto,
                self.resolver.as_ref(),
                &self.secrets,
                encoded_message,
            )
            .await?;
        if crate::signed::is_signed(&unpacked) {
            return Err(MessagingError::SignedNeedsVerification);
        }
        let (message, plaintext_encoding, binaries) = decode_plaintext(&unpacked, keep_binaries)?;
        drop(unpacked);
        let (expired, expires_time_invalid) = expiry(&message);
        if let Some(sender_kid) = &metadata.sender_kid {
            check_from(&message, sender_kid, "sender")?;
        }
        Ok(UnpackResult {
            unpacked: serde_json::to_vec(&message)?,
            // Matches Python's `bool(metadata.method)`, which is always true in
            // practice -- extract_packed_message_metadata either determines a method
            // or returns an error, it never leaves it unset.
            encrypted: true,
            authenticated: metadata.sender_kid.is_some(),
            addressed_to_me: true,
            recipient_kid: metadata.recip_key.kid().to_string(),
            sender_kid: metadata.sender_kid,
            sender_protected: metadata.sender_protected,
            signer_kid: None,
            plaintext_encoding,
            expired,
            expires_time_invalid,
            binaries,
        })
    }
}

impl<C, S> DIDCommMessaging<C, S>
where
    C: CryptoService + crate::crypto::SigningService,
    S: SecretsManager<SecretKey = <C as CryptoService>::SecretKey>,
{
    /// Pack a signed message: `anoncrypt(sign(plaintext))`, the spec's combination for
    /// adding non-repudiation, signed with `signing_key` (one of the sender's
    /// `authentication` keys) and forward-wrapped like [`pack`](Self::pack). The
    /// plaintext, signature and envelope all use the encoding negotiated against
    /// `to`'s `accept` list (a JWS in a JWE, or a COSE_Sign1 in a COSE_Encrypt). `to`
    /// is always set, since the spec requires it on a signed-then-encrypted message.
    pub async fn pack_signed(
        &self,
        message: &serde_json::Value,
        to: &str,
        signing_key: &<C as crate::crypto::SigningService>::SigningKey,
    ) -> Result<PackResult, MessagingError> {
        let encoding = self.negotiate_encoding(to).await;
        let signer = crate::crypto::SigningKey::kid(signing_key);
        let mut message = self.complete_headers(message, to, None)?.into_owned();
        if let Value::Object(headers) = &mut message {
            if headers.get("to").map_or(true, Value::is_null) {
                headers.insert(
                    "to".into(),
                    Value::Array(vec![Value::String(did_of(to).to_string())]),
                );
            }
            if headers.get("from").map_or(true, Value::is_null) {
                headers.insert("from".into(), Value::String(did_of(signer).to_string()));
            }
        }
        check_from(&message, signer, "signer")?;
        let plaintext = crate::plaintext::encode(&message, encoding)?;
        let signed = crate::signed::sign(&self.crypto, signing_key, &plaintext, encoding).await?;
        self.encrypt_and_route(&signed, to, None, encoding, SenderPrivacy::Standard)
            .await
    }

    /// A signed message, unencrypted: sign(plaintext) (`application/didcomm-signed+*`),
    /// for a message anyone may read and its recipient can prove the origin of to
    /// others. `message`'s `from` is the signer's DID and `to` lists `to`, as
    /// [`pack_signed`](Self::pack_signed) sets them; nothing routes it.
    pub async fn pack_signed_unencrypted(
        &self,
        message: &serde_json::Value,
        to: &str,
        signing_key: &<C as crate::crypto::SigningService>::SigningKey,
        encoding: crate::crypto::Encoding,
    ) -> Result<Vec<u8>, MessagingError> {
        let signer = crate::crypto::SigningKey::kid(signing_key);
        let mut message = self.complete_headers(message, to, None)?.into_owned();
        if let Value::Object(headers) = &mut message {
            if headers.get("from").map_or(true, Value::is_null) {
                headers.insert("from".into(), Value::String(did_of(signer).to_string()));
            }
        }
        check_from(&message, signer, "signer")?;
        let plaintext = crate::plaintext::encode(&message, encoding)?;
        Ok(crate::signed::sign(&self.crypto, signing_key, &plaintext, encoding).await?)
    }

    /// Like [`unpack`](Self::unpack), but also accepts signed messages -- a bare one
    /// (`application/didcomm-signed+*`) or one inside encryption -- verifying the
    /// signature against the signer's resolved `kid` and requiring a plaintext `from`
    /// to be the signer's DID.
    pub async fn unpack_verified(
        &self,
        encoded_message: &[u8],
    ) -> Result<UnpackResult, MessagingError> {
        self.unpack_verified_inner(encoded_message, false).await
    }

    /// [`unpack_verified`](Self::unpack_verified), keeping a CBOR plaintext's
    /// attachment bytes out of the JSON view as
    /// [`unpack_keeping_binaries`](Self::unpack_keeping_binaries) does.
    pub async fn unpack_verified_keeping_binaries(
        &self,
        encoded_message: &[u8],
    ) -> Result<UnpackResult, MessagingError> {
        self.unpack_verified_inner(encoded_message, true).await
    }

    async fn unpack_verified_inner(
        &self,
        encoded_message: &[u8],
        keep_binaries: bool,
    ) -> Result<UnpackResult, MessagingError> {
        let (inner, encrypted) = if crate::signed::is_signed(encoded_message) {
            (encoded_message.to_vec(), None)
        } else if !crate::envelope::is_encrypted(encoded_message) {
            return plaintext_result(encoded_message, keep_binaries);
        } else {
            let (inner, metadata) = self
                .packaging
                .unpack(
                    &self.crypto,
                    self.resolver.as_ref(),
                    &self.secrets,
                    encoded_message,
                )
                .await?;
            (inner, Some(metadata))
        };
        let (plaintext, signer_kid) = if crate::signed::is_signed(&inner) {
            let verified =
                crate::signed::verify(&self.crypto, self.resolver.as_ref(), &inner).await?;
            // A signature is over a plaintext, and only that: sign(sign(...)) and
            // sign(encrypted) are no combination the spec allows.
            if crate::signed::is_signed(&verified.payload) {
                return Err(PackagingError::DisallowedNesting(
                    "a signature around a signed message",
                )
                .into());
            }
            if crate::envelope::is_encrypted(&verified.payload) {
                return Err(PackagingError::DisallowedNesting(
                    "a signature around an encrypted message",
                )
                .into());
            }
            (verified.payload, Some(verified.signer_kid))
        } else {
            (inner, None)
        };
        let (message, plaintext_encoding, binaries) = decode_plaintext(&plaintext, keep_binaries)?;
        drop(plaintext);
        let (expired, expires_time_invalid) = expiry(&message);
        if let Some(signer_kid) = &signer_kid {
            check_from(&message, signer_kid, "signer")?;
            // A signed-then-encrypted message MUST carry `to`, and it must name the
            // recipient that decrypted it -- otherwise a recipient could re-encrypt
            // someone's signed message to a third party ("surreptitious forwarding").
            if let Some(metadata) = &encrypted {
                let me = did_of(metadata.recip_key.kid());
                let addressed = message
                    .get("to")
                    .and_then(Value::as_array)
                    .is_some_and(|to| to.iter().any(|d| d.as_str().map(did_of) == Some(me)));
                if !addressed {
                    return Err(MessagingError::Header {
                        header: "to",
                        reason: format!("signed message is not addressed to {me}"),
                    });
                }
            }
        }
        // Encrypted, it was to this agent's key. A bare signature says nothing of
        // who it was handed to: only its `to` does (security review 2026-12, LIB-3).
        let addressed_to_me = encrypted.is_some() || self.addressed_to_me(&message).await;
        let sender_kid = encrypted.as_ref().and_then(|m| m.sender_kid.clone());
        let sender_protected = encrypted.as_ref().is_some_and(|m| m.sender_protected);
        if let Some(sender_kid) = &sender_kid {
            check_from(&message, sender_kid, "sender")?;
            // authcrypt(sign(plaintext)): the spec requires an error when the signer
            // isn't the authcrypt sender -- whether or not a `from` header says so.
            if let Some(signer_kid) = &signer_kid {
                if did_of(signer_kid) != did_of(sender_kid) {
                    return Err(MessagingError::Header {
                        header: "from",
                        reason: format!(
                            "signer {signer_kid} is not the authcrypt sender {sender_kid}"
                        ),
                    });
                }
            }
        }
        Ok(UnpackResult {
            unpacked: serde_json::to_vec(&message)?,
            encrypted: encrypted.is_some(),
            authenticated: sender_kid.is_some() || (signer_kid.is_some() && addressed_to_me),
            addressed_to_me,
            recipient_kid: encrypted
                .as_ref()
                .map(|m| m.recip_key.kid().to_string())
                .unwrap_or_default(),
            sender_kid,
            sender_protected,
            signer_kid,
            plaintext_encoding,
            expired,
            expires_time_invalid,
            binaries,
        })
    }

    /// Whether `message`'s `to` names a DID this agent holds a key-agreement
    /// secret for. Looks at no more than [`MOST_TO_CHECKED`] of them: each is
    /// resolved, and the message's signer chose them.
    async fn addressed_to_me(&self, message: &Value) -> bool {
        let Some(to) = message.get("to").and_then(Value::as_array) else {
            return false;
        };
        for did in to.iter().filter_map(Value::as_str).take(MOST_TO_CHECKED) {
            let Ok(doc) = self.resolver.resolve_and_parse(did_of(did)).await else {
                continue;
            };
            for vm in doc.all_key_agreements() {
                let kid = if vm.id.starts_with('#') {
                    format!("{}{}", vm.controller, vm.id)
                } else {
                    vm.id.clone()
                };
                if self.secrets.get_secret_by_kid(&kid).await.is_some() {
                    return true;
                }
            }
        }
        false
    }
}

/// The most of a bare signed message's `to` that
/// [`DIDCommMessaging::unpack_verified`] resolves to find whether it is addressed
/// to this agent.
const MOST_TO_CHECKED: usize = 16;

/// An unencrypted, unsigned message, as [`DIDCommMessaging::unpack`] returns it:
/// nothing about who sent it is proved.
fn plaintext_result(
    encoded_message: &[u8],
    keep_binaries: bool,
) -> Result<UnpackResult, MessagingError> {
    let (message, plaintext_encoding, binaries) = decode_plaintext(encoded_message, keep_binaries)?;
    let (expired, expires_time_invalid) = expiry(&message);
    Ok(UnpackResult {
        unpacked: serde_json::to_vec(&message)?,
        encrypted: false,
        authenticated: false,
        addressed_to_me: false,
        recipient_kid: String::new(),
        sender_kid: None,
        sender_protected: false,
        signer_kid: None,
        plaintext_encoding,
        expired,
        expires_time_invalid,
        binaries,
    })
}

/// [`crate::plaintext::decode`], or with `keep_binaries`
/// [`crate::plaintext::decode_keeping_binaries`].
fn decode_plaintext(
    plaintext: &[u8],
    keep_binaries: bool,
) -> Result<(Value, crate::crypto::Encoding, Binaries), MessagingError> {
    if keep_binaries {
        Ok(crate::plaintext::decode_keeping_binaries(plaintext)?)
    } else {
        let (message, encoding) = crate::plaintext::decode(plaintext)?;
        Ok((message, encoding, Binaries::new()))
    }
}

/// A plaintext `from`, when present, must be the DID owning `kid` (the authcrypt
/// sender's or the signer's key).
fn check_from(message: &Value, kid: &str, role: &str) -> Result<(), MessagingError> {
    match message.get("from") {
        None | Some(Value::Null) => Ok(()),
        Some(Value::String(from)) if did_of(from) == did_of(kid) => Ok(()),
        Some(other) => Err(MessagingError::Header {
            header: "from",
            reason: format!("{other} does not own the {role} key {kid}"),
        }),
    }
}

/// The DID part of a DID or DID URL (everything before any `#fragment`).
pub(crate) fn did_of(did_or_url: &str) -> &str {
    did_or_url.split('#').next().unwrap_or(did_or_url)
}

/// Seconds since the Unix epoch -- `std::time::SystemTime` panics on
/// `wasm32-unknown-unknown`, so go through JS there (same split as
/// `didcomm-resolver-web`'s `now_ms`).
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn now_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock before 1970")
        .as_secs()
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn now_epoch_secs() -> u64 {
    (js_sys::Date::now() / 1000.0) as u64
}

#[cfg(test)]
mod expiry_tests {
    use serde_json::json;

    #[test]
    fn a_message_past_its_expires_time_is_flagged_but_not_one_just_past_it() {
        let now = super::now_epoch_secs();
        assert_eq!(
            super::expiry(&json!({ "expires_time": now - 3600 })),
            (true, false)
        );
        assert_eq!(
            super::expiry(&json!({ "expires_time": now - 60 })),
            (false, false),
            "within the grace for clocks"
        );
        assert_eq!(
            super::expiry(&json!({ "expires_time": now + 60 })),
            (false, false)
        );
        assert_eq!(super::expiry(&json!({})), (false, false));
        assert_eq!(
            super::expiry(&json!({ "expires_time": null })),
            (false, false)
        );
    }

    #[test]
    fn an_expires_time_that_is_not_an_integer_is_flagged_invalid() {
        for bad in [
            json!("1700000000"),
            json!(1.7e9),
            json!(1700000000.5),
            json!(-5),
            json!(true),
            json!({}),
        ] {
            assert_eq!(
                super::expiry(&json!({ "expires_time": bad })),
                (false, true),
                "{bad}"
            );
        }
    }
}
