//! An authcrypt sender with a `did:peer:4` is the one DID in its long and short
//! forms: its key-agreement key is matched by absolute id (security review 2026-12,
//! SVC-1), and the two forms still name the same key.

use askar_crypto::alg::x25519::X25519KeyPair;
use askar_crypto::repr::{KeyGen, KeyPublicBytes, KeySecretBytes, ToSecretBytes};
use async_trait::async_trait;
use didcomm_core::crypto::Encoding;
use didcomm_core::packaging::PackagingService;
use didcomm_core::resolver::{DIDResolver, ResolutionError};
use didcomm_core::secrets::InMemorySecretsManager;
use didcomm_crypto_askar::{AskarCryptoService, AskarSecretKey};
use didcomm_multiformats::{multicodec, multikey};
use didcomm_resolver_peer::peer4::{self, Peer4, ShortForms};
use didcomm_resolver_peer::KeyPurpose;
use serde_json::{json, Value};

/// A did:example recipient, and did:peer:4 (long, and short once seen) through
/// the real resolvers.
struct Resolver {
    recipient: (String, Value),
    peer4: Box<dyn DIDResolver>,
}

#[async_trait]
impl DIDResolver for Resolver {
    async fn resolve(&self, did: &str) -> Result<Value, ResolutionError> {
        if did == self.recipient.0 {
            return Ok(self.recipient.1.clone());
        }
        self.peer4.resolve(did).await
    }
    async fn is_resolvable(&self, did: &str) -> bool {
        did == self.recipient.0 || self.peer4.is_resolvable(did).await
    }
}

#[test]
fn a_did_peer_4_sender_is_opened_by_its_long_and_its_short_form() {
    let recipient_key = X25519KeyPair::random().unwrap();
    let recipient_did = "did:example:recipient";
    let recipient_doc = json!({
        "id": recipient_did,
        "verificationMethod": [{
            "id": "#key-1", "type": "Multikey", "controller": recipient_did,
            "publicKeyMultibase": multikey::encode(multicodec::X25519_PUB, &recipient_key.with_public_bytes(<[u8]>::to_vec)),
        }],
        "keyAgreement": ["#key-1"],
    });
    let sender_key = X25519KeyPair::random().unwrap();
    let sender_multikey = multikey::encode(
        multicodec::X25519_PUB,
        &sender_key.with_public_bytes(<[u8]>::to_vec),
    );
    let long =
        peer4::generate(&[(KeyPurpose::KeyAgreement, sender_multikey.as_str())], &[]).unwrap();
    let short_forms = ShortForms::default();
    let short = short_forms.remember(&long).unwrap();
    assert_ne!(short, long);
    let resolver = Resolver {
        recipient: (recipient_did.to_string(), recipient_doc),
        peer4: Box::new(short_forms.resolving_over(Box::new(Peer4))),
    };
    let crypto = AskarCryptoService;

    pollster::block_on(async {
        for sender in [&long, &short] {
            let kid = format!("{sender}#key-1");
            let secrets = InMemorySecretsManager::<AskarSecretKey>::new();
            secrets.add_secret(AskarSecretKey::new(
                format!("{recipient_did}#key-1"),
                X25519KeyPair::from_secret_bytes(&recipient_key.to_secret_bytes().unwrap())
                    .unwrap(),
            ));
            secrets.add_secret(AskarSecretKey::new(
                kid.clone(),
                X25519KeyPair::from_secret_bytes(&sender_key.to_secret_bytes().unwrap()).unwrap(),
            ));
            let packed = PackagingService
                .pack(
                    &crypto,
                    &resolver,
                    &secrets,
                    b"hi",
                    &[recipient_did],
                    Some(&kid),
                    Encoding::Json,
                )
                .await
                .expect("packs");
            let (plaintext, metadata) = PackagingService
                .unpack(&crypto, &resolver, &secrets, &packed)
                .await
                .unwrap_or_else(|e| panic!("opens from {kid}: {e}"));
            assert_eq!(plaintext, b"hi");
            assert_eq!(metadata.sender_kid.as_deref(), Some(kid.as_str()));
            assert_eq!(
                metadata
                    .sender_vm
                    .and_then(|vm| vm.public_key_multibase)
                    .as_deref(),
                Some(sender_multikey.as_str())
            );
        }
    });
}
