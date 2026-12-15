//! End-to-end proof that the layers built so far actually compose: pack a message "to"
//! a DID (not a raw key), resolving through a `DIDResolver`, for both DIDComm v2
//! encryption modes, then unpack it back out the other side.
//!
//! Uses a trivial in-memory `StaticResolver` rather than `didcomm-resolver-peer` -- this
//! test is about `PackagingService`'s own logic (resolve -> extract key -> crypto),
//! which should work with *any* conforming `DIDResolver`, not about did:peer:2
//! specifically (that's already covered in didcomm-resolver-peer's own tests).

use std::collections::HashMap;

use askar_crypto::{
    alg::x25519::X25519KeyPair,
    repr::{KeyGen, KeyPublicBytes},
};
use async_trait::async_trait;
use serde_json::{json, Value};

use didcomm_core::crypto::Encoding;
use didcomm_core::packaging::{Method, PackagingService};
use didcomm_core::resolver::{DIDResolver, ResolutionError};
use didcomm_core::secrets::InMemorySecretsManager;
use didcomm_crypto_askar::{AskarCryptoService, AskarSecretKey};
use didcomm_multiformats::{multibase, multicodec};

struct StaticResolver(HashMap<String, Value>);

#[async_trait]
impl DIDResolver for StaticResolver {
    async fn resolve(&self, did: &str) -> Result<Value, ResolutionError> {
        self.0
            .get(did)
            .cloned()
            .ok_or_else(|| ResolutionError::Resolution(format!("not found: {did}")))
    }

    async fn is_resolvable(&self, did: &str) -> bool {
        self.0.contains_key(did)
    }
}

fn multikey(pub_bytes: &[u8]) -> String {
    format!(
        "z{}",
        multibase::encode_base58btc(multicodec::wrap(multicodec::X25519_PUB, pub_bytes))
    )
}

fn make_doc(did: &str, pub_bytes: &[u8]) -> Value {
    json!({
        "id": did,
        "verificationMethod": [{
            "id": "#key-1",
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": multikey(pub_bytes),
        }],
        "keyAgreement": ["#key-1"],
    })
}

/// A document with one `keyAgreement` entry per key in `pub_bytes_list` -- the shape
/// multi-device identity needs (see `didcomm_diddoc::DidDocument::all_key_agreements`'s
/// own doc comment): one independent, never-shared key per device.
fn make_multi_device_doc(did: &str, pub_bytes_list: &[Vec<u8>]) -> Value {
    let verification_method: Vec<Value> = pub_bytes_list
        .iter()
        .enumerate()
        .map(|(i, pub_bytes)| {
            json!({
                "id": format!("#key-{}", i + 1),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": multikey(pub_bytes),
            })
        })
        .collect();
    let key_agreement: Vec<Value> = (1..=pub_bytes_list.len())
        .map(|i| json!(format!("#key-{i}")))
        .collect();
    json!({
        "id": did,
        "verificationMethod": verification_method,
        "keyAgreement": key_agreement,
    })
}

#[test]
fn packs_and_unpacks_anonymous_and_authenticated_messages_by_did() {
    let recipient_key = X25519KeyPair::random().unwrap();
    let recipient_pub = recipient_key.with_public_bytes(<[u8]>::to_vec);
    let recipient_did = "did:example:recipient";

    let sender_key = X25519KeyPair::random().unwrap();
    let sender_pub = sender_key.with_public_bytes(<[u8]>::to_vec);
    let sender_did = "did:example:sender";

    let mut docs = HashMap::new();
    docs.insert(
        recipient_did.to_string(),
        make_doc(recipient_did, &recipient_pub),
    );
    docs.insert(sender_did.to_string(), make_doc(sender_did, &sender_pub));
    let resolver = StaticResolver(docs);

    let secrets = InMemorySecretsManager::<AskarSecretKey>::new();
    secrets.add_secret(AskarSecretKey::new(
        format!("{recipient_did}#key-1"),
        recipient_key,
    ));
    secrets.add_secret(AskarSecretKey::new(
        format!("{sender_did}#key-1"),
        sender_key,
    ));

    let crypto = AskarCryptoService;
    let packaging = PackagingService;

    pollster::block_on(async {
        // Anonymous encryption (ECDH-ES): no `frm`.
        let packed = packaging
            .pack(
                &crypto,
                &resolver,
                &secrets,
                b"Hello world!",
                &[recipient_did],
                None,
                Encoding::Json,
            )
            .await
            .expect("packs anonymously");
        let (plaintext, metadata) = packaging
            .unpack(&crypto, &resolver, &secrets, &packed)
            .await
            .expect("unpacks anonymously");
        assert_eq!(plaintext, b"Hello world!");
        assert_eq!(metadata.method, Method::EcdhEs);
        assert!(metadata.sender_kid.is_none());

        // Authenticated encryption (ECDH-1PU): with `frm`.
        let packed = packaging
            .pack(
                &crypto,
                &resolver,
                &secrets,
                b"Hello world!",
                &[recipient_did],
                Some(sender_did),
                Encoding::Json,
            )
            .await
            .expect("packs authenticated");
        let (plaintext, metadata) = packaging
            .unpack(&crypto, &resolver, &secrets, &packed)
            .await
            .expect("unpacks authenticated");
        assert_eq!(plaintext, b"Hello world!");
        assert_eq!(metadata.method, Method::Ecdh1Pu);
        assert_eq!(
            metadata.sender_kid.as_deref(),
            Some(format!("{sender_did}#key-1").as_str())
        );
    });
}

#[test]
fn packing_to_a_multi_device_did_reaches_every_device_but_no_stranger() {
    // Three of "Bob's" devices, one independent keyAgreement key each -- never
    // shared, per DIDComm Messaging v2.1's own recommended default for exactly this.
    let device_keys: Vec<X25519KeyPair> =
        (0..3).map(|_| X25519KeyPair::random().unwrap()).collect();
    let device_pub_bytes: Vec<Vec<u8>> = device_keys
        .iter()
        .map(|k| k.with_public_bytes(<[u8]>::to_vec))
        .collect();
    let bob_did = "did:example:bob-multi-device";

    // A fourth key, never listed in Bob's document at all -- an eavesdropper who
    // somehow obtained a copy of the packed bytes, not one of Bob's own devices.
    let stranger_key = X25519KeyPair::random().unwrap();

    let mut docs = HashMap::new();
    docs.insert(
        bob_did.to_string(),
        make_multi_device_doc(bob_did, &device_pub_bytes),
    );
    let resolver = StaticResolver(docs);

    let secrets = InMemorySecretsManager::<AskarSecretKey>::new();
    for (i, key) in device_keys.iter().enumerate() {
        secrets.add_secret(AskarSecretKey::new(
            format!("{bob_did}#key-{}", i + 1),
            key.clone(),
        ));
    }

    let crypto = AskarCryptoService;
    let packaging = PackagingService;

    pollster::block_on(async {
        let packed = packaging
            .pack(
                &crypto,
                &resolver,
                &secrets,
                b"Hello, every device!",
                &[bob_did],
                None,
                Encoding::Json,
            )
            .await
            .expect("packs to every one of Bob's devices at once");

        // Each of Bob's three devices independently decrypts the exact same packed
        // bytes, using only its own key -- no coordination between them, no shared
        // secret, exactly as if each held a completely separate identity's key.
        for (i, key) in device_keys.iter().enumerate() {
            let own_secrets = InMemorySecretsManager::<AskarSecretKey>::new();
            own_secrets.add_secret(AskarSecretKey::new(
                format!("{bob_did}#key-{}", i + 1),
                key.clone(),
            ));
            let (plaintext, _) = packaging
                .unpack(&crypto, &resolver, &own_secrets, &packed)
                .await
                .unwrap_or_else(|e| panic!("device {i} failed to decrypt its own copy: {e}"));
            assert_eq!(plaintext, b"Hello, every device!");
        }

        // A device that was never one of Bob's -- holding only the stranger key --
        // has no recognized recipient key at all in the packed envelope.
        let stranger_secrets = InMemorySecretsManager::<AskarSecretKey>::new();
        stranger_secrets.add_secret(AskarSecretKey::new(
            format!("{bob_did}#key-99"),
            stranger_key,
        ));
        let err = packaging
            .unpack(&crypto, &resolver, &stranger_secrets, &packed)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            didcomm_core::packaging::PackagingError::NoRecognizedRecipient
        ));
    });
}

/// A kid named as a recipient must be one its DID lists under `keyAgreement`: one
/// under no relationship (multi-device/1.0's recovery keys; DID Core 1.0 §5.3) is
/// not encrypted to.
#[test]
fn a_recipient_kid_its_document_binds_to_no_relationship_is_not_encrypted_to() {
    let agreed = X25519KeyPair::random()
        .unwrap()
        .with_public_bytes(<[u8]>::to_vec);
    let unbound = X25519KeyPair::random()
        .unwrap()
        .with_public_bytes(<[u8]>::to_vec);
    let did = "did:example:recipient";
    let document = json!({
        "id": did,
        "verificationMethod": [
            { "id": "#key-1", "type": "Multikey", "controller": did, "publicKeyMultibase": multikey(&agreed) },
            { "id": "#recovery-1", "type": "Multikey", "controller": did, "publicKeyMultibase": multikey(&unbound) },
        ],
        "keyAgreement": ["#key-1"],
    });
    let resolver = StaticResolver(HashMap::from([(did.to_string(), document)]));
    let crypto = AskarCryptoService;
    pollster::block_on(async {
        assert!(PackagingService
            .recip_keys_for_kid_or_all_for_did(&crypto, &resolver, &format!("{did}#key-1"))
            .await
            .is_ok());
        assert!(PackagingService
            .recip_keys_for_kid_or_all_for_did(&crypto, &resolver, &format!("{did}#recovery-1"))
            .await
            .is_err());
    });
}

/// Security review 2026-12, SVC-1: a sender's document listing, for key agreement,
/// another DID's `#key-1` (holding someone else's key) beside a `#key-1` of its own.
/// Matched by fragment, its own `#key-1` passed as listed; it is matched by
/// absolute id now, so a message authcrypted with it isn't opened.
#[test]
fn a_sender_key_listed_only_under_another_dids_id_does_not_authenticate() {
    let recipient_key = X25519KeyPair::random().unwrap();
    let recipient_pub = recipient_key.with_public_bytes(<[u8]>::to_vec);
    let recipient_did = "did:example:recipient";
    let victim_pub = X25519KeyPair::random()
        .unwrap()
        .with_public_bytes(<[u8]>::to_vec);
    let attacker_key = X25519KeyPair::random().unwrap();
    let attacker_pub = attacker_key.with_public_bytes(<[u8]>::to_vec);
    let attacker_did = "did:example:attacker";
    let decoy = json!({
        "id": attacker_did,
        "verificationMethod": [
            { "id": "did:example:victim#key-1", "type": "Multikey", "controller": "did:example:victim", "publicKeyMultibase": multikey(&victim_pub) },
            { "id": format!("{attacker_did}#key-1"), "type": "Multikey", "controller": attacker_did, "publicKeyMultibase": multikey(&attacker_pub) },
        ],
        "keyAgreement": ["did:example:victim#key-1"],
    });
    let honest = make_doc(attacker_did, &attacker_pub);

    let secrets = InMemorySecretsManager::<AskarSecretKey>::new();
    secrets.add_secret(AskarSecretKey::new(
        format!("{recipient_did}#key-1"),
        recipient_key,
    ));
    secrets.add_secret(AskarSecretKey::new(
        format!("{attacker_did}#key-1"),
        attacker_key,
    ));
    let crypto = AskarCryptoService;
    let resolver_with = |attacker_doc: Value| {
        StaticResolver(HashMap::from([
            (
                recipient_did.to_string(),
                make_doc(recipient_did, &recipient_pub),
            ),
            (attacker_did.to_string(), attacker_doc),
        ]))
    };

    pollster::block_on(async {
        let resolver = resolver_with(decoy);
        let packed = PackagingService
            .pack(
                &crypto,
                &resolver,
                &secrets,
                b"I am the victim",
                &[recipient_did],
                Some(&format!("{attacker_did}#key-1")),
                Encoding::Json,
            )
            .await
            .expect("packs");
        let refused = PackagingService
            .unpack(&crypto, &resolver, &secrets, &packed)
            .await
            .expect_err("a key listed under another DID's id authenticates nobody");
        assert!(
            matches!(
                refused,
                didcomm_core::packaging::PackagingError::SenderKeyNotKeyAgreement(_)
            ),
            "{refused:?}"
        );

        // Listed under its own id, the same key does, and the metadata names it.
        let resolver = resolver_with(honest);
        let (plaintext, metadata) = PackagingService
            .unpack(&crypto, &resolver, &secrets, &packed)
            .await
            .expect("opens");
        assert_eq!(plaintext, b"I am the victim");
        let used = metadata.sender_vm.expect("the sender's key");
        assert_eq!(
            used.public_key_multibase.as_deref(),
            Some(multikey(&attacker_pub).as_str())
        );
    });
}

/// The same id listed twice with two keys: which one decrypts is in doubt, and the
/// sender isn't taken to hold either.
#[test]
fn a_sender_id_listed_with_two_keys_does_not_authenticate() {
    let recipient_key = X25519KeyPair::random().unwrap();
    let recipient_pub = recipient_key.with_public_bytes(<[u8]>::to_vec);
    let recipient_did = "did:example:recipient";
    let sender_key = X25519KeyPair::random().unwrap();
    let sender_pub = sender_key.with_public_bytes(<[u8]>::to_vec);
    let other_pub = X25519KeyPair::random()
        .unwrap()
        .with_public_bytes(<[u8]>::to_vec);
    let sender_did = "did:example:sender";
    let doubled = json!({
        "id": sender_did,
        "verificationMethod": [
            { "id": "#key-1", "type": "Multikey", "controller": sender_did, "publicKeyMultibase": multikey(&sender_pub) },
        ],
        "keyAgreement": [
            "#key-1",
            { "id": "#key-1", "type": "Multikey", "controller": sender_did, "publicKeyMultibase": multikey(&other_pub) },
        ],
    });
    let resolver = StaticResolver(HashMap::from([
        (
            recipient_did.to_string(),
            make_doc(recipient_did, &recipient_pub),
        ),
        (sender_did.to_string(), doubled),
    ]));
    let secrets = InMemorySecretsManager::<AskarSecretKey>::new();
    secrets.add_secret(AskarSecretKey::new(
        format!("{recipient_did}#key-1"),
        recipient_key,
    ));
    secrets.add_secret(AskarSecretKey::new(
        format!("{sender_did}#key-1"),
        sender_key,
    ));
    let crypto = AskarCryptoService;
    pollster::block_on(async {
        let packed = PackagingService
            .pack(
                &crypto,
                &resolver,
                &secrets,
                b"hello",
                &[recipient_did],
                Some(&format!("{sender_did}#key-1")),
                Encoding::Json,
            )
            .await
            .expect("packs");
        assert!(PackagingService
            .unpack(&crypto, &resolver, &secrets, &packed)
            .await
            .is_err());
    });
}
