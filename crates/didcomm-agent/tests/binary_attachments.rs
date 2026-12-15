//! Attachment bytes beside a message rather than inside it: a server answering on the
//! connection with a large binary attachment (`pack_reply_with_binaries`), and the
//! requester getting the bytes back (`request_keeping_binaries`). Over the
//! `didcomm/v2+cbor` profile they travel as raw `data.binary`, and never as base64;
//! to a peer that takes only plain DIDComm v2 they go as `data.base64`.

use std::sync::{Arc, Mutex};

use axum::{body::Bytes, extract::State, response::IntoResponse, routing::post, Router};
use didcomm_agent::{Agent, Binaries, Identity, NO_ENDPOINT};
use didcomm_core::plaintext::attachment_bytes;
use serde_json::{json, Value};

const GET_PIECE: &str = "https://example.org/test-pieces/1.0/get-piece";
const PIECE: &str = "https://example.org/test-pieces/1.0/piece";
const PIECE_BYTES: usize = 4 * 1024 * 1024;

/// A 4 MiB file chunk, not all one byte value.
fn piece() -> Vec<u8> {
    (0..PIECE_BYTES).map(|i| (i * 31 % 251) as u8).collect()
}

struct Server {
    agent: Agent,
    /// The last packed reply written back on the connection.
    last_reply: Mutex<Vec<u8>>,
}

/// Answers a `get-piece` on the connection with a `piece` carrying the chunk.
async fn answer(State(server): State<Arc<Server>>, body: Bytes) -> impl IntoResponse {
    let received = server.agent.receive(&body).await.unwrap();
    assert!(received.wants_reply_on_connection());
    let mut reply = received.reply(PIECE, json!({"index": 0}));
    reply["attachments"] = json!([{"id": "piece", "media_type": "application/octet-stream"}]);
    let packed = server
        .agent
        .pack_reply_with_binaries(&received, &reply, Binaries::new().with("piece", piece()))
        .await
        .unwrap();
    *server.last_reply.lock().unwrap() = packed.clone();
    packed
}

async fn server() -> Arc<Server> {
    didcomm_agent::allow_private_hosts();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/inbox", listener.local_addr().unwrap());
    let server = Arc::new(Server {
        agent: Agent::with_endpoint(Identity::generate().unwrap(), &endpoint).unwrap(),
        last_reply: Mutex::new(Vec::new()),
    });
    let app = Router::new()
        .route("/inbox", post(answer))
        .with_state(server.clone());
    tokio::spawn(async move { axum::serve(listener, app).await });
    server
}

fn get_piece() -> Value {
    json!({"type": GET_PIECE, "body": {"index": 0}})
}

#[tokio::test]
async fn a_cbor_reply_carries_its_attachment_raw_and_the_requester_keeps_it_beside_the_message() {
    let server = server().await;
    let requester = Agent::new(Identity::generate().unwrap()).unwrap();

    let (reply, binaries) = requester
        .request_keeping_binaries(&server.agent.did(), &get_piece())
        .await
        .unwrap();
    assert_eq!(reply.message_type(), PIECE);

    let wire = server.last_reply.lock().unwrap().clone();
    assert_ne!(wire[0], b'{', "a COSE envelope, not a JWE");
    assert!(
        wire.len() < PIECE_BYTES + 64 * 1024,
        "no base64 on the wire: {} bytes for a {PIECE_BYTES}-byte piece",
        wire.len()
    );

    assert_eq!(binaries.len(), 1);
    assert!(binaries.get("piece").unwrap() == piece().as_slice());
    let attachment = &reply.message["attachments"][0];
    assert_eq!(attachment["id"], "piece");
    assert_eq!(attachment["media_type"], "application/octet-stream");
    assert_eq!(
        attachment["data"],
        json!({}),
        "no bytes in the message itself"
    );
    assert!(binaries.attachment_bytes(attachment).unwrap().as_ref() == piece().as_slice());
}

#[tokio::test]
async fn to_a_requester_taking_only_json_the_bytes_go_as_data_base64() {
    let server = server().await;
    let requester =
        Agent::with_endpoint_accepting(Identity::generate().unwrap(), NO_ENDPOINT, &["didcomm/v2"])
            .unwrap();

    let (reply, binaries) = requester
        .request_keeping_binaries(&server.agent.did(), &get_piece())
        .await
        .unwrap();

    assert_eq!(server.last_reply.lock().unwrap()[0], b'{', "a JWE");
    assert!(binaries.is_empty());
    let attachment = &reply.message["attachments"][0];
    assert!(attachment["data"]["base64"].is_string());
    assert!(binaries.attachment_bytes(attachment).unwrap().as_ref() == piece().as_slice());
}

#[tokio::test]
async fn the_plain_request_still_reads_a_cbor_attachment_as_data_base64() {
    let server = server().await;
    let requester = Agent::new(Identity::generate().unwrap()).unwrap();

    let reply = requester
        .request(&server.agent.did(), &get_piece())
        .await
        .unwrap();

    assert_ne!(
        server.last_reply.lock().unwrap()[0],
        b'{',
        "a COSE envelope"
    );
    let attachment = &reply.message["attachments"][0];
    assert!(attachment["data"]["base64"].is_string());
    assert!(attachment["data"].get("binary").is_none());
    assert!(attachment_bytes(attachment).unwrap() == piece());
}

#[tokio::test]
async fn an_agent_can_advertise_json_only_or_cbor_first() {
    let identity = Identity::generate().unwrap();
    let accept_of = |did: &str| {
        let doc = didcomm_resolver_peer::peer4::decode(did).unwrap();
        doc["service"][0]["serviceEndpoint"]["accept"].clone()
    };
    assert_eq!(
        accept_of(&identity.did(NO_ENDPOINT).unwrap()),
        json!(["didcomm/v2+cbor", "didcomm/v2"])
    );
    assert_eq!(
        accept_of(
            &identity
                .did_accepting(NO_ENDPOINT, &["didcomm/v2"])
                .unwrap()
        ),
        json!(["didcomm/v2"])
    );
    let agent =
        Agent::with_endpoint_accepting(identity.clone(), NO_ENDPOINT, &["didcomm/v2"]).unwrap();
    assert_eq!(accept_of(agent.base_did()), json!(["didcomm/v2"]));

    let document = identity.did_document_accepting(
        "did:web:example.org",
        "https://example.org/didcomm",
        &["didcomm/v2+cbor", "didcomm/v2"],
    );
    assert_eq!(
        document["service"][0]["serviceEndpoint"]["accept"],
        json!(["didcomm/v2+cbor", "didcomm/v2"])
    );
    assert_eq!(
        identity.did_document("did:web:example.org", "https://example.org/didcomm")["service"][0]
            ["serviceEndpoint"]["accept"],
        json!(["didcomm/v2"])
    );
}
