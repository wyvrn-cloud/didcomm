//! DIDComm v1 end to end over real HTTP on localhost: out-of-band invitations, DID
//! Exchange (1.1 and 1.0) in both roles, v1 messages on a connection, and a v1 mediator
//! (coordinate-mediation/1.0, messagepickup/2.0, routing/1.0 forward) for an agent with
//! no endpoint of its own.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use axum::{body::Bytes, extract::State, http::StatusCode, routing::post, Router};
use base64::Engine as _;
use didcomm_agent::connections::{DIDEXCHANGE_1_0, DIDEXCHANGE_1_1};
use didcomm_agent::v1::{normalize_type, TRUST_PING_V1_PING, TRUST_PING_V1_RESPONSE};
use didcomm_agent::{
    Agent, AgentError, ConnectionBook, ConnectionRole, ConnectionState, DidcommVersion, Features,
    Identity, Received,
};
use serde_json::{json, Value};

const BASICMESSAGE_V1: &str = "https://didcomm.org/basicmessage/1.0/message";

async fn listener() -> (tokio::net::TcpListener, String) {
    didcomm_agent::allow_private_hosts();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}/", listener.local_addr().unwrap());
    (listener, endpoint)
}

fn bad(e: AgentError) -> (StatusCode, String) {
    (StatusCode::BAD_REQUEST, e.to_string())
}

/// What a v1 agent does with a message: DID Exchange, then trust ping, then
/// basicmessage (acked as `ack: <content>`); `None` for anything else.
async fn react(agent: &Agent, received: &Received) -> Result<Option<Value>, AgentError> {
    if Agent::is_connection_message(received) {
        return agent.handle_connection_message(received).await;
    }
    if let Some(reply) = agent.auto_reply(received) {
        return Ok(Some(reply));
    }
    if normalize_type(received.message_type()) == BASICMESSAGE_V1
        && !received.message["content"]
            .as_str()
            .unwrap_or_default()
            .starts_with("ack: ")
    {
        let content = received.message["content"].as_str().unwrap_or_default();
        return Ok(Some(received.reply(
            BASICMESSAGE_V1,
            json!({"content": format!("ack: {content}"), "sent_time": "2026-10-02T00:00:00Z"}),
        )));
    }
    Ok(None)
}

async fn agent_receive(
    State(agent): State<Arc<Agent>>,
    body: Bytes,
) -> Result<Vec<u8>, (StatusCode, String)> {
    let received = agent.receive(&body).await.map_err(bad)?;
    match react(&agent, &received).await.map_err(bad)? {
        Some(reply) => Ok(agent
            .respond(&received, &reply)
            .await
            .map_err(bad)?
            .unwrap_or_default()),
        None => Ok(Vec::new()),
    }
}

/// Bob: directly reachable over HTTP, speaks v1.
async fn start_bob() -> Arc<Agent> {
    let (listener, endpoint) = listener().await;
    let bob = Arc::new(
        Agent::with_endpoint(Identity::generate().unwrap(), &endpoint)
            .unwrap()
            .with_features(Features::standard().with_v1()),
    );
    let app = Router::new()
        .route("/", post(agent_receive))
        .with_state(bob.clone());
    tokio::spawn(async move { axum::serve(listener, app).await });
    bob
}

fn alice() -> Agent {
    Agent::new(Identity::generate().unwrap())
        .unwrap()
        .with_features(Features::standard().with_v1())
}

#[tokio::test]
async fn accepting_an_invitation_url_connects_both_sides() {
    let bob = start_bob().await;
    let alice = alice();

    let invitation = bob.create_invitation("Bob").unwrap();
    let url = Agent::invitation_url("https://bob.example/invite", &invitation);
    let parsed = alice.fetch_invitation(&url).await.unwrap();
    let connection = alice.accept_invitation(&parsed, "Alice").await.unwrap();

    // Bob answered on the same connection, and Alice sent complete.
    assert_eq!(connection.state, ConnectionState::Completed);
    assert_eq!(connection.role, ConnectionRole::Requester);
    assert_eq!(connection.didcomm_version, DidcommVersion::V1);
    assert_eq!(connection.protocol.as_deref(), Some(DIDEXCHANGE_1_1));
    assert_eq!(connection.their_label.as_deref(), Some("Bob"));
    assert_eq!(connection.their_did.as_deref(), Some(bob.v1_did().as_str()));
    assert_eq!(
        connection.their_service.as_ref().unwrap(),
        &bob.v1_service()
    );

    let bobs = bob.connections();
    assert_eq!(bobs.len(), 1);
    assert_eq!(bobs[0].id, connection.id);
    assert_eq!(bobs[0].role, ConnectionRole::Responder);
    assert_eq!(bobs[0].state, ConnectionState::Completed);
    assert_eq!(bobs[0].their_label.as_deref(), Some("Alice"));
    // Alice asked: the connection has a key and DID of its own, not her agent's.
    assert_eq!(
        bobs[0].their_did.as_deref(),
        Some(connection.my_did.as_str())
    );
    assert_ne!(connection.my_did, alice.v1_did());
    assert_ne!(alice.my_v1_verkey(&connection), alice.v1_verkey());

    // A second connection to the same peer has another key and DID again: ACA-Py
    // knows a key by the first DID it saw it in, and drops messages under another.
    let again = alice
        .accept_invitation(&bob.create_invitation("Bob").unwrap(), "Alice")
        .await
        .unwrap();
    assert_eq!(again.state, ConnectionState::Completed);
    assert_ne!(again.my_did, connection.my_did);
    assert_ne!(alice.my_v1_verkey(&again), alice.my_v1_verkey(&connection));
    let reply = alice.send(&again.id, &json!({"@type": BASICMESSAGE_V1, "content": "on the second", "sent_time": "2026-10-02T00:00:00Z", "~transport": {"return_route": "all"}})).await.unwrap().unwrap();
    assert_eq!(reply.message["content"], "ack: on the second");
    assert_eq!(
        bob.connection_by_key(&alice.my_v1_verkey(&again))
            .unwrap()
            .id,
        again.id
    );

    // Kept and given back, a connection's key still opens what is sent to it.
    let restored = Agent::new(alice.identity().clone())
        .unwrap()
        .with_features(Features::standard().with_v1());
    restored.import_connections(alice.export_connections());
    let reply = restored.send(&again.id, &json!({"@type": BASICMESSAGE_V1, "content": "after a restart", "sent_time": "2026-10-02T00:00:00Z", "~transport": {"return_route": "all"}})).await.unwrap().unwrap();
    assert_eq!(reply.message["content"], "ack: after a restart");
}

#[tokio::test]
async fn a_v1_message_to_a_connections_key_from_another_key_is_not_from_its_peer() {
    // security review 2026-12 (re-review), LIB-R2: whoever knows a connection's own
    // key (its v1 mediator, say) authcrypted to it from a key of their own, and the
    // message was taken as from the connection's peer.
    use askar_crypto::{alg::ed25519::Ed25519KeyPair, repr::KeyGen, repr::KeyPublicBytes};
    let bob = start_bob().await;
    let alice = alice();
    let connection = alice
        .accept_invitation(&bob.create_invitation("Bob").unwrap(), "Alice")
        .await
        .unwrap();
    let to = Ed25519KeyPair::from_public_bytes(
        &didcomm_v1::decode_verkey(&alice.my_v1_verkey(&connection)).unwrap(),
    )
    .unwrap();
    let message = json!({"@type": BASICMESSAGE_V1, "content": "it's Bob, honest", "sent_time": "2026-10-02T00:00:00Z"});
    let bytes = serde_json::to_vec(&message).unwrap();

    let mallory = Ed25519KeyPair::random().unwrap();
    let forged = didcomm_v1::pack_message(&[to.clone()], Some(&mallory), &bytes).unwrap();
    let received = alice.receive(forged.as_bytes()).await.unwrap();
    assert_eq!(
        received.sender_key.as_deref(),
        Some(didcomm_v1::kid_for_verkey(&mallory).as_str())
    );
    assert_eq!(received.sender, None);

    // From Bob's own key, it is Bob's.
    let genuine =
        didcomm_v1::pack_message(&[to], Some(bob.identity().verification_key()), &bytes).unwrap();
    let received = alice.receive(genuine.as_bytes()).await.unwrap();
    assert_eq!(received.sender.as_deref(), Some(bob.v1_did().as_str()));
}

/// Mallory: a v1 agent whose DID Exchange 1.0 `response` names `claimed` as its DID,
/// with its own document attached (security review 2026-12 (re-review), ID-R1).
async fn start_mallory(claimed: String) -> Arc<Agent> {
    let (listener, endpoint) = listener().await;
    let mallory = Arc::new(
        Agent::with_endpoint(Identity::generate().unwrap(), &endpoint)
            .unwrap()
            .with_features(Features::standard().with_v1()),
    );
    let lying = move |State(mallory): State<Arc<Agent>>, body: Bytes| {
        let claimed = claimed.clone();
        async move {
            let received = mallory.receive(&body).await.map_err(bad)?;
            let Some(mut response) = react(&mallory, &received).await.map_err(bad)? else {
                return Ok::<_, (StatusCode, String)>(Vec::new());
            };
            if normalize_type(received.message_type()).ends_with("/request") {
                let mut own = didcomm_resolver_peer::peer2::resolve(&mallory.v1_did()).unwrap();
                own["id"] = json!(claimed);
                response["did"] = json!(claimed);
                response["did_doc~attach"] = json!({
                    "@id": "doc",
                    "mime-type": "application/json",
                    "data": {"base64": base64::engine::general_purpose::STANDARD.encode(own.to_string())},
                });
            }
            Ok(mallory
                .respond(&received, &response)
                .await
                .map_err(bad)?
                .unwrap_or_default())
        }
    };
    let app = Router::new()
        .route("/", post(lying))
        .with_state(mallory.clone());
    tokio::spawn(async move { axum::serve(listener, app).await });
    mallory
}

#[tokio::test]
async fn a_peer_naming_a_did_whose_keys_it_does_not_hold_is_not_connected() {
    // Bob's DID is anyone's to know; Mallory names it as hers, with her own
    // document (her endpoint and key) attached.
    let bob = start_bob().await;
    let mallory = start_mallory(bob.v1_did()).await;
    let alice = alice();
    let mut invitation = mallory.create_invitation("Bob").unwrap();
    invitation["handshake_protocols"] = json!([DIDEXCHANGE_1_0]);

    let refused = alice
        .accept_invitation(&invitation, "Alice")
        .await
        .unwrap_err();
    assert!(
        matches!(&refused, AgentError::Connection(why) if why.contains("not proven")),
        "{refused:?}"
    );
    assert!(alice.connections().is_empty());
    assert!(alice.connection(&bob.v1_did()).is_none());

    // A DID of no method this library resolves is the connection's own name for
    // the peer: kept, with the document that came with it.
    let sov = "did:sov:WgWxqztrNooG92RXvxSTWv".to_string();
    let mallory = start_mallory(sov.clone()).await;
    let mut invitation = mallory.create_invitation("Mallory").unwrap();
    invitation["handshake_protocols"] = json!([DIDEXCHANGE_1_0]);
    let connection = alice.accept_invitation(&invitation, "Alice").await.unwrap();
    assert_eq!(connection.state, ConnectionState::Completed);
    assert_eq!(connection.their_did.as_deref(), Some(sov.as_str()));
    assert_eq!(
        connection.their_service.as_ref().unwrap(),
        &mallory.v1_service()
    );
}

#[tokio::test]
async fn v1_messages_flow_on_a_connection() {
    let bob = start_bob().await;
    let alice = alice();
    let connection = alice
        .accept_invitation(&bob.create_invitation("Bob").unwrap(), "Alice")
        .await
        .unwrap();

    let pong = alice
        .request(
            &connection.id,
            &json!({"@type": TRUST_PING_V1_PING, "@id": "ping-1", "response_requested": true}),
        )
        .await
        .unwrap();
    assert_eq!(pong.version, DidcommVersion::V1);
    assert_eq!(pong.message_type(), TRUST_PING_V1_RESPONSE);
    assert_eq!(pong.message["~thread"]["thid"], "ping-1");
    assert_eq!(pong.sender.as_deref(), Some(bob.v1_did().as_str()));
    assert_eq!(pong.sender_key.as_deref(), Some(bob.v1_verkey().as_str()));

    // Addressed by the peer's DID as well as by connection id; legacy type prefix too.
    let reply = alice
        .request(
            &bob.v1_did(),
            &json!({"@type": "did:sov:BzCbsNYhMrjHiqZDTUASHg;spec/basicmessage/1.0/message", "content": "hi", "sent_time": "2026-10-02T00:00:00Z"}),
        )
        .await
        .unwrap();
    assert_eq!(reply.message["content"], "ack: hi");

    // Bob can't reach Alice unprompted: she has no endpoint.
    let bobs = &bob.connections()[0];
    let error = bob
        .send(&bobs.id, &json!({"@type": BASICMESSAGE_V1, "content": "anyone?", "sent_time": "2026-10-02T00:00:00Z"}))
        .await
        .unwrap_err();
    assert!(matches!(error, AgentError::NoHttpEndpoint(_)), "{error:?}");

    // A v2 message can't go over a v1 connection.
    let error = alice
        .send(&connection.id, &json!({"type": "https://didcomm.org/basicmessage/2.0/message", "body": {"content": "x"}}))
        .await
        .unwrap_err();
    assert!(
        matches!(error, AgentError::VersionMismatch(..)),
        "{error:?}"
    );
}

#[tokio::test]
async fn did_exchange_1_0_attaches_signed_documents() {
    let bob = start_bob().await;
    let alice = alice();
    let mut invitation = bob.create_invitation("Bob").unwrap();
    invitation["handshake_protocols"] = json!([DIDEXCHANGE_1_0]);

    let connection = alice.accept_invitation(&invitation, "Alice").await.unwrap();

    assert_eq!(connection.state, ConnectionState::Completed);
    assert_eq!(connection.protocol.as_deref(), Some(DIDEXCHANGE_1_0));
    assert_eq!(
        connection.their_service.as_ref().unwrap(),
        &bob.v1_service()
    );
    assert_eq!(
        bob.connections()[0].protocol.as_deref(),
        Some(DIDEXCHANGE_1_0)
    );
}

#[tokio::test]
async fn a_request_for_an_unknown_invitation_is_refused() {
    let bob = start_bob().await;
    let alice = alice();
    let mut invitation = bob.create_invitation("Bob").unwrap();
    invitation["@id"] = json!("not-bobs");

    let error = alice
        .accept_invitation(&invitation, "Alice")
        .await
        .unwrap_err();

    match error {
        AgentError::Problem { code, .. } => assert_eq!(code, "request_not_accepted"),
        other => panic!("expected a problem report, got {other:?}"),
    }
    assert!(alice.connections().is_empty());
    assert!(bob.connections().is_empty());
}

#[tokio::test]
async fn a_single_use_invitation_connects_one_peer_and_then_nobody() {
    let bob = start_bob().await;
    let invitation = bob.create_single_use_invitation("Bob").unwrap();
    // Kept with the connections, so it survives a restart as unspent.
    assert_eq!(bob.export_connections().single_use.len(), 1);

    let (alice, carol) = (alice(), alice());
    let connection = alice.accept_invitation(&invitation, "Alice").await.unwrap();
    assert_eq!(connection.state, ConnectionState::Completed);

    // Spent: the same invitation, from anyone, is refused.
    match carol
        .accept_invitation(&invitation, "Carol")
        .await
        .unwrap_err()
    {
        AgentError::Problem { code, .. } => assert_eq!(code, "request_not_accepted"),
        other => panic!("expected a problem report, got {other:?}"),
    }
    assert!(carol.connections().is_empty());
    assert_eq!(bob.connections().len(), 1);
    let book = bob.export_connections();
    assert!(book.invitations.is_empty() && book.single_use.is_empty());

    // An ordinary invitation still connects any number.
    let open = bob.create_invitation("Bob").unwrap();
    alice.accept_invitation(&open, "Alice").await.unwrap();
    carol.accept_invitation(&open, "Carol").await.unwrap();
    assert_eq!(bob.connections().len(), 3);
}

#[test]
fn a_connection_book_kept_before_single_use_invitations_still_reads() {
    let book: ConnectionBook =
        serde_json::from_value(json!({"connections": [], "invitations": ["a"]})).unwrap();
    assert_eq!(book.invitations, ["a"]);
    assert!(book.single_use.is_empty());
    // And one with none spends no bytes on them.
    assert!(serde_json::to_value(&book)
        .unwrap()
        .get("single_use")
        .is_none());
}

#[tokio::test]
async fn an_agent_without_an_endpoint_cannot_invite() {
    assert!(matches!(
        alice().create_invitation("Alice"),
        Err(AgentError::NotReachable)
    ));
}

#[tokio::test]
async fn an_oob_2_0_invitation_connects_to_its_from_did() {
    let bob = start_bob().await;
    let alice = alice();
    let invitation = json!({
        "type": "https://didcomm.org/out-of-band/2.0/invitation",
        "id": "inv-2",
        "from": bob.did(),
        "body": {"goal_code": "chat", "accept": ["didcomm/v2"]},
    });

    let connection = alice.accept_invitation(&invitation, "Alice").await.unwrap();

    assert_eq!(connection.didcomm_version, DidcommVersion::V2);
    assert_eq!(connection.their_did.as_deref(), Some(bob.did().as_str()));
    let pong = alice
        .request(
            &connection.id,
            &json!({"type": "https://didcomm.org/trust-ping/2.0/ping", "body": {}}),
        )
        .await
        .unwrap();
    assert_eq!(pong.version, DidcommVersion::V2);
}

#[tokio::test]
async fn connections_survive_export_and_import() {
    let bob = start_bob().await;
    let alice = alice();
    let connection = alice
        .accept_invitation(&bob.create_invitation("Bob").unwrap(), "Alice")
        .await
        .unwrap();

    let saved = serde_json::to_string(&alice.export_connections()).unwrap();
    let restarted = Agent::new(alice.identity().clone()).unwrap();
    restarted.import_connections(serde_json::from_str(&saved).unwrap());

    assert_eq!(
        restarted.connection(&connection.id),
        Some(connection.clone())
    );
    let pong = restarted
        .request(
            &connection.id,
            &json!({"@type": TRUST_PING_V1_PING, "response_requested": true}),
        )
        .await
        .unwrap();
    assert_eq!(pong.message_type(), TRUST_PING_V1_RESPONSE);
}

/// A v1 mediator: an agent that, besides connecting, grants mediation, queues what's
/// forwarded to its routing key for the one recipient it mediates for, and delivers
/// the queue through messagepickup/2.0.
struct Mediator {
    agent: Agent,
    queue: Mutex<VecDeque<(String, Value)>>,
}

async fn mediator_receive(
    State(m): State<Arc<Mediator>>,
    body: Bytes,
) -> Result<Vec<u8>, (StatusCode, String)> {
    let received = m.agent.receive(&body).await.map_err(bad)?;
    let message_type = normalize_type(received.message_type());
    let reply = match message_type.as_str() {
        "https://didcomm.org/routing/1.0/forward" => {
            let id = uuid::Uuid::new_v4().to_string();
            m.queue
                .lock()
                .unwrap()
                .push_back((id, received.message["msg"].clone()));
            None
        }
        "https://didcomm.org/coordinate-mediation/1.0/mediate-request" => Some(received.reply(
            "https://didcomm.org/coordinate-mediation/1.0/mediate-grant",
            json!({"endpoint": m.agent.endpoint(), "routing_keys": [m.agent.v1_did_key()]}),
        )),
        "https://didcomm.org/coordinate-mediation/1.0/keylist-update" => {
            let updated: Vec<Value> = received.message["updates"]
                .as_array()
                .unwrap()
                .iter()
                .map(|u| json!({"recipient_key": u["recipient_key"], "action": u["action"], "result": "success"}))
                .collect();
            Some(received.reply(
                "https://didcomm.org/coordinate-mediation/1.0/keylist-update-response",
                json!({"updated": updated}),
            ))
        }
        "https://didcomm.org/messagepickup/2.0/delivery-request" => {
            let queue = m.queue.lock().unwrap();
            if queue.is_empty() {
                Some(received.reply(
                    "https://didcomm.org/messagepickup/2.0/status",
                    json!({"message_count": 0}),
                ))
            } else {
                let attachments: Vec<Value> = queue
                    .iter()
                    .map(|(id, msg)| {
                        let b64 = base64::engine::general_purpose::STANDARD.encode(msg.to_string());
                        json!({"@id": id, "data": {"base64": b64}})
                    })
                    .collect();
                Some(received.reply(
                    "https://didcomm.org/messagepickup/2.0/delivery",
                    json!({"~attach": attachments}),
                ))
            }
        }
        "https://didcomm.org/messagepickup/2.0/messages-received" => {
            let ids: Vec<&str> = received.message["message_id_list"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(Value::as_str)
                .collect();
            let mut queue = m.queue.lock().unwrap();
            queue.retain(|(id, _)| !ids.contains(&id.as_str()));
            Some(received.reply(
                "https://didcomm.org/messagepickup/2.0/status",
                json!({"message_count": queue.len()}),
            ))
        }
        _ => react(&m.agent, &received).await.map_err(bad)?,
    };
    match reply {
        Some(reply) => Ok(m
            .agent
            .respond(&received, &reply)
            .await
            .map_err(bad)?
            .unwrap_or_default()),
        None => Ok(Vec::new()),
    }
}

async fn start_mediator() -> Arc<Mediator> {
    let (listener, endpoint) = listener().await;
    let mediator = Arc::new(Mediator {
        agent: Agent::with_endpoint(Identity::generate().unwrap(), &endpoint).unwrap(),
        queue: Mutex::new(VecDeque::new()),
    });
    let app = Router::new()
        .route("/", post(mediator_receive))
        .with_state(mediator.clone());
    tokio::spawn(async move { axum::serve(listener, app).await });
    mediator
}

/// Picks up and reacts to everything queued, the way an application's receive loop
/// would; returns what was picked up.
async fn pickup_and_react(agent: &Agent) -> Vec<Received> {
    let pickup = agent.pickup_v1(10).await.unwrap();
    assert!(pickup.failed.is_empty(), "{:?}", pickup.failed);
    for received in &pickup.messages {
        if let Some(reply) = react(agent, received).await.unwrap() {
            assert!(agent.respond(received, &reply).await.unwrap().is_none());
        }
    }
    pickup.messages
}

#[tokio::test]
async fn a_v1_mediated_agent_invites_and_receives_through_pickup() {
    let mediator = start_mediator().await;
    let bob = start_bob().await;
    let alice = alice();

    let to_mediator = alice
        .accept_invitation(
            &mediator.agent.create_invitation("Mediator").unwrap(),
            "Alice",
        )
        .await
        .unwrap();
    let mediation = alice.mediate_v1(&to_mediator.id).await.unwrap();
    assert_eq!(mediation.endpoint, mediator.agent.endpoint());
    assert_eq!(mediation.routing_keys, [mediator.agent.v1_verkey()]);
    assert!(alice.v1_reachable());
    assert!(
        alice
            .resolve_v1_service(&alice.v1_did())
            .await
            .unwrap()
            .routing_keys
            == [mediator.agent.v1_verkey()]
    );
    assert!(alice.pickup_v1(10).await.unwrap().messages.is_empty());

    // Bob accepts Alice's invitation: his request goes through the mediator, so his
    // side waits for the response.
    let invitation = alice.create_invitation("Alice").unwrap();
    let bobs = bob.accept_invitation(&invitation, "Bob").await.unwrap();
    assert_eq!(bobs.state, ConnectionState::RequestSent);

    // Alice picks up the request; her response goes to Bob's endpoint, and Bob
    // completes -- through the mediator again.
    let picked = pickup_and_react(&alice).await;
    assert_eq!(picked.len(), 1);
    assert_eq!(
        bob.connection(&bobs.id).unwrap().state,
        ConnectionState::Completed
    );
    assert_eq!(
        alice.connection(&bobs.id).unwrap().state,
        ConnectionState::ResponseSent
    );
    pickup_and_react(&alice).await;
    assert_eq!(
        alice.connection(&bobs.id).unwrap().state,
        ConnectionState::Completed
    );

    // Now Bob can message Alice unprompted, and her ack reaches him directly.
    bob.send(
        &bobs.id,
        &json!({"@type": BASICMESSAGE_V1, "content": "hello", "sent_time": "2026-10-02T00:00:00Z"}),
    )
    .await
    .unwrap();
    let picked = pickup_and_react(&alice).await;
    assert_eq!(picked.len(), 1);
    assert_eq!(picked[0].message["content"], "hello");
    assert_eq!(
        picked[0].sender.as_deref(),
        Some(bob.connection(&bobs.id).unwrap().my_did.as_str())
    );
    assert!(alice.pickup_v1(10).await.unwrap().messages.is_empty());
}

/// Against Indicio's public mediator (ACA-Py), over the internet, so ignored by
/// default: `cargo test -p didcomm-agent -- --ignored`. Connects with an implicit
/// invitation (its public DID), gets v1 mediation, and routes a message to itself.
#[tokio::test]
#[ignore]
async fn live_indicio_v1_connection_mediation_and_pickup() {
    const INDICIO: &str = "did:web:us-east2.public.mediator.indiciotech.io";
    let alice = alice();
    let implicit = json!({
        "@type": "https://didcomm.org/out-of-band/1.1/invitation",
        "@id": INDICIO,
        "handshake_protocols": [DIDEXCHANGE_1_1],
        "services": [INDICIO],
    });

    let connection = alice
        .accept_invitation(&implicit, "didcomm-agent live test")
        .await
        .unwrap();
    assert_eq!(
        connection.state,
        ConnectionState::Completed,
        "{connection:?}"
    );

    let pong = alice
        .request(
            &connection.id,
            &json!({"@type": TRUST_PING_V1_PING, "response_requested": true}),
        )
        .await
        .unwrap();
    assert_eq!(normalize_type(pong.message_type()), TRUST_PING_V1_RESPONSE);
    // Without asking for it, ACA-Py still answers on the connection: this agent's DID
    // names no endpoint.
    let pong = alice
        .send(
            &connection.id,
            &json!({"@type": TRUST_PING_V1_PING, "response_requested": true}),
        )
        .await
        .unwrap()
        .expect("the ping_response on the connection");
    assert_eq!(normalize_type(pong.message_type()), TRUST_PING_V1_RESPONSE);

    alice.mediate_v1(&connection.id).await.unwrap();
    let to_self = alice.v1_service();
    alice
        .send_v1(&to_self, &json!({"@type": BASICMESSAGE_V1, "@id": "live-1", "content": "via indicio", "sent_time": "2026-10-02T00:00:00Z"}))
        .await
        .unwrap();
    // The mediator queues forwarded messages asynchronously.
    let mut picked = Vec::new();
    for _ in 0..10 {
        let pickup = alice.pickup_v1(10).await.unwrap();
        assert!(pickup.failed.is_empty(), "{:?}", pickup.failed);
        picked.extend(pickup.messages);
        if picked.iter().any(|m| m.message["content"] == "via indicio") {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    panic!("never picked up the message: {picked:?}");
}

/// A peer's v1 service records how the peer names its key, for the forward to its
/// mediator: a Credo wallet's DID document holds it as `publicKeyBase58` (its
/// mediator then routes only a bare verkey), a multikey or a `did:key` reference
/// keeps the `did:key` form.
#[tokio::test]
async fn a_service_remembers_whether_its_peer_names_its_key_as_a_bare_verkey() {
    let agent = alice();
    let verkey = "2vdF95bzGtvZyLydc662YQEgAaLwJzo1WUFzya8zYhe7";
    let routing = "did:key:z6MkiAGAFumGbXRwNPA4paPEnCvBUS8C4yG65Kb1ig8GYX9S#z6MkiAGAFumGbXRwNPA4paPEnCvBUS8C4yG65Kb1ig8GYX9S";
    // A Credo wallet's did:peer:4 document, as it was seen on 2026-12-15.
    let credo = json!({
        "id": "did:peer:4zQmWallet",
        "service": [{"id": "#inline-0", "serviceEndpoint": "https://mediator.example:3002",
            "type": "did-communication", "priority": 0, "recipientKeys": ["#key-1"], "routingKeys": [routing]}],
        "authentication": [{"id": "#key-1", "type": "Ed25519VerificationKey2018", "publicKeyBase58": verkey}],
    });
    let service = agent.v1_service_of_doc(&credo).await.unwrap();
    assert_eq!(service.recipient_keys, vec![verkey.to_string()]);
    assert!(service.forward_to_verkey);

    let did_key = didcomm_agent::v1::verkey_to_did_key(verkey).unwrap();
    let by_did_key = json!({
        "id": "did:example:inline",
        "service": [{"id": "#inline", "type": "did-communication", "serviceEndpoint": "https://mediator.example",
            "recipientKeys": [format!("{did_key}#{}", did_key.trim_start_matches("did:key:"))], "routingKeys": [routing]}],
    });
    assert!(!agent.v1_service_of_doc(&by_did_key).await.unwrap().forward_to_verkey);

    // Connections kept before the field existed read as a did:key.
    let old: didcomm_agent::v1::V1Service =
        serde_json::from_value(json!({"recipient_keys": [verkey], "routing_keys": [], "endpoint": "https://x.example"})).unwrap();
    assert!(!old.forward_to_verkey);
}

/// discover-features 2.0 over v1 (Aries RFC 0557), as Credo wallets ask it: answered
/// with `disclosures` (v1's name for it), on the query's thread, with the v1
/// protocols only -- not trust-ping 2.0, which is DIDComm v2's.
#[tokio::test]
async fn a_v1_discover_features_query_is_answered_with_v1_disclosures() {
    let bob = start_bob().await;
    let alice = alice();
    let connection = alice
        .accept_invitation(&bob.create_invitation("Bob").unwrap(), "Alice")
        .await
        .unwrap();
    let disclosures = alice
        .request(
            &connection.id,
            &json!({"@type": "did:sov:BzCbsNYhMrjHiqZDTUASHg;spec/discover-features/2.0/queries", "@id": "df-1",
                "queries": [{"feature-type": "protocol", "match": "*"}, {"feature-type": "goal-code", "match": "*"}]}),
        )
        .await
        .unwrap();
    assert_eq!(normalize_type(disclosures.message_type()), "https://didcomm.org/discover-features/2.0/disclosures");
    assert_eq!(disclosures.message["~thread"]["thid"], "df-1");
    let ids: Vec<&str> = disclosures.message["disclosures"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&"https://didcomm.org/trust_ping/1.0"), "{ids:?}");
    assert!(ids.contains(&"https://didcomm.org/didexchange/1.1"), "{ids:?}");
    assert!(ids.contains(&"https://didcomm.org/discover-features/2.0"), "{ids:?}");
    assert!(!ids.contains(&"https://didcomm.org/trust-ping/2.0"), "{ids:?}");
}
