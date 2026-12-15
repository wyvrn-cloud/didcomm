//! Security review 2026-12, LIB-4: a packed message is POSTed only to a public
//! address. The endpoint comes from the recipient's DID document, which whoever
//! hands over the DID writes, and a server answers strangers. Nothing here calls
//! `allow_private_hosts`, which is process-wide: these tests have a binary of
//! their own.

use axum::{http::StatusCode, routing::post, Router};
use didcomm_agent::{features, Agent, AgentError, Identity};
use serde_json::json;

fn ping() -> serde_json::Value {
    json!({"type": features::TRUST_PING_PING, "body": {}, "return_route": "all"})
}

/// Something listening on loopback that would answer, with `name` its host in
/// the endpoint, and whether anything reached it.
async fn listening(name: &str) -> (Agent, std::sync::Arc<std::sync::atomic::AtomicBool>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let reached = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let noted = reached.clone();
    let app = Router::new().route(
        "/",
        post(move || {
            noted.store(true, std::sync::atomic::Ordering::SeqCst);
            async { (StatusCode::OK, r#"{"admin": "page"}"#) }
        }),
    );
    tokio::spawn(async move { axum::serve(listener, app).await });
    let peer = Agent::with_endpoint(
        Identity::generate().unwrap(),
        &format!("http://{name}:{port}/"),
    )
    .unwrap();
    (peer, reached)
}

#[tokio::test]
async fn an_endpoint_at_a_private_address_is_not_posted_to() {
    let alice = Agent::new(Identity::generate().unwrap()).unwrap();
    for host in ["127.0.0.1", "[::1]", "[::ffff:127.0.0.1]"] {
        let (peer, reached) = listening(host).await;
        match alice.send(&peer.did(), &ping()).await {
            Err(AgentError::NotPublic { .. }) => {}
            other => panic!("{host}: expected NotPublic, got {other:?}"),
        }
        assert!(!reached.load(std::sync::atomic::Ordering::SeqCst), "{host}");
    }
    for literal in ["10.0.0.5", "169.254.169.254", "192.168.1.1", "[fd00::1]"] {
        let peer = Agent::with_endpoint(
            Identity::generate().unwrap(),
            &format!("http://{literal}:2019/config/"),
        )
        .unwrap();
        assert!(
            matches!(
                alice.send(&peer.did(), &ping()).await,
                Err(AgentError::NotPublic { .. })
            ),
            "{literal}"
        );
    }
}

#[tokio::test]
async fn a_name_with_only_private_addresses_is_not_connected_to() {
    let alice = Agent::new(Identity::generate().unwrap()).unwrap();
    let (peer, reached) = listening("localhost").await;
    match alice.send(&peer.did(), &ping()).await {
        Err(AgentError::Http(e)) => assert!(e.is_connect() || e.is_request(), "{e}"),
        other => panic!("expected the connection refused, got {other:?}"),
    }
    assert!(!reached.load(std::sync::atomic::Ordering::SeqCst));
}

#[tokio::test]
async fn a_client_of_the_callers_own_is_not_checked() {
    let alice = Agent::new(Identity::generate().unwrap())
        .unwrap()
        .with_http_client(reqwest::Client::new());
    let (peer, reached) = listening("127.0.0.1").await;
    // Reached; what answered isn't DIDComm.
    assert!(matches!(
        alice.send(&peer.did(), &ping()).await,
        Err(AgentError::NotDidcomm { .. })
    ));
    assert!(reached.load(std::sync::atomic::Ordering::SeqCst));
}
