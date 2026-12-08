//! A `did:web` at a private host: refused unless the process says otherwise
//! (`allow_private_hosts`; security review 2026-12, LIB-2). In a file of its own,
//! since that is the process's.

use std::io::{Read, Write};

use didcomm_core::resolver::DIDResolver;
use didcomm_resolver_web::{allow_private_hosts, did_to_uri, DidWeb};

#[tokio::test(flavor = "multi_thread")]
async fn a_did_at_a_private_host_is_resolved_only_once_the_process_allows_it() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let did = format!("did:web:localhost%3A{port}:alice");
    let body = format!(r#"{{"id":"{did}"}}"#);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut request = [0u8; 4096];
            let read = stream.read(&mut request).unwrap_or(0);
            let asked = String::from_utf8_lossy(&request[..read]);
            let (status, body) = if asked.starts_with("GET /alice/did.json") {
                ("200 OK", body.clone())
            } else {
                ("404 Not Found", String::new())
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });

    let resolver = DidWeb::new();
    let refused = resolver.resolve(&did).await.unwrap_err().to_string();
    assert!(refused.contains("not at a public host"), "{refused}");
    allow_private_hosts();
    let document = resolver.resolve(&did).await.unwrap();
    assert_eq!(document["id"], did);
    // An IP address stays refused: the did:web spec forbids one.
    assert!(did_to_uri(&format!("did:web:127.0.0.1%3A{port}")).is_err());
}
