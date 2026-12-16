//! The SI application-token endpoint over the guarded client transport.
#![cfg(feature = "client")]
#![allow(clippy::unwrap_used, missing_docs)]

mod support;

use ever_connect_sdk::client::{ClientOptions, EverPlatformClient, SiAppPerson};
use serde_json::{Value, json};
use std::sync::Arc;
use support::{Reply, Server};

const AUD: &str = "https://si.example.invalid";
const NOW: i64 = 1_800_000_000;

fn client(server: &Server) -> EverPlatformClient {
    let mut o = ClientOptions::new(&server.url, "works", "1.2.3");
    o.clock = Some(Arc::new(|| NOW));
    o.root_keys_file = None;
    EverPlatformClient::new(o).unwrap()
}

fn local() -> SiAppPerson {
    SiAppPerson::Local {
        member_id: "member-a".into(),
    }
}

/// Opt in with an ephemeral loopback issuer populated with the synthetic link and person.
/// The test never accepts an external host or prints credentials.
#[tokio::test]
#[ignore = "requires an enrolled, test-only loopback issuer"]
async fn loopback_issuer() {
    let port: u16 = std::env::var("EVER_CONNECT_FIXTURE_PORT")
        .unwrap()
        .parse()
        .unwrap();
    let authority = std::env::var("EVER_CONNECT_FIXTURE_BEARER").unwrap();
    let origin = format!("http://127.0.0.1:{port}");
    let mut options = ClientOptions::new(&origin, "works", "1.2.3");
    options.root_keys_file = None;
    let api = EverPlatformClient::new(options).unwrap();
    let response = api
        .si_app_token("link-a", &local(), &authority, AUD)
        .await
        .unwrap();
    assert_eq!(response.api_url, AUD);
    assert!(
        api.si_app_token("other", &local(), &authority, AUD)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn issues_only_the_exact_scope_and_does_not_log_the_token() {
    let server = Server::start(|_| {
        Reply::json(
            200,
            &json!({"api_url":AUD,"expires_at":NOW+300,"token":"opaque.test.token"}),
        )
    });
    let bearer = "x".repeat(48);
    let response = client(&server)
        .si_app_token("link-a", &local(), &bearer, AUD)
        .await
        .unwrap();
    assert_eq!(response.api_url, AUD);
    assert!(!format!("{response:?}").contains(&response.token));
    let calls = server.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].method, "POST");
    assert_eq!(
        calls[0].path,
        "/v1/instances/me/tenant-links/link-a/si-app-tokens"
    );
    assert_eq!(
        calls[0].headers["authorization"],
        format!("Bearer {bearer}")
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&calls[0].body).unwrap(),
        json!({"person":{"local":{"member_id":"member-a"}},"scopes":["si:ask"]})
    );
}

#[tokio::test]
async fn invalid_input_causes_no_egress_and_denial_has_no_retry() {
    let server = Server::start(|_| Reply::json(401, &json!({"detail":"sensitive-info"})));
    let api = client(&server);
    let bearer = "x".repeat(48);
    for link in ["", "..", "a/b", "a?b"] {
        assert!(
            api.si_app_token(link, &local(), &bearer, AUD)
                .await
                .is_err()
        );
    }
    assert!(api.si_app_token("link-a", &local(), "", AUD).await.is_err());
    assert!(
        api.si_app_token("link-a", &local(), &bearer, "http://remote.invalid")
            .await
            .is_err()
    );
    assert!(server.calls().is_empty());
    let person = SiAppPerson::EverId {
        iss: "https://issuer.invalid".into(),
        sub: "a".into(),
    };
    let err = api
        .si_app_token("link-a", &person, &bearer, AUD)
        .await
        .unwrap_err();
    assert!(!err.to_string().contains("sensitive-info"));
    assert_eq!(server.calls().len(), 1);
}

#[tokio::test]
async fn mismatched_audience_and_expiry_are_rejected() {
    for (aud, exp) in [
        (AUD, NOW),
        (AUD, NOW + 301),
        ("https://wrong.invalid", NOW + 300),
    ] {
        let server = Server::start(move |_| {
            Reply::json(
                200,
                &json!({"api_url":aud,"expires_at":exp,"token":"opaque.test.token"}),
            )
        });
        assert!(
            client(&server)
                .si_app_token("link-a", &local(), &"x".repeat(48), AUD)
                .await
                .is_err()
        );
    }
}
