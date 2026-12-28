//! Backend JWT lifecycle contract: short-lived clients, opaque credentials, no retries.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use gvm_client::GmpClient;
use gvm_connection::UnixSocketConnection;
use gvm_gateway_domain::{
    BackendTokenPair, BackendTokenPort, BackendTokenRefreshOptions, GatewayError,
};
use gvm_gateway_gvmd::GvmdAdapter;
use gvm_gmp::{commands::authentication::AuthenticateRequest, GmpRequestCodec};
use gvm_mock_server::{Fault, FaultKind, GmpVersion, MockGmpServer, ResourceStore, ServerMode};

// Fixture-mode discovery advertises support for issuance tests. Stateful mode
// hardcodes disabled features; lifecycle fixtures below seed tokens via typed GMP.
const ISSUED_PAIR: &str = r#"<authenticate_response status="200" status_text="OK"><token>access-secret</token><refresh_token>refresh-secret</refresh_token><refresh_token_expiration_time>2000000000</refresh_token_expiration_time></authenticate_response>"#;
const JWT_ENABLED: &str = r#"<get_features_response status="200" status_text="OK"><feature compiled_in="1" enabled="1"><name>ENABLE_JWT_AUTH</name></feature></get_features_response>"#;

async fn setup() -> (GvmdAdapter, MockGmpServer, ResourceStore) {
    let slot = Arc::new(Mutex::new(None));
    let save = slot.clone();
    let server = MockGmpServer::builder()
        .mode(ServerMode::Stateful)
        .version(GmpVersion::V22_7)
        .credentials("admin", "issuance-password-secret")
        .seed(move |store| *save.lock().unwrap() = Some(store.clone()))
        .unix_socket_auto()
        .build()
        .await
        .unwrap();
    let adapter = GvmdAdapter::unix_socket(server.socket_path().unwrap());
    let store = slot.lock().unwrap().take().unwrap();
    (adapter, server, store)
}

async fn fixture_pair(server: &MockGmpServer, password: &str) -> BackendTokenPair {
    // Setup only: the upstream stateful mock issues tokens but advertises JWT
    // disabled, and ignores fixture overrides. Use typed issuance to seed its
    // lifecycle model without falsely claiming adapter issuance succeeds there.
    let mut client = GmpClient::connect(UnixSocketConnection::with_path(
        server.socket_path().unwrap(),
    ))
    .await
    .unwrap();
    let mut request = AuthenticateRequest::new("admin", password);
    request.request_token = Some(true);
    let response = client.execute(request).await.unwrap();
    BackendTokenPair::new(
        response.token.unwrap(),
        response.refresh_token.unwrap(),
        response.refresh_token_expiration_time.unwrap(),
    )
    .unwrap()
}

// Deliberate copies model a caller retaining a consumed credential for replay.
fn copy_pair(pair: &BackendTokenPair) -> BackendTokenPair {
    BackendTokenPair::new(
        pair.access_token().to_owned(),
        pair.refresh_token().to_owned(),
        pair.refresh_expires_at(),
    )
    .unwrap()
}

async fn assert_disposed(server: &MockGmpServer) {
    // EOF processing is asynchronous; bound the wait rather than assuming it
    // has happened by the time the adapter future returns.
    tokio::time::timeout(Duration::from_secs(3), async {
        while server.active_session_count() != 0 || server.authenticated_session_count() != 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("token operation must release its transport and authenticated session");
}

fn assert_pre_auth_only(server: &MockGmpServer, operation: &str) {
    let history = server.command_history();
    let commands: Vec<_> = history.iter().map(|entry| entry.command_name()).collect();
    assert_eq!(commands, ["get_version", operation]);
}

#[tokio::test]
async fn token_login_uses_disposable_client_without_gateway_session() {
    // Token login returns only the negotiated version, not a username inferred
    // from opaque token contents, and never retains a gateway session.
    let (adapter, server, _) = setup().await;
    let pair = fixture_pair(&server, "issuance-password-secret").await;
    assert!(!pair.access_token().is_empty());
    assert!(!pair.refresh_token().is_empty());
    assert!(pair.refresh_expires_at() > 0);
    assert_disposed(&server).await;
    server.clear_history();
    assert_eq!(
        adapter
            .authenticate_backend_token(pair.access_token())
            .await
            .unwrap(),
        "22.7"
    );
    assert_pre_auth_only(&server, "authenticate");
    assert_disposed(&server).await;
    assert!(format!("{adapter:?}").contains("session_count: Some(0)"));
    server.shutdown().await;
}

#[tokio::test]
async fn expired_access_can_refresh_before_authentication_and_rotation_rejects_replay() {
    // Expired access must not prevent refresh. Replaying a consumed refresh
    // token revokes descendants, while unexpired access remains usable upstream.
    let (adapter, server, store) = setup().await;
    let original = fixture_pair(&server, "issuance-password-secret").await;
    store.advance_token_clock(61);
    assert!(adapter
        .authenticate_backend_token(original.access_token())
        .await
        .is_err());
    assert_disposed(&server).await;
    server.clear_history();
    let next = adapter
        .refresh_backend_tokens(copy_pair(&original))
        .await
        .unwrap();
    assert_pre_auth_only(&server, "refresh_token");
    assert_ne!(next.access_token(), original.access_token());
    assert_ne!(next.refresh_token(), original.refresh_token());
    assert!(next.refresh_expires_at() > original.refresh_expires_at());
    assert_disposed(&server).await;
    assert_eq!(
        adapter
            .authenticate_backend_token(next.access_token())
            .await
            .unwrap(),
        "22.7"
    );
    assert!(adapter.refresh_backend_tokens(original).await.is_err());
    assert!(adapter
        .refresh_backend_tokens(copy_pair(&next))
        .await
        .is_err());
    assert_eq!(
        adapter
            .authenticate_backend_token(next.access_token())
            .await
            .unwrap(),
        "22.7"
    );
    assert_disposed(&server).await;
    server.shutdown().await;
}

#[tokio::test]
async fn expired_access_revocation_is_pre_auth_idempotent_and_isolated() {
    // Revocation targets a refresh family, not unrelated sessions; it must
    // work without logging in even after the access token has expired.
    let (adapter, server, store) = setup().await;
    let first = fixture_pair(&server, "issuance-password-secret").await;
    let other = fixture_pair(&server, "issuance-password-secret").await;
    store.advance_token_clock(61);
    assert_disposed(&server).await;
    server.clear_history();
    adapter
        .revoke_backend_tokens(copy_pair(&first))
        .await
        .unwrap();
    assert_pre_auth_only(&server, "logout");
    adapter
        .revoke_backend_tokens(copy_pair(&first))
        .await
        .unwrap();
    assert!(adapter.refresh_backend_tokens(first).await.is_err());
    let rotated = adapter
        .refresh_backend_tokens(copy_pair(&other))
        .await
        .unwrap();
    // Retained consumed history can still identify and revoke the family.
    adapter.revoke_backend_tokens(other).await.unwrap();
    assert!(adapter.refresh_backend_tokens(rotated).await.is_err());
    assert_disposed(&server).await;
    server.shutdown().await;
}

#[tokio::test]
async fn expired_refresh_is_rejected_but_retained_history_can_be_revoked() {
    // The adapter must not manufacture a new pair when backend refresh expires.
    let (adapter, server, store) = setup().await;
    let pair = fixture_pair(&server, "issuance-password-secret").await;
    store.advance_token_clock(901);
    assert!(adapter
        .refresh_backend_tokens(copy_pair(&pair))
        .await
        .is_err());
    adapter.revoke_backend_tokens(pair).await.unwrap();
    assert_disposed(&server).await;
    server.shutdown().await;
}

#[tokio::test]
async fn incomplete_success_responses_fail_closed_for_issuance_and_refresh() {
    // Success status is insufficient: each field is required and blank tokens
    // or malformed expiry must never be exposed as a usable domain pair.
    for payload in [
        "",
        "<token>access-secret</token>",
        "<token>access-secret</token><refresh_token>refresh-secret</refresh_token>",
        "<refresh_token>refresh-secret</refresh_token><refresh_token_expiration_time>2000000000</refresh_token_expiration_time>",
        "<token>access-secret</token><refresh_token_expiration_time>2000000000</refresh_token_expiration_time>",
        "<token></token><refresh_token>refresh-secret</refresh_token><refresh_token_expiration_time>2000000000</refresh_token_expiration_time>",
        "<token>access-secret</token><refresh_token></refresh_token><refresh_token_expiration_time>2000000000</refresh_token_expiration_time>",
        "<token>access-secret</token><refresh_token>refresh-secret</refresh_token><refresh_token_expiration_time>not-a-timestamp</refresh_token_expiration_time>",
    ] {
        for command in ["authenticate", "refresh_token"] {
            let response = format!("<{command}_response status=\"200\" status_text=\"OK\">{payload}</{command}_response>");
            let server = MockGmpServer::builder()
                .mode(ServerMode::Fixture)
                .version(GmpVersion::V22_7)
                .override_response("get_features", JWT_ENABLED)
                .override_response(command, &response)
                .unix_socket_auto().build().await.unwrap();
            let adapter = GvmdAdapter::unix_socket(server.socket_path().unwrap());
            let result = if command == "authenticate" {
                adapter.issue_backend_tokens("admin", "password-secret").await
            } else {
                adapter.refresh_backend_tokens(BackendTokenPair::new("access-secret", "refresh-secret", 2000000000).unwrap()).await
            };
            let error = result.unwrap_err();
            assert!(matches!(error, GatewayError::BackendUnavailable(_)), "{error:?}");
            assert!(!format!("{error:?}").contains("secret"));
            if !payload.contains("not-a-timestamp") {
                assert_eq!(error.detail(), "backend returned an incomplete token pair");
            }
            assert_disposed(&server).await;
            server.shutdown().await;
        }
    }
}

#[tokio::test]
async fn unsupported_backend_refresh_fails_without_sending_the_command() {
    // Version gating remains upstream-owned, and unsupported is distinct from
    // a known operation that is temporarily unavailable.
    let server = MockGmpServer::builder()
        .mode(ServerMode::Stateful)
        .version(GmpVersion::V22_4)
        .unix_socket_auto()
        .build()
        .await
        .unwrap();
    let adapter = GvmdAdapter::unix_socket(server.socket_path().unwrap());
    let pair = BackendTokenPair::new("access", "refresh", 2000000000).unwrap();
    assert!(matches!(
        adapter.refresh_backend_tokens(pair).await,
        Err(GatewayError::NotImplemented(_))
    ));
    assert!(!server
        .command_history()
        .iter()
        .any(|entry| entry.command_name() == "refresh_token"));
    assert_disposed(&server).await;
    server.shutdown().await;
}

#[tokio::test]
async fn backend_status_errors_are_sanitized_and_never_retried() {
    // Status text is untrusted: credentials echoed there cannot reach either
    // error details or Debug errors. Each lifecycle operation is attempted once.
    for code in [400, 401, 403, 500, 503] {
        for (command, renew) in [
            ("authenticate", None),
            ("refresh_token", None),
            ("refresh_token", Some(false)),
            ("refresh_token", Some(true)),
            ("logout", None),
        ] {
            let server = MockGmpServer::builder()
                .mode(ServerMode::Stateful)
                .version(GmpVersion::V22_7)
                .inject_fault(Fault::on_command(
                    command,
                    FaultKind::ErrorStatus {
                        code,
                        message: "password-secret access-secret refresh-secret".into(),
                    },
                ))
                .unix_socket_auto()
                .build()
                .await
                .unwrap();
            let adapter = GvmdAdapter::unix_socket(server.socket_path().unwrap());
            let pair =
                BackendTokenPair::new("access-secret", "refresh-secret", 2000000000).unwrap();
            let error = match command {
                "authenticate" => adapter
                    .issue_backend_tokens("admin", "password-secret")
                    .await
                    .unwrap_err(),
                "refresh_token" => adapter
                    .refresh_backend_tokens_with_options(pair, BackendTokenRefreshOptions { renew })
                    .await
                    .unwrap_err(),
                _ => adapter.revoke_backend_tokens(pair).await.unwrap_err(),
            };
            assert!(!format!("{} {error:?}", error.detail()).contains("secret"));
            assert!(
                match code {
                    400 => matches!(error, GatewayError::InvalidInput(_)),
                    401 => matches!(error, GatewayError::Unauthorized(_)),
                    403 => matches!(error, GatewayError::Forbidden(_)),
                    503 => matches!(error, GatewayError::ServiceUnavailable(_)),
                    _ => matches!(error, GatewayError::BackendUnavailable(_)),
                },
                "{error:?}"
            );
            assert_pre_auth_only(&server, command);
            assert_disposed(&server).await;
            server.shutdown().await;
        }
    }
}

#[tokio::test]
async fn cancelled_issuance_disposes_transport_without_retaining_a_session() {
    // Cancel only after the backend observes authentication, proving that
    // dropping an in-flight future (not just an idle future) closes its client.
    let server = MockGmpServer::builder()
        .mode(ServerMode::Stateful)
        .version(GmpVersion::V22_7)
        .inject_fault(Fault::on_command(
            "authenticate",
            FaultKind::Delay(Duration::from_millis(300)),
        ))
        .unix_socket_auto()
        .build()
        .await
        .unwrap();
    let adapter = Arc::new(GvmdAdapter::unix_socket(server.socket_path().unwrap()));
    let task_adapter = adapter.clone();
    let task =
        tokio::spawn(async move { task_adapter.issue_backend_tokens("admin", "admin").await });
    tokio::time::timeout(Duration::from_secs(3), async {
        while !server
            .command_history()
            .iter()
            .any(|entry| entry.command_name() == "authenticate")
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("authentication must reach backend before cancellation");
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_disposed(&server).await;
    assert!(format!("{adapter:?}").contains("session_count: Some(0)"));
    // Cancellation does not poison subsequent independent token clients.
    let pair = fixture_pair(&server, "admin").await;
    assert_eq!(
        adapter
            .authenticate_backend_token(pair.access_token())
            .await
            .unwrap(),
        "22.7"
    );
    assert_disposed(&server).await;
    server.shutdown().await;
}

#[tokio::test]
async fn cancelled_consuming_operations_close_clients_without_retry_or_recovery() {
    // Cancellation after dispatch may orphan a rotated pair or leave uncertain
    // revocation. Never resurrect the input pair or start a cleanup/retry task.
    for (command, renew) in [
        ("refresh_token", None),
        ("refresh_token", Some(false)),
        ("refresh_token", Some(true)),
        ("logout", None),
    ] {
        let server = MockGmpServer::builder()
            .mode(ServerMode::Stateful)
            .version(GmpVersion::V22_7)
            .inject_fault(Fault::on_command(
                command,
                FaultKind::Delay(Duration::from_millis(300)),
            ))
            .unix_socket_auto()
            .build()
            .await
            .unwrap();
        let adapter = Arc::new(GvmdAdapter::unix_socket(server.socket_path().unwrap()));
        let pair = fixture_pair(&server, "admin").await;
        assert_disposed(&server).await;
        server.clear_history();
        let worker = adapter.clone();
        let task = tokio::spawn(async move {
            if command == "refresh_token" {
                worker
                    .refresh_backend_tokens_with_options(pair, BackendTokenRefreshOptions { renew })
                    .await
                    .map(drop)
            } else {
                worker.revoke_backend_tokens(pair).await
            }
        });
        tokio::time::timeout(Duration::from_secs(3), async {
            while !server
                .command_history()
                .iter()
                .any(|entry| entry.command_name() == command)
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("operation reached backend before cancellation");
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_disposed(&server).await;
        assert_pre_auth_only(&server, command);
        assert!(format!("{adapter:?}").contains("session_count: Some(0)"));
        server.shutdown().await;
    }
}

// Regression: explicit disabled/missing capability must take precedence over a
// successful password login which legitimately omitted token fields.
#[tokio::test]
async fn issuance_discovers_disabled_and_missing_jwt_before_incomplete_pair() {
    for (features, expected) in [
        (
            r#"<get_features_response status="200" status_text="OK"><feature compiled_in="1" enabled="0"><name>ENABLE_JWT_AUTH</name></feature></get_features_response>"#,
            "JWT authentication is disabled on the backend",
        ),
        (
            r#"<get_features_response status="200" status_text="OK"/>"#,
            "backend does not advertise JWT authentication",
        ),
    ] {
        let server = MockGmpServer::builder()
            .mode(ServerMode::Fixture)
            .version(GmpVersion::V22_7)
            .override_response(
                "authenticate",
                r#"<authenticate_response status="200" status_text="OK"/>"#,
            )
            .override_response("get_features", features)
            .unix_socket_auto()
            .build()
            .await
            .unwrap();
        let adapter = GvmdAdapter::unix_socket(server.socket_path().unwrap());
        let error = adapter
            .issue_backend_tokens("admin", "password-secret")
            .await
            .unwrap_err();
        assert!(
            matches!(error, GatewayError::NotImplemented(_)),
            "{error:?}"
        );
        assert_eq!(error.detail(), expected);
        let history = server.command_history();
        assert_eq!(
            history
                .iter()
                .map(|entry| entry.command_name())
                .collect::<Vec<_>>(),
            ["get_version", "authenticate", "get_features"]
        );
        assert!(history
            .iter()
            .all(|entry| entry.session_id() == history[0].session_id()));
        assert_disposed(&server).await;
        server.shutdown().await;
    }
}

// A query failure is not evidence that the feature is disabled. Preserve typed
// error categories, discard all backend text, and never retry discovery/login.
#[tokio::test]
async fn issuance_feature_query_failures_remain_distinct_and_secret_safe() {
    for response in [
        r#"<get_features_response status="500" status_text="access-secret refresh-secret password-secret"/>"#,
        r#"<get_features_response status="200" status_text="OK"><feature compiled_in="1" enabled="secret"><name>ENABLE_JWT_AUTH</name></feature></get_features_response>"#,
    ] {
        let server = MockGmpServer::builder()
            .mode(ServerMode::Fixture)
            .override_response("authenticate", ISSUED_PAIR)
            .version(GmpVersion::V22_7)
            .override_response("get_features", response)
            .unix_socket_auto()
            .build()
            .await
            .unwrap();
        let adapter = GvmdAdapter::unix_socket(server.socket_path().unwrap());
        let error = adapter
            .issue_backend_tokens("admin", "admin")
            .await
            .unwrap_err();
        assert!(
            matches!(error, GatewayError::BackendUnavailable(_)),
            "{error:?}"
        );
        assert_eq!(error.detail(), "backend JWT feature discovery failed");
        assert!(!format!("{error:?}").contains("secret"));
        assert_eq!(
            server
                .command_history()
                .iter()
                .map(|entry| entry.command_name())
                .collect::<Vec<_>>(),
            ["get_version", "authenticate", "get_features"]
        );
        assert_disposed(&server).await;
        server.shutdown().await;
    }
}

#[tokio::test]
async fn issuance_uses_enabled_not_compiled_in_for_runtime_capability() {
    // Runtime enabled is the requested policy source; compiled_in is not a
    // substitute. Contrasting bits prevent accidentally reading the wrong flag.
    let server = MockGmpServer::builder()
        .mode(ServerMode::Fixture)
            .override_response("authenticate", ISSUED_PAIR)
        .version(GmpVersion::V22_7)
        .override_response("get_features", r#"<get_features_response status="200" status_text="OK"><feature compiled_in="0" enabled="1"><name>ENABLE_JWT_AUTH</name></feature></get_features_response>"#)
        .unix_socket_auto().build().await.unwrap();
    let adapter = GvmdAdapter::unix_socket(server.socket_path().unwrap());
    let pair = adapter
        .issue_backend_tokens("admin", "admin")
        .await
        .unwrap();
    assert!(!pair.access_token().is_empty());
    assert_disposed(&server).await;
    server.shutdown().await;
}

#[tokio::test]
async fn cancelled_discovery_disposes_authenticated_client_without_retry() {
    // Issuance may already have created a backend refresh session when feature
    // discovery is cancelled. Close the transport, never reissue or fake rollback.
    let server = MockGmpServer::builder()
        .mode(ServerMode::Stateful)
        .version(GmpVersion::V22_7)
        .inject_fault(Fault::on_command(
            "get_features",
            FaultKind::Delay(Duration::from_millis(300)),
        ))
        .unix_socket_auto()
        .build()
        .await
        .unwrap();
    let adapter = Arc::new(GvmdAdapter::unix_socket(server.socket_path().unwrap()));
    let worker = adapter.clone();
    let task = tokio::spawn(async move { worker.issue_backend_tokens("admin", "admin").await });
    tokio::time::timeout(Duration::from_secs(3), async {
        while !server
            .command_history()
            .iter()
            .any(|entry| entry.command_name() == "get_features")
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("discovery must have reached backend before cancellation");
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_disposed(&server).await;
    assert_eq!(
        server
            .command_history()
            .iter()
            .map(|entry| entry.command_name())
            .collect::<Vec<_>>(),
        ["get_version", "authenticate", "get_features"]
    );
    assert!(format!("{adapter:?}").contains("session_count: Some(0)"));
    server.shutdown().await;
}

#[tokio::test]
async fn discovery_auth400_and_transport_failures_are_distinct_and_not_retried() {
    // Exercise classification through the actual typed discovery command rather
    // than only testing the sanitizing helper in isolation.
    for (fault, unauthorized) in [
        (
            FaultKind::ErrorStatus {
                code: 400,
                message: "Authentication failed".into(),
            },
            true,
        ),
        (FaultKind::Disconnect, false),
    ] {
        let server = MockGmpServer::builder()
            .mode(ServerMode::Stateful)
            .version(GmpVersion::V22_7)
            .inject_fault(Fault::on_command("get_features", fault))
            .unix_socket_auto()
            .build()
            .await
            .unwrap();
        let adapter = GvmdAdapter::unix_socket(server.socket_path().unwrap());
        let error = adapter
            .issue_backend_tokens("admin", "admin")
            .await
            .unwrap_err();
        assert_eq!(matches!(error, GatewayError::Unauthorized(_)), unauthorized);
        assert_eq!(error.detail(), "backend JWT feature discovery failed");
        assert_eq!(
            server
                .command_history()
                .iter()
                .map(|entry| entry.command_name())
                .collect::<Vec<_>>(),
            ["get_version", "authenticate", "get_features"]
        );
        assert_disposed(&server).await;
        server.shutdown().await;
    }
}

#[tokio::test]
async fn enabled_issuance_discovers_features_on_same_connection_immediately_after_login() {
    // Scripted issuance verifies adapter sequencing; stateful lifecycle tests
    // separately exercise real mock rotation/revocation, not scripted success.
    let server = MockGmpServer::builder()
        .mode(ServerMode::Fixture)
        .version(GmpVersion::V22_7)
        .override_response("authenticate", ISSUED_PAIR)
        .override_response("get_features", JWT_ENABLED)
        .unix_socket_auto()
        .build()
        .await
        .unwrap();
    let adapter = GvmdAdapter::unix_socket(server.socket_path().unwrap());
    let pair = adapter
        .issue_backend_tokens("admin", "password-secret")
        .await
        .unwrap();
    assert_eq!(pair.access_token(), "access-secret");
    assert_eq!(pair.refresh_token(), "refresh-secret");
    assert_eq!(pair.refresh_expires_at(), 2000000000);
    let history = server.command_history();
    assert_eq!(
        history
            .iter()
            .map(|entry| entry.command_name())
            .collect::<Vec<_>>(),
        ["get_version", "authenticate", "get_features"]
    );
    // Fixture success must not hide a missing issuance flag or altered credentials.
    // Use the upstream typed codec: no local GMP construction or parsing.
    let mut expected = AuthenticateRequest::new("admin", "password-secret");
    expected.request_token = Some(true);
    assert!(
        history[1].raw_xml() == expected.encode(gvm_gmp::GmpVersion(22, 7)).unwrap(),
        "issuance must request tokens with the exact supplied credentials"
    );
    assert!(history
        .iter()
        .all(|entry| entry.session_id() == history[0].session_id()));
    assert_disposed(&server).await;
    assert!(format!("{adapter:?}").contains("session_count: Some(0)"));
    server.shutdown().await;
}

/// Omission is not serialized as true: observe the exact upstream-generated
/// request while a controllable backend clock distinguishes rotation and renewal.
#[tokio::test]
async fn renewal_modes_forward_exact_wire_and_return_backend_deadline() {
    use gvm_gmp::commands::authentication::RefreshTokenRequest;

    for renew in [None, Some(false), Some(true)] {
        let (adapter, server, store) = setup().await;
        let original = fixture_pair(&server, "issuance-password-secret").await;
        let old_expiry = original.refresh_expires_at();
        let old_access = original.access_token().to_owned();
        let old_refresh = original.refresh_token().to_owned();
        // Access is expired, while the refresh session remains valid.
        store.advance_token_clock(61);
        let mut expected = RefreshTokenRequest::new(&old_access, &old_refresh);
        expected.renew = renew;
        server.clear_history();
        let next = adapter
            .refresh_backend_tokens_with_options(original, BackendTokenRefreshOptions { renew })
            .await
            .unwrap();
        assert_pre_auth_only(&server, "refresh_token");
        let history = server.command_history();
        assert_eq!(
            history[1].raw_xml(),
            expected.encode(gvm_gmp::GmpVersion(22, 7)).unwrap()
        );
        assert_ne!(next.access_token(), old_access);
        assert_ne!(next.refresh_token(), old_refresh);
        if renew == Some(false) {
            assert_eq!(next.refresh_expires_at(), old_expiry);
        } else {
            // The mock clock includes wall time; do not assume the same second.
            assert!(next.refresh_expires_at() >= old_expiry + 61);
        }
        assert_disposed(&server).await;
        server.shutdown().await;
    }
}

/// The adapter must not derive expiration from input metadata or the local
/// clock, even when the returned signed timestamp is unusual.
#[tokio::test]
async fn every_renewal_mode_preserves_authoritative_response_expiration() {
    for renew in [None, Some(false), Some(true)] {
        let server = MockGmpServer::builder()
            .mode(ServerMode::Fixture)
            .version(GmpVersion::V22_7)
            .override_response("refresh_token", r#"<refresh_token_response status="200" status_text="OK"><token>replacement-access</token><refresh_token>replacement-refresh</refresh_token><refresh_token_expiration_time>-123</refresh_token_expiration_time></refresh_token_response>"#)
            .unix_socket_auto().build().await.unwrap();
        let adapter = GvmdAdapter::unix_socket(server.socket_path().unwrap());
        let result = adapter
            .refresh_backend_tokens_with_options(
                BackendTokenPair::new("expired-access", "refresh", 42).unwrap(),
                BackendTokenRefreshOptions { renew },
            )
            .await
            .unwrap();
        assert_eq!(
            result.into_parts(),
            (
                "replacement-access".into(),
                "replacement-refresh".into(),
                -123
            )
        );
        assert_pre_auth_only(&server, "refresh_token");
        assert_disposed(&server).await;
        server.shutdown().await;
    }
}
