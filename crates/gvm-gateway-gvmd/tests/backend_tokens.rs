//! Backend JWT lifecycle contract: short-lived clients, opaque credentials, no retries.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use gvm_gateway_domain::{BackendTokenPair, BackendTokenPort, GatewayError};
use gvm_gateway_gvmd::GvmdAdapter;
use gvm_mock_server::{Fault, FaultKind, GmpVersion, MockGmpServer, ResourceStore, ServerMode};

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

async fn issue(adapter: &GvmdAdapter) -> BackendTokenPair {
    adapter
        .issue_backend_tokens("admin", "issuance-password-secret")
        .await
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
async fn issuance_and_token_login_use_disposable_clients_without_gateway_sessions() {
    // Issuance must request all three token fields; login returns only the
    // negotiated version, not a username inferred from opaque token contents.
    let (adapter, server, _) = setup().await;
    let pair = issue(&adapter).await;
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
    let original = issue(&adapter).await;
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
    let first = issue(&adapter).await;
    let other = issue(&adapter).await;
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
    let pair = issue(&adapter).await;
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
        for command in ["authenticate", "refresh_token", "logout"] {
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
                "refresh_token" => adapter.refresh_backend_tokens(pair).await.unwrap_err(),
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
    let pair = adapter
        .issue_backend_tokens("admin", "admin")
        .await
        .unwrap();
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
    for command in ["refresh_token", "logout"] {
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
        let pair = adapter
            .issue_backend_tokens("admin", "admin")
            .await
            .unwrap();
        assert_disposed(&server).await;
        server.clear_history();
        let worker = adapter.clone();
        let task = tokio::spawn(async move {
            if command == "refresh_token" {
                worker.refresh_backend_tokens(pair).await.map(drop)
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
