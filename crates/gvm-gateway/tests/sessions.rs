mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{live_gateway_service, spawn_server, static_gateway_service_for_reaper};
use gvm_gateway_domain::{SessionLimits, SessionManager};
use gvm_gateway_gvmd::{GvmdAdapter, StaticGvmdAdapter};
use gvm_gateway_rest::peer_addr::ClientPeerAddr;
use gvm_gateway_rest::router::build_router;
use gvm_mock_server::{Fault, FaultKind, GmpVersion, MockGmpServer, ServerMode};
use http::StatusCode;
use reqwest::Client;
use tokio::net::TcpListener;

#[tokio::test]
async fn create_session_valid_credentials() {
    let adapter = StaticGvmdAdapter::ready("22.7");
    let (addr, handle) = spawn_server(adapter.clone(), adapter).await;
    let client = Client::new();

    let response = client
        .post(format!("http://{addr}/gvm/public/v1/session"))
        .header("Authorization", "Basic YWRtaW46c2VjcmV0")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::CREATED);
    let location = response
        .headers()
        .get(reqwest::header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let json = response.json::<serde_json::Value>().await.unwrap();
    let token = json["sessionToken"].as_str().unwrap();
    assert!(token.starts_with("gvm_sess_"));
    assert_eq!(location, "/gvm/public/v1/session");
    assert_eq!(json["expiresIn"], 300);
    assert_eq!(json["gmpVersion"], "22.7");

    handle.abort();
}

#[tokio::test]
async fn create_session_missing_auth() {
    let adapter = StaticGvmdAdapter::ready("22.7");
    let (addr, handle) = spawn_server(adapter.clone(), adapter).await;

    let response = Client::new()
        .post(format!("http://{addr}/gvm/public/v1/session"))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    handle.abort();
}

#[tokio::test]
async fn create_session_returns_429_when_session_limit_reached() {
    // Protects the documented session-cap contract: persistent session
    // creation must fail with 429 before an extra backend connection is kept.
    let adapter = StaticGvmdAdapter::ready("22.7");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sessions = Arc::new(SessionManager::with_limits(
        300,
        SessionLimits {
            max_global: Some(1),
            max_per_user: Some(1),
        },
    ));
    let (service, _, _) = static_gateway_service_for_reaper(adapter, Arc::clone(&sessions));
    let app = build_router(service);
    let handle = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<ClientPeerAddr>(),
        )
        .await
        .unwrap();
    });
    let client = Client::new();

    let first = client
        .post(format!("http://{addr}/gvm/public/v1/session"))
        .header("Authorization", "Basic YWRtaW46c2VjcmV0")
        .send()
        .await
        .unwrap();
    let second = client
        .post(format!("http://{addr}/gvm/public/v1/session"))
        .header("Authorization", "Basic YWRtaW46c2VjcmV0")
        .send()
        .await
        .unwrap();

    assert_eq!(first.status(), StatusCode::CREATED);
    assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(second.headers()["retry-after"], "1");
    assert_eq!(second.headers()["content-type"], "application/problem+json");
    let problem = second.json::<serde_json::Value>().await.unwrap();
    assert_eq!(problem["status"], 429);
    assert_eq!(problem["code"], "too_many_requests");
    assert_eq!(problem["detail"], "global session limit exceeded");
    assert_eq!(problem["instance"], "/gvm/public/v1/session");

    handle.abort();
}

#[tokio::test]
async fn create_session_replaces_expired_limited_session_without_reaper() {
    // Regression coverage for replacement logins: idle-expired sessions must
    // not keep consuming capacity until the background reaper happens to run.
    let adapter = StaticGvmdAdapter::ready("22.7");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sessions = Arc::new(SessionManager::with_limits(
        0,
        SessionLimits {
            max_global: Some(1),
            max_per_user: Some(1),
        },
    ));
    let (service, _, _) = static_gateway_service_for_reaper(adapter, Arc::clone(&sessions));
    let app = build_router(service);
    let handle = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<ClientPeerAddr>(),
        )
        .await
        .unwrap();
    });
    let client = Client::new();

    let first = client
        .post(format!("http://{addr}/gvm/public/v1/session"))
        .header("Authorization", "Basic YWRtaW46c2VjcmV0")
        .send()
        .await
        .unwrap();
    let second = client
        .post(format!("http://{addr}/gvm/public/v1/session"))
        .header("Authorization", "Basic YWRtaW46c2VjcmV0")
        .send()
        .await
        .unwrap();

    assert_eq!(first.status(), StatusCode::CREATED);
    assert_eq!(second.status(), StatusCode::CREATED);

    handle.abort();
}

#[tokio::test]
async fn get_session_returns_details() {
    let adapter = StaticGvmdAdapter::ready("22.7");
    let (addr, handle) = spawn_server(adapter.clone(), adapter).await;
    let client = Client::new();

    let create_resp = client
        .post(format!("http://{addr}/gvm/public/v1/session"))
        .header("Authorization", "Basic YWRtaW46c2VjcmV0")
        .send()
        .await
        .unwrap();
    let token = create_resp.json::<serde_json::Value>().await.unwrap()["sessionToken"]
        .as_str()
        .unwrap()
        .to_string();

    let response = client
        .get(format!("http://{addr}/gvm/public/v1/session"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let json = response.json::<serde_json::Value>().await.unwrap();
    assert_eq!(json["user"], "admin");
    assert_eq!(json["state"], "active");
    assert!(json["createdAt"].as_str().unwrap().ends_with('Z'));
    assert!(json["expiresIn"].as_i64().unwrap() > 0);

    handle.abort();
}

#[tokio::test]
async fn get_session_not_found() {
    let adapter = StaticGvmdAdapter::ready("22.7");
    let (addr, handle) = spawn_server(adapter.clone(), adapter).await;

    let response = Client::new()
        .get(format!("http://{addr}/gvm/public/v1/session"))
        .bearer_auth("nonexistent-token")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    handle.abort();
}

#[tokio::test]
async fn delete_session_closes_and_invalidates() {
    let adapter = StaticGvmdAdapter::ready("22.7");
    let (addr, handle) = spawn_server(adapter.clone(), adapter).await;
    let client = Client::new();

    let create_resp = client
        .post(format!("http://{addr}/gvm/public/v1/session"))
        .header("Authorization", "Basic YWRtaW46c2VjcmV0")
        .send()
        .await
        .unwrap();
    let token = create_resp.json::<serde_json::Value>().await.unwrap()["sessionToken"]
        .as_str()
        .unwrap()
        .to_string();

    let response = client
        .delete(format!("http://{addr}/gvm/public/v1/session"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    let response = client
        .get(format!("http://{addr}/gvm/public/v1/session"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    handle.abort();
}

#[tokio::test]
async fn session_reaper_cleans_up_expired_sessions() {
    let adapter = StaticGvmdAdapter::ready("22.7");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sessions = Arc::new(SessionManager::new(0));
    let (service, reaper, _) = static_gateway_service_for_reaper(adapter, Arc::clone(&sessions));

    let reaper = reaper.spawn_with_interval(Duration::from_millis(20));
    let app = build_router(service);
    let handle = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<ClientPeerAddr>(),
        )
        .await
        .unwrap();
    });

    let client = Client::new();
    let create_resp = client
        .post(format!("http://{addr}/gvm/public/v1/session"))
        .header("Authorization", "Basic YWRtaW46c2VjcmV0")
        .send()
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let token = create_resp.json::<serde_json::Value>().await.unwrap()["sessionToken"]
        .as_str()
        .unwrap()
        .to_string();

    tokio::time::sleep(Duration::from_millis(100)).await;

    let response = client
        .get(format!("http://{addr}/gvm/public/v1/session"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    reaper.abort();
    handle.abort();
}

#[tokio::test]
async fn delete_session_not_found() {
    let adapter = StaticGvmdAdapter::ready("22.7");
    let (addr, handle) = spawn_server(adapter.clone(), adapter).await;

    let response = Client::new()
        .delete(format!("http://{addr}/gvm/public/v1/session"))
        .bearer_auth("nonexistent-token")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    handle.abort();
}

/// A GMP error response leaves the active socket usable, but a peer closing
/// the socket retires the token without replaying and releases login capacity.
#[tokio::test]
async fn gvmd_disconnect_requires_fresh_session_without_replay() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("gvmd.sock");
    let server = MockGmpServer::builder()
        .mode(ServerMode::Stateful)
        .version(GmpVersion::V22_7)
        .unix_socket(&socket)
        .inject_fault(Fault::on_command("get_tasks", FaultKind::ServerError500))
        .inject_fault(Fault::on_command("get_targets", FaultKind::Disconnect))
        .build()
        .await
        .unwrap();

    let sessions = Arc::new(SessionManager::with_limits(
        300,
        SessionLimits {
            max_global: Some(1),
            max_per_user: Some(1),
        },
    ));
    let service = live_gateway_service(GvmdAdapter::unix_socket(&socket), Arc::clone(&sessions));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/gvm/public/v1", listener.local_addr().unwrap());
    let app = build_router(service);
    let handle = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<ClientPeerAddr>(),
        )
        .await
        .unwrap();
    });

    let client = Client::new();
    let login = || async {
        let response = client
            .post(format!("{base}/session"))
            .basic_auth("admin", Some("admin"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        response.json::<serde_json::Value>().await.unwrap()["sessionToken"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let token = login().await;

    let response = client
        .get(format!("{base}/tasks"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert!(sessions.get(&token).unwrap().is_some());

    server.clear_history();
    for _ in 0..2 {
        let response = client
            .get(format!("{base}/targets"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    assert!(sessions.get(&token).unwrap().is_none());
    assert_eq!(
        server
            .command_history()
            .iter()
            .filter(|command| command.command_name() == "get_targets")
            .count(),
        1,
        "only the first request reached gvmd",
    );

    server.shutdown().await;
    // The test owns this explicit socket path; newer mocks no longer unlink it.
    std::fs::remove_file(&socket).unwrap();
    let server = MockGmpServer::builder()
        .mode(ServerMode::Stateful)
        .version(GmpVersion::V22_7)
        .unix_socket(&socket)
        .build()
        .await
        .unwrap();
    let replacement = login().await;
    assert_ne!(replacement, token);
    let response = client
        .get(format!("{base}/targets"))
        .bearer_auth(&replacement)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    handle.abort();
    server.shutdown().await;
}

#[tokio::test]
async fn dropped_exchange_releases_capacity_but_dropped_queue_wait_does_not() {
    // Let the mock receive the request, but withhold its reply. The second
    // request times out while queueing and must not retire the first's socket.
    use gvm_gateway_domain::TargetQuery;
    let server = MockGmpServer::builder()
        .mode(ServerMode::Stateful)
        .version(GmpVersion::V22_7)
        .unix_socket_auto()
        .inject_fault(Fault::on_command(
            "get_targets",
            FaultKind::Delay(Duration::from_secs(30)),
        ))
        .build()
        .await
        .unwrap();
    let sessions = Arc::new(SessionManager::with_limits(
        300,
        SessionLimits {
            max_global: Some(1),
            max_per_user: Some(1),
        },
    ));
    let service = live_gateway_service(
        GvmdAdapter::unix_socket(server.socket_path().unwrap()),
        sessions.clone(),
    );
    let session = service.create_session("admin", "admin").await.unwrap();
    {
        let first = service.list_targets(&session.token, TargetQuery::default());
        tokio::pin!(first);
        tokio::select! {
            result = &mut first => panic!("the backend withheld the reply: {result:?}"),
            result = tokio::time::timeout(Duration::from_secs(5), async {
                while !server.command_history().iter().any(|entry| entry.command_name() == "get_targets") {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }) => result.expect("first request reached the peer"),
        }
        assert!(tokio::time::timeout(
            Duration::from_millis(20),
            service.list_targets(&session.token, TargetQuery::default())
        )
        .await
        .is_err());
        assert!(
            sessions.get(&session.token).unwrap().is_some(),
            "queue wait left transport intact"
        );
    }
    assert!(
        sessions.get(&session.token).unwrap().is_none(),
        "dropping the exchange synchronously releases capacity"
    );
    service.create_session("admin", "admin").await.unwrap();
    server.shutdown().await;
}
