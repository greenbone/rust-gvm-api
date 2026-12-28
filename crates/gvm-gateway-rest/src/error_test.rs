// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Greenbone AG

use super::*;

#[test]
fn session_expired_problem_uses_https_type_and_public_code() {
    let error = RestError::from_gateway_error(
        GatewayError::SessionExpired("session expired".to_string()),
        "/gvm/public/v1/targets",
    );

    assert_eq!(error.status, StatusCode::UNAUTHORIZED);
    let json = serde_json::to_value(&error.problem).unwrap();
    assert_eq!(
        json["type"],
        serde_json::json!("https://gvm-gateway.greenbone.net/errors/session-expired")
    );
    assert_eq!(json["code"], serde_json::json!("session_expired"));
    assert_eq!(json["title"], serde_json::json!("Session Expired"));
}

/// Internal failures must not echo implementation details into RFC 9457 bodies.
#[test]
fn internal_error_problem_hides_private_detail() {
    let private_detail = "database password leaked in stack trace";
    let error = RestError::from_gateway_error(
        GatewayError::Internal(private_detail.to_string()),
        "/gvm/ready",
    );

    assert_eq!(error.status, StatusCode::INTERNAL_SERVER_ERROR);
    let json = serde_json::to_value(&error.problem).unwrap();
    assert_eq!(
        json["detail"],
        serde_json::json!("An internal server error occurred.")
    );
    assert_ne!(json["detail"], serde_json::json!(private_detail));
}

/// Backend transport failures can contain socket paths or backend diagnostics.
#[test]
fn backend_unavailable_problem_hides_private_detail() {
    let private_detail = "failed to connect to /run/gvmd/gvmd.sock as admin";
    let error = RestError::from_gateway_error(
        GatewayError::BackendUnavailable(private_detail.to_string()),
        "/gvm/public/v1/tasks",
    );

    assert_eq!(error.status, StatusCode::BAD_GATEWAY);
    let json = serde_json::to_value(&error.problem).unwrap();
    assert_eq!(
        json["detail"],
        serde_json::json!("The backend service is unavailable.")
    );
    assert_ne!(json["detail"], serde_json::json!(private_detail));
}

/// Client-actionable validation details stay public so callers can fix requests.
#[test]
fn invalid_input_problem_keeps_client_actionable_detail() {
    let public_detail = "field 'name' is required";
    let error = RestError::from_gateway_error(
        GatewayError::InvalidInput(public_detail.to_string()),
        "/gvm/public/v1/targets",
    );

    assert_eq!(error.status, StatusCode::BAD_REQUEST);
    let json = serde_json::to_value(&error.problem).unwrap();
    assert_eq!(json["detail"], serde_json::json!(public_detail));
}

#[test]
fn route_not_found_problem_uses_public_code() {
    let error = RestError::not_found("/does-not-exist");

    assert_eq!(error.status, StatusCode::NOT_FOUND);
    let json = serde_json::to_value(&error.problem).unwrap();
    assert_eq!(json["code"], serde_json::json!("not_found"));
    assert_eq!(
        json["type"],
        serde_json::json!("https://gvm-gateway.greenbone.net/errors/not-found")
    );
}

#[test]
fn service_unavailable_problem_uses_public_code() {
    let error = RestError::service_unavailable("draining", "/gvm/public/v1/targets");

    assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE);
    let json = serde_json::to_value(&error.problem).unwrap();
    assert_eq!(json["code"], serde_json::json!("service_unavailable"));
    assert!(!error
        .into_response()
        .headers()
        .contains_key(header::RETRY_AFTER));
    assert_eq!(
        json["type"],
        serde_json::json!("https://gvm-gateway.greenbone.net/errors/service-unavailable")
    );
}

#[test]
fn not_implemented_problem_uses_public_code() {
    let error = RestError::from_gateway_error(
        GatewayError::NotImplemented("backend does not support this command".to_string()),
        "/gvm/public/v1/reports/123/vulnerabilities",
    );

    assert_eq!(error.status, StatusCode::NOT_IMPLEMENTED);
    let json = serde_json::to_value(&error.problem).unwrap();
    assert_eq!(json["code"], serde_json::json!("not_implemented"));
    assert_eq!(json["title"], serde_json::json!("Not Implemented"));
    assert_eq!(
        json["type"],
        serde_json::json!("https://gvm-gateway.greenbone.net/errors/not-implemented")
    );
}

#[test]
fn temporary_inventory_issuance_failure_is_503_not_transport_502() {
    // A known but temporarily unavailable issuer is distinct from an unsupported command or transport failure.
    let error = RestError::from_gateway_error(
        GatewayError::ServiceUnavailable("Inventory issuance is temporarily unavailable.".into()),
        "/gvm/public/v1/agents/inventory-token",
    );
    assert_eq!(error.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(error.problem.code, "service_unavailable");
    assert_eq!(error.problem.title, "Service Unavailable");
}

/// Capacity producers share an explicit fallback backoff and the same 429
/// problem contract even though they cannot predict when space will free up.
#[tokio::test]
async fn capacity_errors_include_retry_after_and_preserve_problem_details() {
    for (instance, detail) in [
        ("/gvm/public/v1/session", "global session limit exceeded"),
        ("/gvm/public/v1/session", "per-user session limit exceeded"),
        (
            "/gvm/public/v1/reports/123/exports",
            "job capacity exceeded; at most 50 jobs are retained",
        ),
        ("/gvm/public/v1/targets", "session command queue saturated"),
    ] {
        let response =
            RestError::from_gateway_error(GatewayError::TooManyRequests(detail.into()), instance)
                .into_response();

        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()[header::RETRY_AFTER], "1");
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/problem+json"
        );
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({
                "type": "https://gvm-gateway.greenbone.net/errors/too-many-requests",
                "code": "too_many_requests",
                "title": "Too Many Requests",
                "status": 429,
                "detail": detail,
                "instance": instance
            })
        );
    }
}
