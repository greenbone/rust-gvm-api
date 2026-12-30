// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Greenbone AG

mod common;

use common::specialized_target_harness_from_server;
use gvm_mock_server::{GmpVersion, MockGmpServer, ServerMode};
use http::StatusCode;
use serde_json::{json, Value};

#[tokio::test]
async fn report_hosts_expose_backend_hostname_without_changing_name() {
    // Model GVMD's wire output: a direct hostname from either the hostname
    // detail or its FQDN fallback, empty in a full response without either,
    // and absent in a lean/older response. Keep legacy name-based rows too.
    let server = MockGmpServer::builder()
        .mode(ServerMode::Fixture)
        .version(GmpVersion::V22_8)
        .override_response(
            "get_report_hosts",
            r#"<get_report_hosts_response status="200" status_text="OK">
                <host><ip>192.0.2.1</ip><hostname>scanner</hostname></host>
                <host><ip>192.0.2.2</ip><hostname>scan.example.test</hostname>
                    <detail><name>fqdn</name><value>scan.example.test</value></detail>
                </host>
                <host><ip>192.0.2.3</ip><hostname/></host>
                <host><ip>192.0.2.4</ip></host>
                <host id="older"><name>legacy label</name><hostname>legacy.example.test</hostname></host>
                <report_host_count>5<filtered>5</filtered></report_host_count>
            </get_report_hosts_response>"#,
        )
        .unix_socket_auto()
        .build()
        .await
        .expect("fixture backend starts");
    let harness = specialized_target_harness_from_server(server).await;
    let response = harness
        .client
        .get(harness.url("/gvm/public/v1/reports/550e8400-e29b-41d4-a716-446655440000/hosts"))
        .bearer_auth(&harness.token)
        .send()
        .await
        .expect("report hosts response");

    assert_eq!(response.status(), StatusCode::OK);
    let response: Value = response.json().await.expect("report hosts JSON");
    assert_eq!(
        response["data"],
        json!([
            {"hostname": "scanner"},
            {"hostname": "scan.example.test"},
            {},
            {},
            {"id": "older", "name": "legacy label", "hostname": "legacy.example.test"}
        ])
    );
    assert_eq!(response["pagination"]["total"], 5);
}
