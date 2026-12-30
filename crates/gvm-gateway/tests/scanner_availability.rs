// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Greenbone AG

mod common;

use common::specialized_target_harness_from_server;
use gvm_mock_server::{GmpVersion, MockGmpServer, ServerMode};
use http::StatusCode;
use serde_json::{json, Value};

const SCANNER_ID: &str = "123e4567-e89b-12d3-a456-426614174000";
const TARGET_ID: &str = "123e4567-e89b-12d3-a456-426614174001";
const CONFIG_ID: &str = "123e4567-e89b-12d3-a456-426614174002";
const TASK_ID: &str = "123e4567-e89b-12d3-a456-426614174003";

#[tokio::test]
async fn scanner_reads_keep_availability_optional_and_type_open() {
    // Both endpoints use the typed detailed reply. Compare the cluster's
    // disabled flag and display name with a legacy reply and explicit false.
    for (scanner_fields, expected, version) in [
        (
            "<type>12</type><disabled>1</disabled><info><scanner><name>Scan Cluster OpenVASD</name><version/></scanner><daemon><name/><version/></daemon><protocol><name/><version/></protocol><description/><params/></info>",
            json!({"type":"12", "disabled":true, "info":{"scanner":{"name":"Scan Cluster OpenVASD"}}}),
            GmpVersion::V22_8,
        ),
        ("<type>2</type>", json!({"type":"2"}), GmpVersion::V22_7),
        (
            "<type>future-scanner</type><disabled>0</disabled><info><scanner><name>Engine</name><version>1.0</version></scanner><daemon><version>2.0</version></daemon><protocol><name>API</name></protocol><description>Public</description><params><param><default>not-public</default></param></params></info>",
            json!({"type":"future-scanner", "disabled":false, "info":{"scanner":{"name":"Engine","version":"1.0"},"daemon":{"version":"2.0"},"protocol":{"name":"API"},"description":"Public"}}),
            GmpVersion::V22_8,
        ),
    ] {
        let reply = format!(
            r#"<get_scanners_response status="200" status_text="OK"><scanner id="{SCANNER_ID}"><name>Scanner</name>{scanner_fields}</scanner><scanner_count><filtered>1</filtered><total>1</total></scanner_count></get_scanners_response>"#
        );
        // Version-specific fixtures take priority over common overrides.
        let server = MockGmpServer::builder()
            .mode(ServerMode::Fixture)
            .version(version)
            .override_response(&format!("{}/get_scanners", version.as_str()), &reply)
            .unix_socket_auto()
            .build()
            .await
            .unwrap();
        let harness = specialized_target_harness_from_server(server).await;
        for path in [
            "/gvm/public/v1/scanners".to_string(),
            format!("/gvm/public/v1/scanners/{SCANNER_ID}"),
        ] {
            let response = harness
                .client
                .get(harness.url(&path))
                .bearer_auth(&harness.token)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            let payload: Value = response.json().await.unwrap();
            let scanner = payload.get("data").map_or(&payload, |data| &data[0]);
            assert_eq!(scanner["id"], SCANNER_ID, "{path}");
            for field in ["type", "disabled", "info"] {
                assert_eq!(scanner.get(field), expected.get(field), "{path}: {field}");
            }
        }
        let history = harness.server.command_history();
        assert_eq!(
            history.iter().filter(|record| record.command_name() == "get_scanners"
                && String::from_utf8_lossy(record.raw_xml()).contains(r#"details="1""#)).count(),
            2
        );
        harness.shutdown().await;
    }
}

#[tokio::test]
async fn cluster_scanner_uses_the_existing_task_scanner_id_path() {
    // Reuse the ID from the read-only scanner resource in an ordinary classic
    // task request; the gateway must pass it through the typed task builder.
    let scanner_reply = format!(
        r#"<get_scanners_response status="200" status_text="OK"><scanner id="{SCANNER_ID}"><name>Scan Cluster OpenVASD</name><type>12</type></scanner></get_scanners_response>"#
    );
    let task_reply = format!(
        r#"<create_task_response status="201" status_text="OK, resource created" id="{TASK_ID}"/>"#
    );
    let server = MockGmpServer::builder()
        .mode(ServerMode::Fixture)
        .version(GmpVersion::V22_8)
        .override_response("22.8/get_scanners", &scanner_reply)
        .override_response("create_task", &task_reply)
        .unix_socket_auto()
        .build()
        .await
        .unwrap();
    let harness = specialized_target_harness_from_server(server).await;
    let scanner = harness
        .client
        .get(harness.url(&format!("/gvm/public/v1/scanners/{SCANNER_ID}")))
        .bearer_auth(&harness.token)
        .send()
        .await
        .unwrap();
    assert_eq!(scanner.status(), StatusCode::OK);
    let scanner: Value = scanner.json().await.unwrap();
    assert_eq!(scanner["type"], "12");
    let response = harness
        .client
        .post(harness.url("/gvm/public/v1/tasks"))
        .bearer_auth(&harness.token)
        .json(&json!({
            "name": "Cluster-backed task",
            "scannerId": scanner["id"],
            "targetId": TARGET_ID,
            "scanConfigId": CONFIG_ID,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let history = harness.server.command_history();
    let create = history
        .iter()
        .find(|record| record.command_name() == "create_task")
        .unwrap();
    let xml = String::from_utf8_lossy(create.raw_xml());
    assert!(
        xml.contains(&format!(r#"<scanner id="{SCANNER_ID}""#)),
        "{xml}"
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn task_start_distinguishes_only_authoritative_cluster_configuration_failures() {
    // Exercise the real typed socket adapter: a similar message, generic
    // upstream outage, and disabled-feature problem retain their old mapping.
    for (gmp_status, message, status, code, detail) in [
        (
            503,
            "Scan cluster is not configured correctly.",
            StatusCode::SERVICE_UNAVAILABLE,
            "service_unavailable",
            "Scan Cluster is not configured correctly for this task.",
        ),
        (
            503,
            "Scan cluster is not configured correctly. private-node.invalid",
            StatusCode::BAD_GATEWAY,
            "backend_unavailable",
            "The backend service is unavailable.",
        ),
        (
            503,
            "Upstream private-node.invalid is unavailable",
            StatusCode::BAD_GATEWAY,
            "backend_unavailable",
            "The backend service is unavailable.",
        ),
        (
            400,
            "Required scanner feature is disabled.",
            StatusCode::BAD_REQUEST,
            "bad_request",
            "Required scanner feature is disabled.",
        ),
    ] {
        let reply =
            format!(r#"<start_task_response status="{gmp_status}" status_text="{message}"/>"#);
        let server = MockGmpServer::builder()
            .mode(ServerMode::Fixture)
            .version(GmpVersion::V22_8)
            .override_response("start_task", &reply)
            .unix_socket_auto()
            .build()
            .await
            .unwrap();
        let harness = specialized_target_harness_from_server(server).await;
        let path = format!("/gvm/public/v1/tasks/{TASK_ID}/start");
        let response = harness
            .client
            .post(harness.url(&path))
            .bearer_auth(&harness.token)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), status, "{message}");
        assert_eq!(
            response.headers()["content-type"],
            "application/problem+json"
        );
        let problem: Value = response.json().await.unwrap();
        assert_eq!(problem["code"], code);
        assert_eq!(problem["detail"], detail);
        assert_eq!(problem["instance"], path);
        harness.shutdown().await;
    }
}
