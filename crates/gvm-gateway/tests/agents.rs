// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Greenbone AG

mod common;

use common::{assert_problem_status, specialized_target_harness, target_harness};
use gvm_mock_server::{Resource, ResourceStore};
use http::StatusCode;
use serde_json::{json, Value};
use uuid::Uuid;

const AGENT_ID: &str = "550e8400-e29b-41d4-a716-446655440000";
const SAVED_FILTER_ID: &str = "123e4567-e89b-12d3-a456-426614174000";
const SCANNER_ID: &str = "08b69003-5fc2-4037-a479-93b440211c73";

fn seed_agent_group_filter(store: &ResourceStore) {
    let mut filter = Resource::with_id(
        "filter",
        "Updated agent groups",
        Uuid::parse_str(SAVED_FILTER_ID).unwrap(),
    );
    filter.set_attr("term", "name=Updated");
    store.create(filter);
}

fn seed_agent_resource(store: &ResourceStore) {
    let mut filter = Resource::with_id(
        "filter",
        "Managed agents",
        Uuid::parse_str(SAVED_FILTER_ID).unwrap(),
    );
    filter.set_attr("term", "name=Managed Agent");
    store.create(filter);

    let mut agent = Resource::with_id("agent", "Managed Agent", Uuid::parse_str(AGENT_ID).unwrap());
    agent.comment = "seeded agent".to_string();
    agent.set_attr("writable", "1");
    agent.set_attr("in_use", "0");
    agent.set_attr("authorized", "1");
    agent.set_attr("update_to_latest", "1");
    agent.set_attr("status", "active");
    agent.set_attr("version", "1.2.3");
    agent.set_attr("last_update_time", "2026-08-28T00:00:00Z");
    agent.set_attr("last_contact_time", "2026-08-28T00:05:00Z");
    store.create(agent);
}

async fn created_id(response: reqwest::Response, collection: &str) -> String {
    assert_eq!(response.status(), StatusCode::CREATED);
    let location = response
        .headers()
        .get(reqwest::header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let id = response.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(location, format!("/gvm/public/v1/{collection}/{id}"));
    id
}

#[tokio::test]
async fn agent_rest_routes_cover_typed_actions_and_downloads() {
    // This black-box test exercises every published agent endpoint on a GMP
    // 22.8 backend and checks the command family rather than mock persistence.
    let harness = specialized_target_harness(seed_agent_resource).await;

    let list = harness
        .client
        .get(harness.url("/gvm/public/v1/agents?filter=name%3DManaged%20Agent&page=1&perPage=10"))
        .bearer_auth(&harness.token)
        .send()
        .await
        .unwrap();
    assert_eq!(list.status(), StatusCode::OK);
    let list = list.json::<Value>().await.unwrap();
    assert_eq!(list["pagination"]["perPage"], 10);

    let saved = harness
        .client
        .get(harness.url(&format!("/gvm/public/v1/agents?filterId={SAVED_FILTER_ID}")))
        .bearer_auth(&harness.token)
        .send()
        .await
        .unwrap();
    assert_eq!(saved.status(), StatusCode::OK);
    let _ = saved.json::<Value>().await.unwrap();

    let get = harness
        .client
        .get(harness.url(&format!("/gvm/public/v1/agents/{AGENT_ID}")))
        .bearer_auth(&harness.token)
        .send()
        .await
        .unwrap();
    assert_eq!(get.status(), StatusCode::OK);
    assert_eq!(get.json::<Value>().await.unwrap()["version"], "1.2.3");

    let update = harness
        .client
        .put(harness.url(&format!("/gvm/public/v1/agents/{AGENT_ID}")))
        .bearer_auth(&harness.token)
        .json(&json!({"authorized":false,"updateToLatest":false,"comment":"updated"}))
        .send()
        .await
        .unwrap();
    assert_eq!(update.status(), StatusCode::OK);
    assert_eq!(update.json::<Value>().await.unwrap()["id"], AGENT_ID);

    let sync = harness
        .client
        .post(harness.url("/gvm/public/v1/agents/sync"))
        .bearer_auth(&harness.token)
        .send()
        .await
        .unwrap();
    assert_eq!(sync.status(), StatusCode::NO_CONTENT);

    let bundle = harness
        .client
        .get(harness.url(&format!(
            "/gvm/public/v1/agents/{AGENT_ID}/support-bundle?days=7"
        )))
        .bearer_auth(&harness.token)
        .send()
        .await
        .unwrap();
    assert_eq!(bundle.status(), StatusCode::OK);
    assert_eq!(
        bundle.headers().get(reqwest::header::CONTENT_TYPE).unwrap(),
        "application/octet-stream"
    );
    assert_eq!(
        bundle
            .headers()
            .get(reqwest::header::CONTENT_DISPOSITION)
            .unwrap(),
        "attachment; filename=\"mock-agent-support-bundle.tar.gz\""
    );
    assert_eq!(bundle.bytes().await.unwrap().as_ref(), b"hello-mock");

    let control = harness
        .client
        .put(harness.url(&format!(
            "/gvm/public/v1/agent-control-scan-configs/{SCANNER_ID}"
        )))
        .bearer_auth(&harness.token)
        .json(&json!({"updateToLatest":true}))
        .send()
        .await
        .unwrap();
    assert_eq!(control.status(), StatusCode::NO_CONTENT);

    let installer = harness
        .client
        .get(harness.url(&format!(
            "/gvm/public/v1/scanners/{SCANNER_ID}/agent-installer-instruction?originUrl=https%3A%2F%2Fmanager.example.invalid&language=de"
        )))
        .bearer_auth(&harness.token)
        .send()
        .await
        .unwrap();
    assert_eq!(installer.status(), StatusCode::OK);
    let installer = installer.json::<Value>().await.unwrap();
    assert_eq!(installer["language"], "de");
    assert!(installer["instruction"]
        .as_str()
        .unwrap()
        .contains("mock agent"));

    let delete = harness
        .client
        .delete(harness.url(&format!("/gvm/public/v1/agents/{AGENT_ID}")))
        .bearer_auth(&harness.token)
        .send()
        .await
        .unwrap();
    assert_eq!(delete.status(), StatusCode::NO_CONTENT);

    let history = harness.server.command_history();
    assert!(history.iter().any(|record| {
        record.command_name() == "get_agents"
            && String::from_utf8_lossy(record.raw_xml())
                .contains("filter=\"name=Managed Agent first=1 rows=10\"")
    }));
    assert!(history.iter().any(|record| {
        record.command_name() == "get_filters"
            && String::from_utf8_lossy(record.raw_xml()).contains(SAVED_FILTER_ID)
    }));
    assert!(history.iter().any(|record| {
        record.command_name() == "get_agents"
            && String::from_utf8_lossy(record.raw_xml())
                .contains(&format!("agent_id=\"{AGENT_ID}\""))
    }));
    assert!(history
        .iter()
        .any(|record| record.command_name() == "modify_agent"));
    assert!(history
        .iter()
        .any(|record| record.command_name() == "sync_agents"));
    assert!(history
        .iter()
        .any(|record| record.command_name() == "get_agent_support_bundle"));
    assert!(history.iter().any(|record| {
        record.command_name() == "modify_agent_control_scan_config"
            && String::from_utf8_lossy(record.raw_xml()).contains(SCANNER_ID)
    }));
    assert!(history.iter().any(|record| {
        record.command_name() == "get_agent_installer_instruction"
            && String::from_utf8_lossy(record.raw_xml()).contains("language=\"de\"")
    }));
    assert!(history
        .iter()
        .any(|record| record.command_name() == "delete_agent"));

    harness.shutdown().await;
}

#[tokio::test]
async fn agent_group_rest_lifecycle_filter_trash_and_ultimate_delete() {
    // Agent groups are fully stateful in the mock backend, so this covers the
    // complete published lifecycle including trash listing and permanent delete.
    let harness = specialized_target_harness(seed_agent_group_filter).await;

    let create = harness
        .client
        .post(harness.url("/gvm/public/v1/agent-groups"))
        .bearer_auth(&harness.token)
        .json(&json!({
            "name": "Blue Team",
            "schedulerCronTime": "0 */15 * * *",
            "maxDelaySeconds": 30,
            "comment": "initial",
            "agentIds": []
        }))
        .send()
        .await
        .unwrap();
    let id = created_id(create, "agent-groups").await;

    let get = harness
        .client
        .get(harness.url(&format!("/gvm/public/v1/agent-groups/{id}")))
        .bearer_auth(&harness.token)
        .send()
        .await
        .unwrap();
    assert_eq!(get.status(), StatusCode::OK);
    let group = get.json::<Value>().await.unwrap();
    assert_eq!(group["name"], "Blue Team");
    assert_eq!(group["maxDelaySeconds"], 30);

    let update = harness
        .client
        .put(harness.url(&format!("/gvm/public/v1/agent-groups/{id}")))
        .bearer_auth(&harness.token)
        .json(&json!({
            "name": "Updated",
            "schedulerCronTime": "0 */30 * * *",
            "maxDelaySeconds": 0,
            "comment": "updated"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(update.status(), StatusCode::OK);
    let update = update.json::<Value>().await.unwrap();
    assert_eq!(update["name"], "Updated");
    assert_eq!(update["schedulerCronTime"], "0 */30 * * *");
    assert_eq!(update["maxDelaySeconds"], 0);

    let clone = harness
        .client
        .post(harness.url(&format!("/gvm/public/v1/agent-groups/{id}/clone")))
        .bearer_auth(&harness.token)
        .send()
        .await
        .unwrap();
    let clone_id = created_id(clone, "agent-groups").await;

    let list =
        harness
            .client
            .get(harness.url(
                "/gvm/public/v1/agent-groups?filter=name%3DUpdated&page=1&perPage=10&trash=false",
            ))
            .bearer_auth(&harness.token)
            .send()
            .await
            .unwrap();
    assert_eq!(list.status(), StatusCode::OK);
    let list = list.json::<Value>().await.unwrap();
    assert_eq!(list["pagination"]["perPage"], 10);

    let saved = harness
        .client
        .get(harness.url(&format!(
            "/gvm/public/v1/agent-groups?filterId={SAVED_FILTER_ID}"
        )))
        .bearer_auth(&harness.token)
        .send()
        .await
        .unwrap();
    assert_eq!(saved.status(), StatusCode::OK);
    let _ = saved.json::<Value>().await.unwrap();

    let trash = harness
        .client
        .delete(harness.url(&format!("/gvm/public/v1/agent-groups/{clone_id}")))
        .bearer_auth(&harness.token)
        .send()
        .await
        .unwrap();
    assert_eq!(trash.status(), StatusCode::NO_CONTENT);

    let trash_list = harness
        .client
        .get(harness.url("/gvm/public/v1/agent-groups?trash=true"))
        .bearer_auth(&harness.token)
        .send()
        .await
        .unwrap();
    assert_eq!(trash_list.status(), StatusCode::OK);
    assert!(trash_list.json::<Value>().await.unwrap()["data"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["id"] == clone_id));

    let delete = harness
        .client
        .delete(harness.url(&format!("/gvm/public/v1/agent-groups/{id}?ultimate=true")))
        .bearer_auth(&harness.token)
        .send()
        .await
        .unwrap();
    assert_eq!(delete.status(), StatusCode::NO_CONTENT);
    assert!(harness.server.command_history().iter().any(|record| {
        record.command_name() == "get_agent_groups"
            && String::from_utf8_lossy(record.raw_xml())
                .contains("filter=\"name=Updated first=1 rows=10\"")
    }));
    assert!(harness.server.command_history().iter().any(|record| {
        record.command_name() == "get_filters"
            && String::from_utf8_lossy(record.raw_xml()).contains(SAVED_FILTER_ID)
    }));
    assert!(harness.server.command_history().iter().any(|record| {
        record.command_name() == "delete_agent_group"
            && String::from_utf8_lossy(record.raw_xml()).contains("ultimate=\"1\"")
    }));

    harness.shutdown().await;
}

#[tokio::test]
async fn agent_group_update_preserves_replaces_and_rejects_empty_agent_selection() {
    // Regression coverage for #649: omission emits no membership replacement,
    // a non-empty list does, and unsupported clearing fails before any gvmd call.
    let harness = specialized_target_harness(|_| {}).await;
    let create = harness
        .client
        .post(harness.url("/gvm/public/v1/agent-groups"))
        .bearer_auth(&harness.token)
        .json(&json!({
            "name": "Agent selection semantics",
            "schedulerCronTime": "0 */15 * * *",
            "agentIds": [AGENT_ID]
        }))
        .send()
        .await
        .unwrap();
    let id = created_id(create, "agent-groups").await;

    harness.server.clear_history();
    let omitted = harness
        .client
        .put(harness.url(&format!("/gvm/public/v1/agent-groups/{id}")))
        .bearer_auth(&harness.token)
        .json(&json!({
            "name": "Renamed without replacing agents",
            "schedulerCronTime": "0 */30 * * *"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(omitted.status(), StatusCode::OK);
    let omitted_history = harness.server.command_history();
    let omitted_modify = omitted_history
        .iter()
        .find(|record| record.command_name() == "modify_agent_group")
        .expect("omitted update should dispatch a modify command");
    assert!(
        !String::from_utf8_lossy(omitted_modify.raw_xml()).contains("<agents>"),
        "omission must not emit an agent replacement"
    );

    const REPLACEMENT_AGENT_ID: &str = "123e4567-e89b-12d3-a456-426614174001";
    harness.server.clear_history();
    let replaced = harness
        .client
        .put(harness.url(&format!("/gvm/public/v1/agent-groups/{id}")))
        .bearer_auth(&harness.token)
        .json(&json!({
            "schedulerCronTime": "0 */45 * * *",
            "agentIds": [REPLACEMENT_AGENT_ID]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(replaced.status(), StatusCode::OK);
    let replaced_history = harness.server.command_history();
    let replaced_modify = replaced_history
        .iter()
        .find(|record| record.command_name() == "modify_agent_group")
        .expect("non-empty replacement should dispatch a modify command");
    let replaced_xml = String::from_utf8_lossy(replaced_modify.raw_xml());
    assert!(replaced_xml.contains("<agents>"), "xml={replaced_xml}");
    assert!(
        replaced_xml.contains(&format!("<agent id=\"{REPLACEMENT_AGENT_ID}\"")),
        "xml={replaced_xml}"
    );

    harness.server.clear_history();
    let clear = harness
        .client
        .put(harness.url(&format!("/gvm/public/v1/agent-groups/{id}")))
        .bearer_auth(&harness.token)
        .json(&json!({
            "schedulerCronTime": "0 0 * * *",
            "agentIds": []
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(clear.status(), StatusCode::BAD_REQUEST);
    assert_eq!(clear.json::<Value>().await.unwrap()["code"], "bad_request");
    assert!(
        harness.server.command_history().is_empty(),
        "an unsupported clear must be rejected before any gvmd command"
    );

    harness.shutdown().await;
}

#[tokio::test]
async fn agent_routes_return_not_implemented_on_gmp_22_7() {
    // Version-limited agent routes must surface backend 501 responses once the
    // reservation handler is removed, instead of regressing to 404 or 200.
    let harness = target_harness(seed_agent_resource).await;

    let response = harness
        .client
        .get(harness.url("/gvm/public/v1/agents"))
        .bearer_auth(&harness.token)
        .send()
        .await
        .unwrap();
    assert_problem_status(response, StatusCode::NOT_IMPLEMENTED).await;

    harness.shutdown().await;
}

#[tokio::test]
async fn inventory_token_route_is_authenticated_confidential_and_has_no_body() {
    // Exercise the actual service/adapter route, not a local token generator.
    let harness = specialized_target_harness(seed_agent_resource).await;
    let url = harness.url("/gvm/public/v1/agents/inventory-token");
    let response = harness
        .client
        .post(&url)
        .bearer_auth(&harness.token)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[reqwest::header::CACHE_CONTROL],
        "no-store"
    );
    assert_eq!(
        response.json::<Value>().await.unwrap(),
        json!({"token":"mock-agent-inventory-token"})
    );
    let rejected = harness
        .client
        .post(&url)
        .bearer_auth(&harness.token)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        rejected.headers()[reqwest::header::CACHE_CONTROL],
        "no-store"
    );
    let unauthorized = harness.client.post(&url).send().await.unwrap();
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn invalid_agent_and_group_delays_return_400_without_backend_dispatch() {
    // Exercise every schedule/group input through HTTP: invalid JSON values must
    // fail before even a discovery/read command reaches the backend.
    let harness = specialized_target_harness(seed_agent_resource).await;
    for delay in [
        Value::Null,
        json!(-1),
        json!(2147483648u64),
        json!(u32::MAX),
        json!(1.5),
    ] {
        let schedule = json!({"agentScriptExecutor":{"schedulerCronTime":[
            {"cron":"* * * * *","maxDelaySeconds":delay}
        ]}});
        for (method, path, body) in [
            (
                reqwest::Method::PUT,
                format!("/gvm/public/v1/agents/{AGENT_ID}"),
                json!({"config":schedule}),
            ),
            (
                reqwest::Method::PUT,
                format!("/gvm/public/v1/agent-control-scan-configs/{SCANNER_ID}"),
                json!({"agentDefaults":schedule}),
            ),
            (
                reqwest::Method::POST,
                "/gvm/public/v1/agent-groups".to_string(),
                json!({"name":"group","schedulerCronTime":"* * * * *","maxDelaySeconds":delay}),
            ),
            (
                reqwest::Method::PUT,
                format!("/gvm/public/v1/agent-groups/{AGENT_ID}"),
                json!({"schedulerCronTime":"* * * * *","maxDelaySeconds":delay}),
            ),
        ] {
            harness.server.clear_history();
            let response = harness
                .client
                .request(method.clone(), harness.url(&path))
                .bearer_auth(&harness.token)
                .json(&body)
                .send()
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "{method} {path}: {body}"
            );
            assert_eq!(
                response.json::<Value>().await.unwrap()["code"],
                "bad_request"
            );
            assert!(
                harness.server.command_history().is_empty(),
                "{method} {path} dispatched an invalid delay"
            );
        }
    }
    harness.shutdown().await;
}

#[tokio::test]
async fn inventory_token_malformed_success_is_sanitized_502_and_never_cacheable() {
    // Exercise real typed backend parsing through HTTP; no gateway XML validation.
    for payload in [
        "",
        "<token/>",
        "<token></token>",
        "<token> </token>",
        "<token>\t\r\n </token>",
        "<token>&#x20;&#x9;&#xD;&#xA;</token>",
    ] {
        let xml = format!(
            r#"<get_agent_inventory_token_response status="200" status_text="SECRET backend diagnostic">{payload}<diagnostic>SECRET payload</diagnostic></get_agent_inventory_token_response>"#
        );
        let server = gvm_mock_server::MockGmpServer::builder()
            .mode(gvm_mock_server::ServerMode::Fixture)
            .version(gvm_mock_server::GmpVersion::V22_8)
            .override_response("help", r#"<help_response status="200" status_text="OK"><schema format="XML"><command><name>get_agent_inventory_token</name></command></schema></help_response>"#)
            .override_response("get_agent_inventory_token", &xml)
            .unix_socket_auto()
            .build().await.unwrap();
        let harness = common::specialized_target_harness_from_server(server).await;
        let response = harness
            .client
            .post(harness.url("/gvm/public/v1/agents/inventory-token"))
            .bearer_auth(&harness.token)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(
            response.headers()[reqwest::header::CACHE_CONTROL],
            "no-store"
        );
        assert!(response.headers()[reqwest::header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("application/problem+json"));
        let body = response.text().await.unwrap();
        assert!(!body.contains("SECRET"));
        assert!(!body.contains("<token"));
        let problem: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(problem["status"], 502);
        assert_eq!(problem["code"], "backend_unavailable");
        assert!(problem.get("token").is_none());
        harness.shutdown().await;
    }
}

#[tokio::test]
async fn file_search_updates_reach_both_gmp_commands_without_losing_clear_semantics() {
    // Exercise HTTP -> DTO -> domain -> typed GMP encoding, including the empty-list clear.
    let harness = specialized_target_harness(seed_agent_resource).await;
    let paths = [
        r"C:\Program Files\Agent",
        r"C:\\doubled\\path",
        r"\\server\share",
        "  /private & <cache>\t\n  ",
    ];
    for (config, expected) in [
        (json!({}), ""),
        (json!({"fileSearch": {}}), "<file_search/>"),
        (
            json!({"fileSearch": {"excludedPaths": []}}),
            r#"<file_search><excluded_paths is_list="1"/></file_search>"#,
        ),
        (
            json!({"fileSearch": {"excludedPaths": paths}}),
            concat!(
                r#"<file_search><excluded_paths is_list="1"><item>C:\Program Files\Agent</item>"#,
                r"<item>C:\\doubled\\path</item><item>\\server\share</item>",
                "<item>  /private &amp; &lt;cache&gt;\t\n  </item></excluded_paths></file_search>"
            ),
        ),
    ] {
        for (path, key, command, wrapper, status) in [
            (
                format!("/gvm/public/v1/agents/{AGENT_ID}"),
                "config",
                "modify_agent",
                "config",
                StatusCode::OK,
            ),
            (
                format!("/gvm/public/v1/agent-control-scan-configs/{SCANNER_ID}"),
                "agentDefaults",
                "modify_agent_control_scan_config",
                "agent_defaults",
                StatusCode::NO_CONTENT,
            ),
        ] {
            let response = harness
                .client
                .put(harness.url(&path))
                .bearer_auth(&harness.token)
                .json(&json!({key: config}))
                .send()
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                status,
                "{path}: {}",
                response.text().await.unwrap()
            );
            let history = harness.server.command_history();
            let record = history
                .iter()
                .rev()
                .find(|record| record.command_name() == command)
                .unwrap();
            let xml = String::from_utf8_lossy(record.raw_xml());
            let nested = if expected.is_empty() {
                format!("<{wrapper}/>")
            } else {
                format!("<{wrapper}>{expected}</{wrapper}>")
            };
            assert!(xml.contains(&nested), "{xml} lacks {nested}");
            if command == "modify_agent_control_scan_config" {
                assert!(
                    xml.contains(&format!("<config_defaults>{nested}</config_defaults>")),
                    "{xml}"
                );
            }
        }
    }
    harness.shutdown().await;
}

#[tokio::test]
async fn malformed_file_search_updates_never_reach_gmp() {
    // Fail invalid public payloads with 400 before issuing either modification command.
    let harness = specialized_target_harness(seed_agent_resource).await;
    for section in [
        json!(null),
        json!([]),
        json!({"excludedPaths": null}),
        json!({"excludedPaths": "path"}),
        json!({"excludedPaths": ["/private", 1]}),
    ] {
        for (path, key) in [
            (format!("/gvm/public/v1/agents/{AGENT_ID}"), "config"),
            (
                format!("/gvm/public/v1/agent-control-scan-configs/{SCANNER_ID}"),
                "agentDefaults",
            ),
        ] {
            let response = harness
                .client
                .put(harness.url(&path))
                .bearer_auth(&harness.token)
                .json(&json!({key: {"fileSearch": section}}))
                .send()
                .await
                .unwrap();
            assert_problem_status(response, StatusCode::BAD_REQUEST).await;
        }
    }
    assert!(!harness
        .server
        .command_history()
        .iter()
        .any(|record| matches!(
            record.command_name(),
            "modify_agent" | "modify_agent_control_scan_config"
        )));
    harness.shutdown().await;
}
