// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Greenbone AG

mod common;

use common::{specialized_target_harness, specialized_target_harness_with_fault};
use gvm_mock_server::{Fault, FaultKind, Resource, ResourceStore};
use http::StatusCode;
use serde_json::Value;
use tokio::sync::oneshot;
use uuid::Uuid;

const OWNER_WINDOW: &str =
    "Task cannot be started or resumed during the task owner's maintenance window";

fn seed_task(store: &ResourceStore, id: Uuid, usage_type: &str) {
    let mut task = Resource::with_id("task", "Maintenance-window test", id);
    task.set_attr("usage_type", usage_type);
    task.set_attr("status", "New");
    for (attr, resource_type) in [
        ("target_id", "target"),
        ("config_id", "config"),
        ("scanner_id", "scanner"),
    ] {
        let resource = Resource::new(resource_type, resource_type);
        task.set_attr(attr, &resource.id.to_string());
        store.create(resource);
    }
    store.create(task);
}

#[tokio::test]
async fn manual_task_and_audit_launch_distinguishes_maintenance_window_from_other_bad_requests() {
    // Exercise the HTTP and typed GMP layers together for all four operations;
    // both types of rejection are 400, but clients can branch on the code.
    for (collection, usage_type) in [("tasks", "scan"), ("audits", "audit")] {
        for (action, command) in [("start", "start_task"), ("resume", "resume_task")] {
            for (message, code) in [
                (OWNER_WINDOW, "maintenance_window_active"),
                ("No CA certificate", "bad_request"),
            ] {
                let id = Uuid::new_v4();
                let harness = specialized_target_harness_with_fault(
                    move |store| seed_task(store, id, usage_type),
                    Fault::on_command(
                        command,
                        FaultKind::ErrorStatus {
                            code: 400,
                            message: message.to_string(),
                        },
                    ),
                )
                .await;
                let path = format!("/gvm/public/v1/{collection}/{id}/{action}");
                let response = harness
                    .client
                    .post(harness.url(&path))
                    .bearer_auth(&harness.token)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
                assert_eq!(
                    response.headers()[http::header::CONTENT_TYPE],
                    "application/problem+json"
                );
                let problem = response.json::<Value>().await.unwrap();
                assert_eq!(problem["code"], code, "{path}: {problem}");
                assert_eq!(problem["status"], 400);
                assert_eq!(problem["instance"], path);
                harness.shutdown().await;
            }
        }
    }
}

#[tokio::test]
async fn accepted_task_launch_can_later_be_observed_as_interrupted() {
    // Simulate GVMD interrupting an already accepted launch. This is a task
    // state, not a retroactive HTTP rejection or a mock maintenance scheduler.
    let id = Uuid::new_v4();
    let (send_store, receive_store) = oneshot::channel();
    let harness = specialized_target_harness(move |store| {
        seed_task(store, id, "scan");
        send_store.send(store.clone()).unwrap();
    })
    .await;
    let store = receive_store.await.unwrap();
    let path = format!("/gvm/public/v1/tasks/{id}");
    let response = harness
        .client
        .post(harness.url(&format!("{path}/start")))
        .bearer_auth(&harness.token)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let launch = response.json::<Value>().await.unwrap();
    assert!(Uuid::parse_str(launch["reportId"].as_str().unwrap()).is_ok());

    assert!(store.modify(&id, |task| task.set_attr("status", "Interrupted")));
    let response = harness
        .client
        .get(harness.url(&path))
        .bearer_auth(&harness.token)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let task = response.json::<Value>().await.unwrap();
    assert_eq!(task["status"], "Interrupted");
    harness.shutdown().await;
}
