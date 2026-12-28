// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Greenbone AG

use anyhow::Result;
use axum::{routing::get, Json, Router};
use gvm_gateway_e2e::harness::E2eHarness;
use serde_json::json;

#[tokio::test]
async fn report_support_probe_accepts_aggregate_without_result_id() -> Result<()> {
    // A nonempty vulnerability page can omit the per-result ID.
    let app = Router::new().route(
        "/gvm/public/v1/reports/report-1/vulnerabilities",
        get(|| async {
            Json(json!({
                "data": [{"hostsCount": 2, "occurrences": 3}],
                "pagination": {"page": 1, "perPage": 1, "total": 1, "totalPages": 1}
            }))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let mut harness = E2eHarness::from_env()?;
    harness.config.base_url = format!("http://{}", listener.local_addr()?);
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    let supported = harness
        .report_detail_subresources_supported("fixture-token", "report-1")
        .await;
    server.abort();
    assert!(supported?);
    Ok(())
}
