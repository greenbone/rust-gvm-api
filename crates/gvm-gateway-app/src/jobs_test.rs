// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Greenbone AG

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use gvm_gateway_domain::*;
use tokio::sync::{Notify, Semaphore};
use tracing::{instrument::WithSubscriber, span::Id, Subscriber};
use tracing_subscriber::{layer::Context, prelude::*, registry::LookupSpan, Layer};

use super::{report_export_job, JobWorkerCompletion, JSON_EXPORT_PAGE_SIZE};

use crate::{
    test_support::{lock_tracing, test_ports, MockAuthPort},
    GatewayService,
};

const REPORT_ID: &str = "123e4567-e89b-12d3-a456-426614174000";
const FORMAT_ID: &str = "123e4567-e89b-12d3-a456-426614174111";
const EXPORT_ID: &str = "123e4567-e89b-12d3-a456-426614174222";

#[derive(Default)]
struct LifecycleState {
    calls: Vec<&'static str>,
    report_reads: usize,
    result_pages: VecDeque<ResultPage>,
    result_queries: Vec<ResultQuery>,
    result_error: Option<GatewayError>,
    states: VecDeque<BackendReportExportState>,
    last_state: Option<BackendReportExportState>,
    create_error: bool,
    poll_responses: VecDeque<Result<BackendReportExportState, GatewayError>>,
    download_error: bool,
    cancel_error: Option<GatewayError>,
    cancel_calls: usize,
    bytes: Vec<u8>,
}

struct LifecycleReportPort {
    state: Arc<Mutex<LifecycleState>>,
    create_gate: Option<Arc<Semaphore>>,
    poll_gate: Option<Arc<Semaphore>>,
    download_gate: Option<Arc<Semaphore>>,
    cancel_gate: Option<Arc<Semaphore>>,
    json_metadata_delay: Duration,
    result_page_delay: Duration,
}

impl LifecycleReportPort {
    fn new(states: impl IntoIterator<Item = BackendReportExportState>) -> Self {
        Self {
            state: Arc::new(Mutex::new(LifecycleState {
                states: states.into_iter().collect(),
                bytes: b"ok".to_vec(),
                ..LifecycleState::default()
            })),
            create_gate: None,
            poll_gate: None,
            download_gate: None,
            cancel_gate: None,
            json_metadata_delay: Duration::ZERO,
            result_page_delay: Duration::ZERO,
        }
    }

    fn with_create_gate(mut self, gate: Arc<Semaphore>) -> Self {
        self.create_gate = Some(gate);
        self
    }

    fn with_poll_gate(mut self, gate: Arc<Semaphore>) -> Self {
        self.poll_gate = Some(gate);
        self
    }

    fn with_download_gate(mut self, gate: Arc<Semaphore>) -> Self {
        self.download_gate = Some(gate);
        self
    }

    fn with_cancel_gate(mut self, gate: Arc<Semaphore>) -> Self {
        self.cancel_gate = Some(gate);
        self
    }
}

#[async_trait]
impl ReportPort for LifecycleReportPort {
    async fn import_report(&self, _: &str, _: ImportReportInput) -> Result<String, GatewayError> {
        Err(GatewayError::NotImplemented(
            "not used by job tests".to_string(),
        ))
    }

    async fn list_reports(&self, _: &str, query: &ReportQuery) -> Result<ReportPage, GatewayError> {
        Ok(ReportPage {
            data: vec![report(REPORT_ID)],
            pagination: pagination(query.page, query.per_page, 1),
        })
    }

    async fn get_report(
        &self,
        _: &str,
        id: &str,
        _: &GetReportOpts,
    ) -> Result<Report, GatewayError> {
        let is_worker_read = {
            let mut state = self.state.lock().unwrap();
            state.report_reads += 1;
            state.report_reads > 1
        };
        if is_worker_read && !self.json_metadata_delay.is_zero() {
            tokio::time::sleep(self.json_metadata_delay).await;
        }
        Ok(report(id))
    }

    async fn create_report_export(
        &self,
        _: &str,
        _: &str,
        _: &ReportExportRequest,
    ) -> Result<BackendReportExport, GatewayError> {
        self.state.lock().unwrap().calls.push("create");
        if let Some(gate) = &self.create_gate {
            gate.acquire().await.unwrap().forget();
        }
        if self.state.lock().unwrap().create_error {
            return Err(GatewayError::InvalidInput(
                "invalid export request".to_string(),
            ));
        }
        Ok(BackendReportExport {
            id: EXPORT_ID.to_string(),
        })
    }

    async fn get_report_export(
        &self,
        _: &str,
        _: &str,
    ) -> Result<BackendReportExportState, GatewayError> {
        self.state.lock().unwrap().calls.push("poll");
        if let Some(gate) = &self.poll_gate {
            gate.acquire().await.unwrap().forget();
        }
        let mut state = self.state.lock().unwrap();
        if let Some(response) = state.poll_responses.pop_front() {
            return response;
        }
        if state.cancel_calls > 0 && state.cancel_error.is_none() {
            return Ok(BackendReportExportState::Cancelled);
        }
        let current = state
            .states
            .pop_front()
            .or(state.last_state)
            .unwrap_or(BackendReportExportState::Running);
        state.last_state = Some(current);
        Ok(current)
    }

    async fn download_report_export(&self, _: &str, _: &str) -> Result<ReportExport, GatewayError> {
        self.state.lock().unwrap().calls.push("download");
        if let Some(gate) = &self.download_gate {
            gate.acquire().await.unwrap().forget();
        }
        let state = self.state.lock().unwrap();
        if state.download_error {
            return Err(GatewayError::BackendUnavailable(
                "download failed".to_string(),
            ));
        }
        Ok(ReportExport {
            bytes: state.bytes.clone(),
            content_type: Some("application/pdf".to_string()),
            extension: Some("pdf".to_string()),
        })
    }

    async fn cancel_report_export(&self, _: &str, _: &str) -> Result<(), GatewayError> {
        {
            let mut state = self.state.lock().unwrap();
            state.calls.push("cancel");
            state.cancel_calls += 1;
        }
        if let Some(gate) = &self.cancel_gate {
            gate.acquire().await.unwrap().forget();
        }
        match &self.state.lock().unwrap().cancel_error {
            Some(error) => Err(error.clone()),
            None => Ok(()),
        }
    }

    async fn delete_report(&self, _: &str, _: &str) -> Result<(), GatewayError> {
        Ok(())
    }

    async fn get_report_results(
        &self,
        _: &str,
        _: &str,
        query: &ResultQuery,
    ) -> Result<ResultPage, GatewayError> {
        self.state
            .lock()
            .unwrap()
            .result_queries
            .push(query.clone());
        if !self.result_page_delay.is_zero() {
            tokio::time::sleep(self.result_page_delay).await;
        }
        let mut state = self.state.lock().unwrap();
        if let Some(error) = &state.result_error {
            return Err(error.clone());
        }
        Ok(state
            .result_pages
            .pop_front()
            .unwrap_or_else(|| ResultPage {
                total_is_estimated: false,
                data: vec![],
                pagination: pagination(query.page, query.per_page, 0),
            }))
    }

    async fn get_report_vulnerabilities(
        &self,
        _: &str,
        _: &str,
        query: &ResultQuery,
    ) -> Result<ReportVulnerabilityPage, GatewayError> {
        Ok(ReportVulnerabilityPage {
            data: vec![],
            pagination: pagination(query.page, query.per_page, 0),
        })
    }

    async fn get_report_hosts(
        &self,
        _: &str,
        _: &str,
        query: &ResultQuery,
    ) -> Result<ReportHostPage, GatewayError> {
        Ok(ReportHostPage {
            data: vec![],
            pagination: pagination(query.page, query.per_page, 0),
        })
    }

    async fn get_report_ports(
        &self,
        _: &str,
        _: &str,
        query: &ResultQuery,
    ) -> Result<ReportPortPage, GatewayError> {
        Ok(ReportPortPage {
            data: vec![],
            pagination: pagination(query.page, query.per_page, 0),
        })
    }

    async fn get_report_applications(
        &self,
        _: &str,
        _: &str,
        query: &ResultQuery,
    ) -> Result<ReportApplicationPage, GatewayError> {
        Ok(ReportApplicationPage {
            data: vec![],
            pagination: pagination(query.page, query.per_page, 0),
        })
    }

    async fn get_report_operating_systems(
        &self,
        _: &str,
        _: &str,
        query: &ResultQuery,
    ) -> Result<ReportOperatingSystemPage, GatewayError> {
        Ok(ReportOperatingSystemPage {
            data: vec![],
            pagination: pagination(query.page, query.per_page, 0),
        })
    }

    async fn get_report_cves(
        &self,
        _: &str,
        _: &str,
        query: &ResultQuery,
    ) -> Result<ReportCvePage, GatewayError> {
        Ok(ReportCvePage {
            data: vec![],
            pagination: pagination(query.page, query.per_page, 0),
        })
    }

    async fn get_report_tls_certificates(
        &self,
        _: &str,
        _: &str,
        query: &ResultQuery,
    ) -> Result<TlsCertificatePage, GatewayError> {
        Ok(TlsCertificatePage {
            data: vec![],
            pagination: pagination(query.page, query.per_page, 0),
        })
    }

    async fn get_report_errors(
        &self,
        _: &str,
        _: &str,
        query: &ResultQuery,
    ) -> Result<ReportErrorPage, GatewayError> {
        Ok(ReportErrorPage {
            data: vec![],
            pagination: pagination(query.page, query.per_page, 0),
        })
    }

    async fn get_report_closed_cves(
        &self,
        _: &str,
        _: &str,
        query: &ResultQuery,
    ) -> Result<ReportClosedCvePage, GatewayError> {
        Ok(ReportClosedCvePage {
            data: vec![],
            pagination: pagination(query.page, query.per_page, 0),
        })
    }
}

fn service(port: Arc<LifecycleReportPort>) -> GatewayService {
    let mut ports = test_ports();
    ports.reports = port;
    let service = GatewayService::new(ports, Arc::new(SessionManager::default()));
    service.set_report_export_policy_for_tests(Duration::from_millis(1), Duration::from_secs(1));
    service
}

async fn start_job(service: &GatewayService, token: &str) -> ReportExportJob {
    service
        .create_report_export_job(
            token,
            REPORT_ID,
            CreateReportExportRequest::GvmdReportFormat(GvmdReportFormatExportRequest {
                report_format_id: FORMAT_ID.to_string(),
                report_config_id: None,
                filter: None,
                filter_id: None,
            }),
        )
        .await
        .expect("job should be accepted")
}

async fn start_json_job(service: &GatewayService, token: &str) -> ReportExportJob {
    service
        .create_report_export_job(
            token,
            REPORT_ID,
            CreateReportExportRequest::Json(JsonReportExportRequest {
                filter: Some("severity>0".to_string()),
                filter_id: None,
            }),
        )
        .await
        .expect("job should be accepted")
}

fn estimated_result_page(page: u32, ids: std::ops::Range<u32>) -> ResultPage {
    let count = ids.len() as u32;
    ResultPage {
        total_is_estimated: true,
        pagination: pagination(page, JSON_EXPORT_PAGE_SIZE, count),
        data: ids
            .map(|index| ScanResult {
                id: index.to_string(),
                name: "finding".to_string(),
                host: None,
                port: None,
                severity: None,
                threat: None,
                qod: None,
                nvt: None,
                description: None,
                task: None,
                report: None,
                hosts_count: None,
                occurrences: None,
            })
            .collect(),
    }
}

async fn wait_for_terminal(service: &GatewayService, token: &str, job_id: &str) -> ReportExportJob {
    for _ in 0..1_000 {
        let job = service.get_job(token, job_id).await.unwrap();
        if job.status.is_terminal() {
            return job;
        }
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    panic!("job did not become terminal")
}

async fn wait_for_call(state: &Mutex<LifecycleState>, call: &str) {
    for _ in 0..1_000 {
        if state.lock().unwrap().calls.contains(&call) {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("lifecycle call {call} was not observed")
}

fn report(id: &str) -> Report {
    Report {
        id: id.to_string(),
        task: None,
        scan_start: None,
        scan_end: None,
        severity: None,
        result_count: None,
        results: vec![],
    }
}

fn pagination(page: u32, per_page: u32, total: u32) -> Pagination {
    Pagination {
        page,
        per_page,
        total,
        total_pages: u32::from(total > 0),
    }
}

#[tokio::test]
async fn json_export_reads_past_a_full_page_with_missing_counts() {
    // When each response supplies only its own row count, a full page is not
    // evidence that the artifact is complete. A short page ends the export.
    let port = Arc::new(LifecycleReportPort::new([]));
    port.state.lock().unwrap().result_pages.extend([
        estimated_result_page(1, 0..JSON_EXPORT_PAGE_SIZE),
        estimated_result_page(2, JSON_EXPORT_PAGE_SIZE..JSON_EXPORT_PAGE_SIZE + 1),
    ]);
    let service = service(Arc::clone(&port));
    let session = service.session_manager().create("admin").unwrap();
    let job = start_json_job(&service, &session.token).await;

    let terminal = wait_for_terminal(&service, &session.token, &job.id).await;
    assert_eq!(terminal.status, JobStatus::Succeeded);
    let artifact = service
        .download_job_result(&session.token, &job.id)
        .await
        .unwrap();
    let export: ReportJsonExport = serde_json::from_slice(&artifact.bytes).unwrap();
    assert_eq!(export.results.len(), JSON_EXPORT_PAGE_SIZE as usize + 1);
    assert_eq!(
        export.results.last().unwrap().id,
        JSON_EXPORT_PAGE_SIZE.to_string()
    );
    let state = port.state.lock().unwrap();
    assert_eq!(state.result_queries.len(), 2);
    for (query, expected_page) in state.result_queries.iter().zip([1, 2]) {
        assert_eq!(query.page, expected_page);
        assert_eq!(query.per_page, JSON_EXPORT_PAGE_SIZE);
        assert_eq!(query.filter_string.as_deref(), Some("severity>0"));
    }
}

#[tokio::test]
async fn json_export_fails_when_a_countless_backend_repeats_a_full_page() {
    // A backend ignoring the requested offset cannot produce a complete export.
    let port = Arc::new(LifecycleReportPort::new([]));
    port.state.lock().unwrap().result_pages.extend([
        estimated_result_page(1, 0..JSON_EXPORT_PAGE_SIZE),
        estimated_result_page(2, 0..JSON_EXPORT_PAGE_SIZE),
    ]);
    let service = service(Arc::clone(&port));
    let session = service.session_manager().create("admin").unwrap();
    let job = start_json_job(&service, &session.token).await;

    let terminal = wait_for_terminal(&service, &session.token, &job.id).await;
    assert_eq!(terminal.status, JobStatus::Failed);
    assert!(terminal.result.is_none());
    assert_eq!(port.state.lock().unwrap().result_queries.len(), 2);
}

#[tokio::test(start_paused = true)]
async fn json_export_metadata_read_is_bounded_by_the_job_deadline() {
    // The metadata read in the worker (not the enqueue-time existence check)
    // is part of the deadline, so it cannot strand a job before page one.
    let mut report_port = LifecycleReportPort::new([]);
    report_port.json_metadata_delay = Duration::from_secs(60);
    let port = Arc::new(report_port);
    let service = service(Arc::clone(&port));
    let session = service.session_manager().create("admin").unwrap();
    let job = start_json_job(&service, &session.token).await;

    tokio::time::timeout(
        Duration::from_secs(2),
        service.wait_for_job_worker_for_tests(&job.id),
    )
    .await
    .expect("metadata read must respect the job deadline")
    .unwrap();
    let terminal = service.get_job(&session.token, &job.id).await.unwrap();
    assert_eq!(terminal.status, JobStatus::Failed);
    assert_eq!(terminal.error.unwrap().code, "gateway_timeout");
    let state = port.state.lock().unwrap();
    assert_eq!(state.report_reads, 2);
    assert!(state.result_queries.is_empty());
}

#[tokio::test(start_paused = true)]
async fn json_export_slow_pages_share_the_deadline_and_release_the_session_hold() {
    // Each individual page is fast enough, but together they exceed the
    // overall deadline. The failed job must not expose a partial artifact.
    let mut port = LifecycleReportPort::new([]);
    port.result_page_delay = Duration::from_millis(15);
    port.state.lock().unwrap().result_pages.extend([
        estimated_result_page(1, 0..JSON_EXPORT_PAGE_SIZE),
        estimated_result_page(2, JSON_EXPORT_PAGE_SIZE..JSON_EXPORT_PAGE_SIZE + 1),
    ]);
    let port = Arc::new(port);
    let mut ports = test_ports();
    ports.reports = port.clone();
    let sessions = Arc::new(SessionManager::new(1));
    let service = GatewayService::new(ports, Arc::clone(&sessions));
    service.set_report_export_policy_for_tests(Duration::from_millis(1), Duration::from_millis(25));
    let session = sessions.create("admin").unwrap();
    // Poll using a different session so the worker session's idle clock is untouched.
    let observer = sessions.create("admin").unwrap();
    let job = start_json_job(&service, &session.token).await;

    tokio::time::timeout(
        Duration::from_millis(29),
        service.wait_for_job_worker_for_tests(&job.id),
    )
    .await
    .expect("the deadline must bound both pages together")
    .unwrap();
    let terminal = service.get_job(&observer.token, &job.id).await.unwrap();
    assert_eq!(terminal.status, JobStatus::Failed);
    assert_eq!(terminal.error.unwrap().code, "gateway_timeout");
    assert!(terminal.result.is_none());
    {
        let state = port.state.lock().unwrap();
        assert_eq!(state.result_queries.len(), 2);
        assert_eq!(
            state.result_pages.len(),
            1,
            "the second fetch did not finish"
        );
    }
    service
        .wait_for_job_worker_for_tests(&job.id)
        .await
        .unwrap();

    // SessionManager uses wall-clock seconds rather than Tokio's paused clock.
    std::thread::sleep(Duration::from_millis(1100));
    assert!(
        sessions
            .drain_expired()
            .unwrap()
            .contains(&SessionTokenDigest::from_token(&session.token)),
        "completed worker must release its session hold"
    );
}

#[tokio::test]
async fn backend_lifecycle_success_downloads_the_artifact() {
    // Locks the create -> poll -> download happy path and internal backend-ID retention.
    let port = Arc::new(LifecycleReportPort::new([BackendReportExportState::Ready]));
    let service = service(Arc::clone(&port));
    let session = service.session_manager().create("admin").unwrap();
    let job = start_job(&service, &session.token).await;

    let terminal = wait_for_terminal(&service, &session.token, &job.id).await;

    assert_eq!(terminal.status, JobStatus::Succeeded);
    assert_eq!(
        service.backend_export_id_for_tests(&job.id).as_deref(),
        Some(EXPORT_ID)
    );
    assert_eq!(
        service
            .download_job_result(&session.token, &job.id)
            .await
            .unwrap()
            .bytes,
        b"ok"
    );
    assert_eq!(
        port.state.lock().unwrap().calls,
        ["create", "poll", "download"]
    );
}

#[tokio::test]
async fn backend_lifecycle_polls_pending_and_running_until_ready() {
    // Proves non-terminal upstream states are polled rather than downloaded early.
    let port = Arc::new(LifecycleReportPort::new([
        BackendReportExportState::Pending,
        BackendReportExportState::Running,
        BackendReportExportState::Ready,
    ]));
    let service = service(Arc::clone(&port));
    let session = service.session_manager().create("admin").unwrap();
    let job = start_job(&service, &session.token).await;

    assert_eq!(
        wait_for_terminal(&service, &session.token, &job.id)
            .await
            .status,
        JobStatus::Succeeded
    );
    assert_eq!(
        port.state
            .lock()
            .unwrap()
            .calls
            .iter()
            .filter(|call| **call == "poll")
            .count(),
        3
    );
}

#[tokio::test]
async fn backend_create_failure_fails_without_cleanup_for_an_unknown_id() {
    // A create validation error has no safe backend identifier to cancel.
    let port = Arc::new(LifecycleReportPort::new([]));
    port.state.lock().unwrap().create_error = true;
    let service = service(Arc::clone(&port));
    let session = service.session_manager().create("admin").unwrap();
    let job = start_job(&service, &session.token).await;

    let terminal = wait_for_terminal(&service, &session.token, &job.id).await;

    assert_eq!(terminal.status, JobStatus::Failed);
    let error = terminal.error.unwrap();
    assert_eq!(error.code, "bad_request");
    assert_eq!(
        error.detail.as_deref(),
        Some("The backend rejected the report export request.")
    );
    assert!(!serde_json::to_string(&error)
        .unwrap()
        .contains("invalid export request"));
    assert_eq!(port.state.lock().unwrap().cancel_calls, 0);
}

#[tokio::test]
async fn backend_poll_failure_triggers_cleanup_and_preserves_the_poll_error() {
    // A poll failure is reconciled by checking state before cancelling an
    // export that is still active, while the original failure remains primary.
    let port = Arc::new(LifecycleReportPort::new([]));
    port.state
        .lock()
        .unwrap()
        .poll_responses
        .push_back(Err(GatewayError::BackendUnavailable(
            "private poll failure".to_string(),
        )));
    let service = service(Arc::clone(&port));
    let session = service.session_manager().create("admin").unwrap();
    let job = start_job(&service, &session.token).await;

    let terminal = wait_for_terminal(&service, &session.token, &job.id).await;

    assert_eq!(terminal.status, JobStatus::Failed);
    let error = terminal.error.unwrap();
    assert_eq!(error.code, "backend_unavailable");
    assert_eq!(
        error.detail.as_deref(),
        Some("The backend service is unavailable.")
    );
    let public_error = serde_json::to_string(&error).unwrap();
    assert!(!public_error.contains("private poll failure"));
    assert!(!public_error.contains(EXPORT_ID));
    assert_eq!(port.state.lock().unwrap().cancel_calls, 1);
}

#[tokio::test]
async fn backend_download_failure_leaves_the_ready_export_to_retention() {
    // A failed normal download does not justify cancelling or downloading the
    // already-terminal export again; gvmd retention owns terminal cleanup.
    let port = Arc::new(LifecycleReportPort::new([BackendReportExportState::Ready]));
    port.state.lock().unwrap().download_error = true;
    let service = service(Arc::clone(&port));
    let session = service.session_manager().create("admin").unwrap();
    let job = start_job(&service, &session.token).await;

    let terminal = wait_for_terminal(&service, &session.token, &job.id).await;

    assert_eq!(terminal.status, JobStatus::Failed);
    let error = terminal.error.unwrap();
    assert_eq!(error.code, "backend_unavailable");
    assert_eq!(
        error.detail.as_deref(),
        Some("The backend service is unavailable.")
    );
    assert!(!serde_json::to_string(&error)
        .unwrap()
        .contains("download failed"));
    let state = port.state.lock().unwrap();
    assert_eq!(state.cancel_calls, 0);
    assert_eq!(state.calls, ["create", "poll", "download", "poll"]);
}

#[tokio::test]
async fn cancellation_before_backend_id_registration_cleans_up_after_create_returns() {
    // Forces DELETE to win while create is in flight, before the backend ID is known.
    let gate = Arc::new(Semaphore::new(0));
    let port = Arc::new(LifecycleReportPort::new([]).with_create_gate(Arc::clone(&gate)));
    let service = service(Arc::clone(&port));
    let session = service.session_manager().create("admin").unwrap();
    let job = start_job(&service, &session.token).await;
    wait_for_call(&port.state, "create").await;

    service.cancel_job(&session.token, &job.id).await.unwrap();
    assert!(service.backend_export_id_for_tests(&job.id).is_none());
    gate.add_permits(1);

    assert_eq!(
        wait_for_terminal(&service, &session.token, &job.id)
            .await
            .status,
        JobStatus::Cancelled
    );
    assert_eq!(port.state.lock().unwrap().cancel_calls, 1);
}

#[tokio::test]
async fn cancellation_after_backend_id_registration_wakes_polling_and_cleans_up() {
    // A known pending export is cancelled by the worker without aborting that worker.
    let port = Arc::new(LifecycleReportPort::new([
        BackendReportExportState::Pending,
    ]));
    let service = service(Arc::clone(&port));
    let session = service.session_manager().create("admin").unwrap();
    let job = start_job(&service, &session.token).await;
    wait_for_call(&port.state, "poll").await;

    service.cancel_job(&session.token, &job.id).await.unwrap();

    assert_eq!(
        wait_for_terminal(&service, &session.token, &job.id)
            .await
            .status,
        JobStatus::Cancelled
    );
    assert_eq!(port.state.lock().unwrap().cancel_calls, 1);
}

#[tokio::test]
async fn ready_during_cancellation_is_left_to_backend_retention() {
    // Locks the completion/cancellation race: once reconciliation observes
    // Ready it must neither cancel nor download solely for cleanup.
    let port = Arc::new(LifecycleReportPort::new([
        BackendReportExportState::Pending,
        BackendReportExportState::Ready,
    ]));
    let service = service(Arc::clone(&port));
    let session = service.session_manager().create("admin").unwrap();
    let job = start_job(&service, &session.token).await;
    wait_for_call(&port.state, "poll").await;

    service.cancel_job(&session.token, &job.id).await.unwrap();

    assert_eq!(
        wait_for_terminal(&service, &session.token, &job.id)
            .await
            .status,
        JobStatus::Cancelled
    );
    let state = port.state.lock().unwrap();
    assert_eq!(state.cancel_calls, 0);
    assert_eq!(state.calls, ["create", "poll", "poll"]);
}

#[tokio::test]
async fn cancellation_reconciles_completion_after_backend_cancel_failure() {
    // The backend can complete between the active-state check and cancellation.
    // A rejected cancel stays best-effort, and the following Ready state is
    // left to retention without a cleanup download.
    let port = Arc::new(LifecycleReportPort::new([
        BackendReportExportState::Pending,
        BackendReportExportState::Running,
        BackendReportExportState::Ready,
    ]));
    port.state.lock().unwrap().cancel_error = Some(GatewayError::BackendUnavailable(
        "cleanup cancel failed".to_string(),
    ));
    let service = service(Arc::clone(&port));
    let session = service.session_manager().create("admin").unwrap();
    let job = start_job(&service, &session.token).await;
    wait_for_call(&port.state, "poll").await;

    service.cancel_job(&session.token, &job.id).await.unwrap();

    assert_eq!(
        wait_for_terminal(&service, &session.token, &job.id)
            .await
            .status,
        JobStatus::Cancelled
    );
    let state = port.state.lock().unwrap();
    assert_eq!(state.cancel_calls, 1);
    assert_eq!(state.calls, ["create", "poll", "poll", "cancel", "poll"]);
}

#[tokio::test]
async fn running_jobs_are_not_purged_even_with_zero_terminal_retention() {
    // Retention starts only after a terminal commit; an in-flight worker must
    // remain addressable so cancellation and session teardown can find it.
    let gate = Arc::new(Semaphore::new(0));
    let port = Arc::new(LifecycleReportPort::new([]).with_create_gate(Arc::clone(&gate)));
    let service = service(Arc::clone(&port));
    service.set_job_policy_for_tests(10, 0);
    let session = service.session_manager().create("admin").unwrap();
    let job = start_job(&service, &session.token).await;
    wait_for_call(&port.state, "create").await;

    service.job_reaper().sweep_once_for_test().await;

    assert_eq!(service.retained_job_count_for_tests(), 1);
    assert_eq!(
        service
            .get_job(&session.token, &job.id)
            .await
            .unwrap()
            .status,
        JobStatus::Running
    );

    service.set_job_policy_for_tests(10, 900);
    service.cancel_job(&session.token, &job.id).await.unwrap();
    gate.add_permits(1);
    assert_eq!(
        wait_for_terminal(&service, &session.token, &job.id)
            .await
            .status,
        JobStatus::Cancelled
    );
}

#[tokio::test]
async fn completion_and_cancellation_race_commits_only_cancelled() {
    // Cancellation during download wins the single terminal commit and discards bytes.
    let gate = Arc::new(Semaphore::new(0));
    let port = Arc::new(
        LifecycleReportPort::new([BackendReportExportState::Ready])
            .with_download_gate(Arc::clone(&gate)),
    );
    let service = service(Arc::clone(&port));
    let session = service.session_manager().create("admin").unwrap();
    let job = start_job(&service, &session.token).await;
    wait_for_call(&port.state, "download").await;

    service.cancel_job(&session.token, &job.id).await.unwrap();
    gate.add_permits(1);

    assert_eq!(
        wait_for_terminal(&service, &session.token, &job.id)
            .await
            .status,
        JobStatus::Cancelled
    );
    assert!(matches!(
        service.download_job_result(&session.token, &job.id).await,
        Err(GatewayError::Conflict(_))
    ));
}

#[tokio::test]
async fn session_deletion_waits_for_backend_cancellation_before_disconnect() {
    // Session teardown must not remove the connection while its export cleanup is pending.
    let cancel_gate = Arc::new(Semaphore::new(0));
    let port = Arc::new(
        LifecycleReportPort::new([BackendReportExportState::Pending])
            .with_cancel_gate(Arc::clone(&cancel_gate)),
    );
    let auth = Arc::new(MockAuthPort::default());
    let disconnected = Arc::clone(&auth.disconnected);
    let mut ports = test_ports();
    ports.reports = port.clone();
    ports.auth = auth;
    let service = GatewayService::new(ports, Arc::new(SessionManager::default()));
    service.set_report_export_policy_for_tests(Duration::from_millis(1), Duration::from_secs(1));
    let session = service.session_manager().create("admin").unwrap();
    let job = start_job(&service, &session.token).await;
    wait_for_call(&port.state, "poll").await;

    let deletion_service = service.clone();
    let deleted_token = session.token.clone();
    let deletion =
        tokio::spawn(async move { deletion_service.delete_session(&deleted_token).await });
    wait_for_call(&port.state, "cancel").await;
    assert!(disconnected.lock().unwrap().is_empty());
    assert!(!deletion.is_finished());

    cancel_gate.add_permits(1);
    deletion.await.unwrap().unwrap();
    assert_eq!(disconnected.lock().unwrap().len(), 1);
    let replacement = service.session_manager().create("admin").unwrap();
    let terminal = service.get_job(&replacement.token, &job.id).await.unwrap();

    assert_eq!(terminal.status, JobStatus::Cancelled);
    assert_eq!(port.state.lock().unwrap().cancel_calls, 1);
}

// Observe the registry synchronously as invalidation starts, so this test
// catches the ordering bug without depending on which Tokio task runs first.
struct JobAtInvalidation {
    service: GatewayService,
    job_id: String,
    status: Arc<Mutex<Option<JobStatus>>>,
}

impl<S: Subscriber + for<'a> LookupSpan<'a>> Layer<S> for JobAtInvalidation {
    fn on_enter(&self, id: &Id, context: Context<'_, S>) {
        if context.span(id).unwrap().metadata().name() == "session.invalidate" {
            let job = self.service.job_snapshot("admin", &self.job_id).unwrap();
            *self.status.lock().unwrap() = Some(job.status);
        }
    }
}

#[tokio::test]
async fn disconnecting_worker_commits_failure_before_transport_teardown() {
    let _tracing = lock_tracing().await;
    let sibling_gate = Arc::new(Semaphore::new(0));
    let port = Arc::new(LifecycleReportPort::new([]).with_create_gate(Arc::clone(&sibling_gate)));
    port.state.lock().unwrap().result_error = Some(GatewayError::SessionInvalidated(
        "private disconnect".to_string(),
    ));
    let auth = Arc::new(MockAuthPort::default());
    let disconnected = Arc::clone(&auth.disconnected);
    let mut ports = test_ports();
    ports.reports = port.clone();
    ports.auth = auth;
    let service = GatewayService::new(ports, Arc::new(SessionManager::default()));
    let session = service.session_manager().create("admin").unwrap();
    let sibling = start_job(&service, &session.token).await;
    wait_for_call(&port.state, "create").await;

    // Run the reporting worker with a scoped tracing subscriber and let real
    // session teardown without cancelling the sibling, which is held at the create call.
    let job_id = "reporting-job";
    let digest = SessionTokenDigest::from_token(&session.token);
    let request = CreateReportExportRequest::Json(JsonReportExportRequest {
        filter: None,
        filter_id: None,
    });
    let state_changed = Arc::new(Notify::new());
    service
        .insert_job(
            session.user,
            digest,
            report_export_job(job_id, REPORT_ID, &request),
            Arc::clone(&state_changed),
        )
        .unwrap();
    let status_at_invalidation = Arc::new(Mutex::new(None));
    let subscriber = tracing_subscriber::registry().with(JobAtInvalidation {
        service: service.clone(),
        job_id: job_id.to_string(),
        status: Arc::clone(&status_at_invalidation),
    });
    let completion = JobWorkerCompletion {
        service: service.clone(),
        job_id: job_id.to_string(),
    };
    service
        .run_report_export_job(
            job_id.to_string(),
            session.token.clone(),
            service.sessions.hold(&session.token).unwrap(),
            REPORT_ID.to_string(),
            request,
            state_changed,
        )
        .with_subscriber(subscriber)
        .await;
    drop(completion);

    assert_eq!(
        *status_at_invalidation.lock().unwrap(),
        Some(JobStatus::Failed)
    );
    assert!(matches!(
        service.get_session(&session.token),
        Err(GatewayError::NotFound(_))
    ));
    assert!(disconnected.lock().unwrap().is_empty());
    let replacement = service.session_manager().create("admin").unwrap();
    let terminal = service.get_job(&replacement.token, job_id).await.unwrap();
    assert_eq!(terminal.status, JobStatus::Failed);
    assert_eq!(terminal.error.unwrap().code, "session_invalidated");

    tokio::time::timeout(Duration::from_secs(2), async {
        while disconnected.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("transport teardown must not wait on another job");
    assert_eq!(disconnected.lock().unwrap().as_slice(), &[digest]);
    assert_eq!(
        service
            .get_job(&replacement.token, &sibling.id)
            .await
            .unwrap()
            .status,
        JobStatus::Running
    );
    sibling_gate.add_permits(1);
}

/// Once deletion has invalidated the token, dropping its caller must not
/// interrupt worker reconciliation or prevent the eventual disconnect.
#[tokio::test]
async fn session_deletion_survives_caller_cancellation() {
    let gate = Arc::new(Semaphore::new(0));
    let port = Arc::new(
        LifecycleReportPort::new([BackendReportExportState::Pending])
            .with_cancel_gate(Arc::clone(&gate)),
    );
    let auth = Arc::new(MockAuthPort::default());
    let disconnected = Arc::clone(&auth.disconnected);
    let mut ports = test_ports();
    ports.reports = port.clone();
    ports.auth = auth;
    let service = GatewayService::new(ports, Arc::new(SessionManager::default()));
    service.set_report_export_policy_for_tests(Duration::from_millis(1), Duration::from_secs(5));
    let session = service.session_manager().create("admin").unwrap();
    let job = start_job(&service, &session.token).await;
    wait_for_call(&port.state, "poll").await;

    let deletion_service = service.clone();
    let token = session.token.clone();
    let deletion = tokio::spawn(async move { deletion_service.delete_session(&token).await });
    wait_for_call(&port.state, "cancel").await;
    assert!(matches!(
        service.get_session(&session.token),
        Err(GatewayError::NotFound(_))
    ));
    deletion.abort();
    assert!(deletion.await.unwrap_err().is_cancelled());
    assert!(disconnected.lock().unwrap().is_empty());

    gate.add_permits(1);
    let digest = SessionTokenDigest::from_token(&session.token);
    tokio::time::timeout(Duration::from_secs(1), async {
        while disconnected.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("teardown must disconnect after the worker finishes");
    assert_eq!(disconnected.lock().unwrap().as_slice(), &[digest]);
    let replacement = service.session_manager().create("admin").unwrap();
    assert_eq!(
        service
            .get_job(&replacement.token, &job.id)
            .await
            .unwrap()
            .status,
        JobStatus::Cancelled
    );
}

/// A registry error prevents worker reconciliation but must not prevent
/// disconnecting the already-invalidated session.
#[tokio::test]
async fn session_deletion_disconnects_even_if_worker_registry_fails() {
    let auth = Arc::new(MockAuthPort::default());
    let disconnected = Arc::clone(&auth.disconnected);
    let mut ports = test_ports();
    ports.auth = auth;
    let service = GatewayService::new(ports, Arc::new(SessionManager::default()));
    let session = service.session_manager().create("admin").unwrap();
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = service.jobs.state.lock().unwrap();
        panic!("poison job registry for test");
    }));

    assert!(matches!(
        service.delete_session(&session.token).await,
        Err(GatewayError::Internal(_))
    ));
    assert_eq!(
        disconnected.lock().unwrap().as_slice(),
        &[SessionTokenDigest::from_token(&session.token)]
    );
}

#[tokio::test]
async fn reconciliation_preserves_the_primary_error_when_export_became_ready() {
    // A poll failure can race with completion. Reconciliation leaves the Ready
    // export to retention and preserves the redacted primary failure.
    let port = Arc::new(LifecycleReportPort::new([BackendReportExportState::Ready]));
    port.state
        .lock()
        .unwrap()
        .poll_responses
        .push_back(Err(GatewayError::GatewayTimeout(
            "private primary poll timeout".to_string(),
        )));
    let service = service(Arc::clone(&port));
    let session = service.session_manager().create("admin").unwrap();
    let job = start_job(&service, &session.token).await;

    let terminal = wait_for_terminal(&service, &session.token, &job.id).await;

    assert_eq!(terminal.status, JobStatus::Failed);
    let error = terminal.error.unwrap();
    assert_eq!(error.code, "gateway_timeout");
    assert_eq!(
        error.detail.as_deref(),
        Some("The report export did not complete before the gateway timeout.")
    );
    let public_error = serde_json::to_string(&error).unwrap();
    assert!(!public_error.contains("private primary poll timeout"));
    let state = port.state.lock().unwrap();
    assert_eq!(state.cancel_calls, 0);
    assert_eq!(state.calls, ["create", "poll", "poll"]);
}

#[tokio::test]
async fn reconciliation_poll_disconnect_invalidates_session_without_overwriting_cancellation() {
    // Cancel a job parked in download so only the reconciliation poll can see
    // the scripted disconnect. The cancelled job remains visible to its owner.
    let port =
        Arc::new(LifecycleReportPort::new([]).with_download_gate(Arc::new(Semaphore::new(0))));
    port.state.lock().unwrap().poll_responses.extend([
        Ok(BackendReportExportState::Ready),
        Err(GatewayError::SessionInvalidated(
            "private disconnect".into(),
        )),
    ]);
    let service = service(Arc::clone(&port));
    let session = service.session_manager().create("admin").unwrap();
    let job = start_job(&service, &session.token).await;
    wait_for_call(&port.state, "download").await;

    service.cancel_job(&session.token, &job.id).await.unwrap();
    tokio::time::timeout(
        Duration::from_secs(2),
        service.wait_for_job_worker_for_tests(&job.id),
    )
    .await
    .expect("cancelled worker must finish reconciliation")
    .unwrap();

    assert!(matches!(
        service.get_session(&session.token),
        Err(GatewayError::NotFound(_))
    ));
    let replacement = service.session_manager().create("admin").unwrap();
    let terminal = service.get_job(&replacement.token, &job.id).await.unwrap();
    assert_eq!(terminal.status, JobStatus::Cancelled);
    assert!(terminal.error.is_none());
    assert_eq!(
        port.state.lock().unwrap().calls,
        ["create", "poll", "download", "poll"]
    );
}

#[tokio::test]
async fn reconciliation_cancel_and_followup_disconnects_preserve_the_primary_failure() {
    // Test both later disconnect sites. In the first case, no command should
    // follow the terminal disconnect returned by cancellation itself.
    for disconnect_on_cancel in [true, false] {
        let disconnect = GatewayError::SessionInvalidated("private disconnect".into());
        let port = Arc::new(LifecycleReportPort::new([]));
        {
            let mut state = port.state.lock().unwrap();
            state.poll_responses.extend([
                Err(GatewayError::GatewayTimeout(
                    "private primary timeout".into(),
                )),
                Ok(BackendReportExportState::Running),
            ]);
            if disconnect_on_cancel {
                state.cancel_error = Some(disconnect);
            } else {
                state.poll_responses.push_back(Err(disconnect));
            }
        }
        let service = service(Arc::clone(&port));
        let session = service.session_manager().create("admin").unwrap();
        let job = start_job(&service, &session.token).await;
        tokio::time::timeout(
            Duration::from_secs(2),
            service.wait_for_job_worker_for_tests(&job.id),
        )
        .await
        .expect("worker must finish after reconciliation disconnect")
        .unwrap();

        assert!(matches!(
            service.get_session(&session.token),
            Err(GatewayError::NotFound(_))
        ));
        let replacement = service.session_manager().create("admin").unwrap();
        let terminal = service.get_job(&replacement.token, &job.id).await.unwrap();
        assert_eq!(terminal.status, JobStatus::Failed);
        assert_eq!(terminal.error.unwrap().code, "gateway_timeout");
        let expected = if disconnect_on_cancel {
            &["create", "poll", "poll", "cancel"][..]
        } else {
            &["create", "poll", "poll", "cancel", "poll"][..]
        };
        assert_eq!(port.state.lock().unwrap().calls, expected);
    }
}

#[tokio::test]
async fn never_resolving_create_is_bounded_by_the_lifecycle_deadline() {
    // The lifecycle deadline is established before create, so a backend that
    // never returns an export ID still produces a terminal timeout job.
    let gate = Arc::new(Semaphore::new(0));
    let port = Arc::new(LifecycleReportPort::new([]).with_create_gate(gate));
    let service = service(Arc::clone(&port));
    service.set_report_export_policy_for_tests(Duration::from_millis(1), Duration::from_millis(20));
    let session = service.session_manager().create("admin").unwrap();
    let job = start_job(&service, &session.token).await;

    let terminal = tokio::time::timeout(
        Duration::from_millis(250),
        wait_for_terminal(&service, &session.token, &job.id),
    )
    .await
    .expect("a stalled create must respect the lifecycle timeout");

    assert_eq!(terminal.status, JobStatus::Failed);
    assert_eq!(terminal.error.unwrap().code, "gateway_timeout");
    assert_eq!(port.state.lock().unwrap().calls, ["create"]);
}

#[tokio::test]
async fn never_resolving_poll_and_reconciliation_are_bounded() {
    // Both the primary poll and the follow-up reconciliation poll use explicit
    // deadlines, so neither can strand the worker after create succeeds.
    let gate = Arc::new(Semaphore::new(0));
    let port = Arc::new(LifecycleReportPort::new([]).with_poll_gate(gate));
    let service = service(Arc::clone(&port));
    service.set_report_export_policy_for_tests(Duration::from_millis(1), Duration::from_millis(20));
    let session = service.session_manager().create("admin").unwrap();
    let job = start_job(&service, &session.token).await;

    let terminal = tokio::time::timeout(
        Duration::from_millis(250),
        wait_for_terminal(&service, &session.token, &job.id),
    )
    .await
    .expect("stalled lifecycle polls must respect their deadlines");

    assert_eq!(terminal.status, JobStatus::Failed);
    assert_eq!(terminal.error.unwrap().code, "gateway_timeout");
    assert_eq!(port.state.lock().unwrap().calls, ["create", "poll", "poll"]);
}

#[tokio::test]
async fn never_resolving_download_is_bounded_without_terminal_cleanup() {
    // A stalled normal download times out, after which reconciliation observes
    // Ready and performs neither a cleanup download nor cancellation.
    let gate = Arc::new(Semaphore::new(0));
    let port = Arc::new(
        LifecycleReportPort::new([BackendReportExportState::Ready]).with_download_gate(gate),
    );
    let service = service(Arc::clone(&port));
    service.set_report_export_policy_for_tests(Duration::from_millis(1), Duration::from_millis(20));
    let session = service.session_manager().create("admin").unwrap();
    let job = start_job(&service, &session.token).await;

    let terminal = tokio::time::timeout(
        Duration::from_millis(250),
        wait_for_terminal(&service, &session.token, &job.id),
    )
    .await
    .expect("a stalled download must respect the lifecycle timeout");

    assert_eq!(terminal.status, JobStatus::Failed);
    assert_eq!(terminal.error.unwrap().code, "gateway_timeout");
    let state = port.state.lock().unwrap();
    assert_eq!(state.cancel_calls, 0);
    assert_eq!(state.calls, ["create", "poll", "download", "poll"]);
}

#[tokio::test]
async fn stalled_backend_cancel_does_not_block_session_teardown() {
    // Reconciliation gives a never-resolving cancel call a short explicit
    // deadline, after which session teardown can disconnect safely.
    let gate = Arc::new(Semaphore::new(0));
    let port = Arc::new(
        LifecycleReportPort::new([BackendReportExportState::Pending]).with_cancel_gate(gate),
    );
    let auth = Arc::new(MockAuthPort::default());
    let disconnected = Arc::clone(&auth.disconnected);
    let mut ports = test_ports();
    ports.reports = port.clone();
    ports.auth = auth;
    let service = GatewayService::new(ports, Arc::new(SessionManager::default()));
    service.set_report_export_policy_for_tests(Duration::from_millis(1), Duration::from_millis(20));
    let session = service.session_manager().create("admin").unwrap();
    let job = start_job(&service, &session.token).await;
    wait_for_call(&port.state, "poll").await;

    tokio::time::timeout(
        Duration::from_millis(250),
        service.delete_session(&session.token),
    )
    .await
    .expect("a stalled backend cancel must not hang session teardown")
    .unwrap();

    assert_eq!(disconnected.lock().unwrap().len(), 1);
    let replacement = service.session_manager().create("admin").unwrap();
    assert_eq!(
        service
            .get_job(&replacement.token, &job.id)
            .await
            .unwrap()
            .status,
        JobStatus::Cancelled
    );
    assert_eq!(port.state.lock().unwrap().cancel_calls, 1);
}

#[tokio::test]
async fn concurrent_request_transport_loss_does_not_cancel_reporting_worker() {
    // A second request observes the disconnect while the reporting worker
    // still owns its pending poll. Its eventual failure must remain visible.
    let gate = Arc::new(Semaphore::new(0));
    let port = Arc::new(LifecycleReportPort::new([]).with_poll_gate(gate.clone()));
    port.state
        .lock()
        .unwrap()
        .poll_responses
        .push_back(Err(GatewayError::SessionInvalidated(
            "test transport loss".into(),
        )));
    let mut ports = test_ports();
    ports.reports = port.clone();
    let service = GatewayService::new(ports, Arc::new(SessionManager::default()));
    let session = service.session_manager().create("admin").unwrap();
    let job = start_job(&service, &session.token).await;
    wait_for_call(&port.state, "poll").await;

    let result: Result<(), GatewayError> = service
        .execute_with_resource(
            "test.concurrent_request",
            &session.token,
            "test",
            "report",
            None,
            |_| async {
                Err(GatewayError::SessionInvalidated(
                    "concurrent disconnect".into(),
                ))
            },
        )
        .await;
    assert!(matches!(result, Err(GatewayError::SessionInvalidated(_))));
    assert!(service.sessions.get(&session.token).unwrap().is_none());
    assert_eq!(
        service.job_snapshot("admin", &job.id).unwrap().status,
        JobStatus::Running
    );

    // Reconciliation can also observe the already lost transport.
    port.state
        .lock()
        .unwrap()
        .poll_responses
        .push_back(Err(GatewayError::SessionInvalidated(
            "test reconciliation disconnect".into(),
        )));
    gate.add_permits(2);
    let replacement = service.session_manager().create("admin").unwrap();
    let terminal = wait_for_terminal(&service, &replacement.token, &job.id).await;
    assert_eq!(terminal.status, JobStatus::Failed);
    assert_eq!(terminal.error.unwrap().code, "session_invalidated");
}
