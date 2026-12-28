// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Greenbone AG

use std::{
    future::{pending, poll_fn, Future},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    task::Poll,
};

use async_trait::async_trait;
use gvm_gateway_domain::{
    BackendTokenPair, BackendTokenPort, BackendTokenRefreshOptions, GatewayError,
};

use super::BackendTokenService;

#[derive(Clone, Copy)]
enum Outcome {
    Success,
    Error,
    Pending,
}

/// This fake implements only the token port: no session or job dependencies.
struct FakeBackend {
    outcome: Outcome,
    calls: [AtomicUsize; 4],
    dropped: AtomicUsize,
}

struct InFlight<'a>(&'a AtomicUsize);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

impl FakeBackend {
    fn new(outcome: Outcome) -> Arc<Self> {
        Arc::new(Self {
            outcome,
            calls: std::array::from_fn(|_| AtomicUsize::new(0)),
            dropped: AtomicUsize::new(0),
        })
    }

    async fn execute(&self, operation: usize) -> Result<(), GatewayError> {
        self.calls[operation].fetch_add(1, Ordering::SeqCst);
        let _in_flight = InFlight(&self.dropped);
        match self.outcome {
            Outcome::Success => Ok(()),
            Outcome::Error => Err(GatewayError::BackendUnavailable("backend failure".into())),
            Outcome::Pending => pending().await,
        }
    }

    fn assert_called_once_each(&self) {
        for calls in &self.calls {
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        }
        assert_eq!(self.dropped.load(Ordering::SeqCst), 4);
    }
}

fn input_pair() -> BackendTokenPair {
    BackendTokenPair::new(" old-access ", " old-refresh ", -1).unwrap()
}

fn assert_input_pair(pair: &BackendTokenPair) {
    assert_eq!(pair.access_token(), " old-access ");
    assert_eq!(pair.refresh_token(), " old-refresh ");
    assert_eq!(pair.refresh_expires_at(), -1);
}

fn replacement() -> Result<BackendTokenPair, GatewayError> {
    BackendTokenPair::new("new-access", "new-refresh", 456)
}

fn assert_replacement(pair: BackendTokenPair) {
    assert_eq!(
        pair.into_parts(),
        ("new-access".into(), "new-refresh".into(), 456)
    );
}

#[async_trait]
impl BackendTokenPort for FakeBackend {
    async fn issue_backend_tokens(
        &self,
        username: &str,
        password: &str,
    ) -> Result<BackendTokenPair, GatewayError> {
        assert_eq!(username, " username ");
        assert_eq!(password, " password ");
        self.execute(0).await?;
        replacement()
    }

    async fn authenticate_backend_token(&self, token: &str) -> Result<String, GatewayError> {
        assert_eq!(token, " access ");
        self.execute(1).await?;
        Ok("22.7".into())
    }

    async fn refresh_backend_tokens(
        &self,
        pair: BackendTokenPair,
    ) -> Result<BackendTokenPair, GatewayError> {
        assert_input_pair(&pair);
        let result = self.execute(2).await;
        drop(pair);
        result?;
        replacement()
    }

    async fn revoke_backend_tokens(&self, pair: BackendTokenPair) -> Result<(), GatewayError> {
        assert_input_pair(&pair);
        let result = self.execute(3).await;
        drop(pair);
        result
    }
}

/// Each method forwards exact inputs once and returns the backend output unchanged.
#[tokio::test]
async fn delegates_all_operations_without_session_or_job_registration() {
    let backend = FakeBackend::new(Outcome::Success);
    let service = BackendTokenService::new(backend.clone());
    assert_replacement(
        service
            .issue_backend_tokens(" username ", " password ")
            .await
            .unwrap(),
    );
    assert_eq!(
        service
            .authenticate_backend_token(" access ")
            .await
            .unwrap(),
        "22.7"
    );
    assert_replacement(service.refresh_backend_tokens(input_pair()).await.unwrap());
    service.revoke_backend_tokens(input_pair()).await.unwrap();
    backend.assert_called_once_each();
}

/// Failures propagate exactly, without retrying potentially committed effects.
#[tokio::test]
async fn propagates_errors_once_without_returning_consumed_pairs() {
    let backend = FakeBackend::new(Outcome::Error);
    let service = BackendTokenService::new(backend.clone());
    let errors = [
        service
            .issue_backend_tokens(" username ", " password ")
            .await
            .unwrap_err(),
        service
            .authenticate_backend_token(" access ")
            .await
            .unwrap_err(),
        service
            .refresh_backend_tokens(input_pair())
            .await
            .unwrap_err(),
        service
            .revoke_backend_tokens(input_pair())
            .await
            .unwrap_err(),
    ];
    for error in errors {
        assert_eq!(
            error,
            GatewayError::BackendUnavailable("backend failure".into())
        );
    }
    backend.assert_called_once_each();
}

async fn cancel_after_first_poll(future: impl Future) {
    let mut future = Box::pin(future);
    poll_fn(|context| {
        assert!(future.as_mut().poll(context).is_pending());
        Poll::Ready(())
    })
    .await;
    drop(future);
}

/// Dropping an in-flight call drops the delegated future, with no background
/// retry/recovery. The owned refresh/revoke pair is not returned on cancellation.
#[tokio::test]
async fn cancellation_drops_each_delegated_operation_without_retry() {
    let backend = FakeBackend::new(Outcome::Pending);
    let service = BackendTokenService::new(backend.clone());
    cancel_after_first_poll(service.issue_backend_tokens(" username ", " password ")).await;
    cancel_after_first_poll(service.authenticate_backend_token(" access ")).await;
    cancel_after_first_poll(service.refresh_backend_tokens(input_pair())).await;
    cancel_after_first_poll(service.revoke_backend_tokens(input_pair())).await;
    backend.assert_called_once_each();
}

/// Async calls are lazy: cancelling before polling cannot dispatch an operation.
#[tokio::test]
async fn cancellation_before_poll_does_not_dispatch() {
    let backend = FakeBackend::new(Outcome::Pending);
    let service = BackendTokenService::new(backend.clone());
    drop(service.issue_backend_tokens(" username ", " password "));
    drop(service.authenticate_backend_token(" access "));
    drop(service.refresh_backend_tokens(input_pair()));
    drop(service.revoke_backend_tokens(input_pair()));
    for calls in &backend.calls {
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
    assert_eq!(backend.dropped.load(Ordering::SeqCst), 0);
}

/// A legacy port must preserve omission but reject explicit choices before any
/// backend side effect rather than accidentally extending a session deadline.
#[tokio::test]
async fn legacy_port_defaults_to_omission_and_rejects_explicit_renewal() {
    let backend = FakeBackend::new(Outcome::Success);
    let service = BackendTokenService::new(backend.clone());
    assert_replacement(
        service
            .refresh_backend_tokens_with_options(
                input_pair(),
                BackendTokenRefreshOptions::default(),
            )
            .await
            .unwrap(),
    );
    for renew in [false, true] {
        assert!(matches!(
            service
                .refresh_backend_tokens_with_options(
                    input_pair(),
                    BackendTokenRefreshOptions { renew: Some(renew) }
                )
                .await,
            Err(GatewayError::NotImplemented(_))
        ));
    }
    assert_eq!(backend.calls[2].load(Ordering::SeqCst), 1);
}

struct RenewalBackend {
    inner: Arc<FakeBackend>,
    expected: Option<bool>,
}

#[async_trait]
impl BackendTokenPort for RenewalBackend {
    async fn issue_backend_tokens(
        &self,
        user: &str,
        password: &str,
    ) -> Result<BackendTokenPair, GatewayError> {
        self.inner.issue_backend_tokens(user, password).await
    }
    async fn authenticate_backend_token(&self, token: &str) -> Result<String, GatewayError> {
        self.inner.authenticate_backend_token(token).await
    }
    async fn refresh_backend_tokens(
        &self,
        pair: BackendTokenPair,
    ) -> Result<BackendTokenPair, GatewayError> {
        self.inner.refresh_backend_tokens(pair).await
    }
    async fn refresh_backend_tokens_with_options(
        &self,
        pair: BackendTokenPair,
        options: BackendTokenRefreshOptions,
    ) -> Result<BackendTokenPair, GatewayError> {
        assert_eq!(options.renew, self.expected);
        self.inner.refresh_backend_tokens(pair).await
    }
    async fn revoke_backend_tokens(&self, pair: BackendTokenPair) -> Result<(), GatewayError> {
        self.inner.revoke_backend_tokens(pair).await
    }
}

/// All choices survive application delegation; complete replacement (including
/// the backend expiration), errors and cancellation retain the ownership contract.
#[tokio::test]
async fn renewal_options_delegate_once_without_retry_or_expiration_recalculation() {
    for renew in [None, Some(false), Some(true)] {
        for outcome in [Outcome::Success, Outcome::Error, Outcome::Pending] {
            let inner = FakeBackend::new(outcome);
            let service = BackendTokenService::new(Arc::new(RenewalBackend {
                inner: inner.clone(),
                expected: renew,
            }));
            let future = service.refresh_backend_tokens_with_options(
                input_pair(),
                BackendTokenRefreshOptions { renew },
            );
            match outcome {
                Outcome::Success => assert_replacement(future.await.unwrap()),
                Outcome::Error => assert_eq!(
                    future.await.unwrap_err(),
                    GatewayError::BackendUnavailable("backend failure".into())
                ),
                Outcome::Pending => cancel_after_first_poll(future).await,
            }
            assert_eq!(inner.calls[2].load(Ordering::SeqCst), 1);
            assert_eq!(inner.dropped.load(Ordering::SeqCst), 1);
            drop(service.refresh_backend_tokens_with_options(
                input_pair(),
                BackendTokenRefreshOptions { renew },
            ));
            assert_eq!(inner.calls[2].load(Ordering::SeqCst), 1);
        }
    }
}
