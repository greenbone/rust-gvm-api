// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Greenbone AG

//! Session lifecycle use cases and the background session reaper.

use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinHandle;
use tracing::{field, info_span, Instrument};

use gvm_gateway_domain::{
    AuthPort, GatewayError, SessionCreated, SessionInfo, SessionManager, SessionTokenDigest,
};

use crate::{
    service::{emit_audit_event, emit_audit_event_with_session_id, safe_session_id},
    GatewayService,
};

// ============================================================================
// Session lifecycle use cases
// ============================================================================

pub(crate) struct SessionTransportCheck<'a> {
    service: &'a GatewayService,
    token: &'a str,
}

impl Drop for SessionTransportCheck<'_> {
    fn drop(&mut self) {
        if self
            .service
            .auth
            .session_transport_retired(&SessionTokenDigest::from_token(self.token))
        {
            self.service.invalidate_backend_session(
                self.token,
                &GatewayError::SessionInvalidated(
                    "gvmd connection closed; authenticate again".into(),
                ),
            );
        }
    }
}

impl GatewayService {
    pub(crate) fn check_transport_on_drop<'a>(
        &'a self,
        token: &'a str,
    ) -> SessionTransportCheck<'a> {
        SessionTransportCheck {
            service: self,
            token,
        }
    }

    /// Borrow the shared session manager.
    pub fn session_manager(&self) -> Arc<SessionManager> {
        Arc::clone(&self.sessions)
    }

    /// Authenticates with the supplied credentials, creates a domain session,
    /// and establishes a backend connection bound to the new token.
    pub async fn create_session(
        &self,
        username: &str,
        password: &str,
    ) -> Result<SessionCreated, GatewayError> {
        let span = info_span!(
            "session.create",
            otel_name = "session.create",
            gvmd_username = %username,
            session_id = field::Empty,
            audit_action = "create",
            audit_resource = "session"
        );

        async move {
            let (reservation, expired_session_digests) =
                self.sessions.reserve_draining_expired(username)?;
            if !expired_session_digests.is_empty() {
                // These entries have already been drained. Finish disconnecting
                // them even if the new login is cancelled while waiting.
                let auth = Arc::clone(&self.auth);
                let username = username.to_owned();
                tokio::spawn(
                    async move {
                        disconnect_expired_sessions(
                            auth,
                            &username,
                            expired_session_digests,
                            "session.create",
                        )
                        .await;
                    }
                    .in_current_span(),
                )
                .await
                .map_err(|_| {
                    GatewayError::Internal("expired session cleanup task failed".into())
                })?;
            }
            tracing::Span::current().record(
                "session_id",
                field::display(safe_session_id(reservation.token())),
            );

            let gmp_version = match self
                .auth
                .authenticate_session(reservation.token(), username, password)
                .await
            {
                Ok(version) => version,
                Err(err) => {
                    emit_audit_event(
                        "session.create",
                        "failure",
                        username,
                        Some(reservation.token()),
                        None,
                        None,
                        Some(&err),
                    );
                    return Err(err);
                }
            };
            let session = reservation.activate()?;

            emit_audit_event(
                "session.create",
                "success",
                username,
                Some(&session.token),
                None,
                None,
                None,
            );

            Ok(SessionCreated {
                token: session.token,
                expires_in: self.sessions.idle_timeout_secs(),
                gmp_version,
            })
        }
        .instrument(span)
        .await
    }

    /// Returns detailed session information without extending the idle timer.
    pub fn get_session(&self, token: &str) -> Result<SessionInfo, GatewayError> {
        let _span = info_span!(
            "session.lookup",
            otel_name = "session.lookup",
            session_id = %safe_session_id(token),
            audit_action = "lookup",
            audit_resource = "session"
        )
        .entered();
        self.sessions.get_info(token)
    }

    /// Closes and destroys a session, disconnecting the backend connection.
    pub async fn delete_session(&self, token: &str) -> Result<(), GatewayError> {
        let span = info_span!(
            "session.teardown",
            otel_name = "session.teardown",
            session_id = %safe_session_id(token),
            audit_action = "delete",
            audit_resource = "session"
        );

        async move {
            let Some(teardown) = self.start_session_teardown(token, "session.delete", true)? else {
                let err = GatewayError::NotFound("session not found".to_string());
                emit_audit_event(
                    "session.delete",
                    "failure",
                    "unknown",
                    Some(token),
                    None,
                    None,
                    Some(&err),
                );
                return Err(err);
            };

            teardown
                .await
                .map_err(|_| GatewayError::Internal("session teardown task failed".into()))?
        }
        .instrument(span)
        .await
    }

    pub(crate) fn invalidate_backend_session(&self, token: &str, error: &GatewayError) {
        if !matches!(error, GatewayError::SessionInvalidated(_)) {
            return;
        }
        let _span = info_span!(
            "session.invalidate",
            session_id = %safe_session_id(token),
        )
        .entered();
        // Never await here: a job worker can report the transport loss and
        // must be free to finish while teardown is waiting for its completion.
        if let Err(error) = self.start_session_teardown(token, "session.invalidated", false) {
            tracing::warn!(?error, "could not invalidate backend session");
        }
    }

    fn start_session_teardown(
        &self,
        token: &str,
        event: &'static str,
        cancel_jobs: bool,
    ) -> Result<Option<JoinHandle<Result<(), GatewayError>>>, GatewayError> {
        let Some(removed) = self.sessions.remove(token)? else {
            return Ok(None);
        };
        let service = self.clone();
        let digest = SessionTokenDigest::from_token(token);

        // A dropped request may stop waiting, but it does not abort this task.
        // Removal and installing ownership happen in the same poll.
        Ok(Some(tokio::spawn(
            async move {
                // Transport loss is not user cancellation. Bounded workers
                // finish with their own error (or an explicit cancellation).
                let job_cleanup = if cancel_jobs {
                    service.cancel_jobs_for_session(&digest).await
                } else {
                    Ok(0)
                };
                match &job_cleanup {
                    Ok(0) => {}
                    Ok(count) => {
                        tracing::info!(count, event, "cancelled session-bound jobs");
                    }
                    Err(err) => {
                        emit_audit_event(
                            event,
                            "job_cancel_failed",
                            &removed.user,
                            Some(&removed.token),
                            None,
                            None,
                            Some(err),
                        );
                    }
                }

                // Even if worker cleanup fails, the removed session must not
                // leave an unreachable connection behind.
                if let Err(err) = service.auth.disconnect_session(&digest).await {
                    emit_audit_event(
                        event,
                        "backend_disconnect_failed",
                        &removed.user,
                        Some(&removed.token),
                        None,
                        None,
                        Some(&err),
                    );
                }

                job_cleanup?;
                emit_audit_event(
                    event,
                    "success",
                    &removed.user,
                    Some(&removed.token),
                    None,
                    None,
                    None,
                );
                Ok(())
            }
            .in_current_span(),
        )))
    }
}

async fn disconnect_expired_sessions(
    auth: Arc<dyn AuthPort>,
    username: &str,
    session_digests: Vec<SessionTokenDigest>,
    event: &'static str,
) {
    for session_digest in &session_digests {
        let session_id = session_digest.safe_id();
        emit_audit_event_with_session_id(
            "session.expired",
            "cleanup",
            username,
            &session_id,
            None,
            Some("expire"),
            None,
        );
        if let Err(err) = auth.disconnect_session(session_digest).await {
            emit_audit_event_with_session_id(
                "session.disconnect",
                "failure",
                username,
                &session_id,
                None,
                Some("disconnect"),
                Some(&err),
            );
            tracing::warn!(session_id = %session_id, ?err, "{event}: disconnect_session failed");
        }
    }
}

// ============================================================================
// Session Reaper
// ============================================================================

/// Background task that periodically drains idle-expired sessions and
/// disconnects their backend connections.
///
/// This is a dedicated type that encapsulates the reaper lifecycle.
/// Construct it with [`SessionReaper::new`] and spawn it with
/// [`SessionReaper::spawn`].
pub struct SessionReaper {
    sessions: Arc<SessionManager>,
    auth: Arc<dyn AuthPort>,
}

impl SessionReaper {
    /// Create a new session reaper that will drain expired sessions from the
    /// given manager and disconnect them via the given auth port.
    pub fn new(sessions: Arc<SessionManager>, auth: Arc<dyn AuthPort>) -> Self {
        Self { sessions, auth }
    }

    /// Spawn the reaper as a background Tokio task.
    ///
    /// The default sweep interval is half the idle timeout so that expired
    /// sessions are reaped within one full timeout period.  The returned
    /// [`JoinHandle`] can be aborted to stop the reaper (e.g. on server
    /// shutdown).
    pub fn spawn(&self) -> JoinHandle<()> {
        let interval = Duration::from_secs((self.sessions.idle_timeout_secs() / 2).max(1));
        self.spawn_with_interval(interval)
    }

    /// Like [`spawn`](Self::spawn) but with an explicit sweep interval
    /// (useful for testing).
    pub fn spawn_with_interval(&self, interval: Duration) -> JoinHandle<()> {
        let sessions = Arc::clone(&self.sessions);
        let auth = Arc::clone(&self.auth);
        tokio::spawn(Self::run(sessions, auth, interval))
    }

    async fn run(sessions: Arc<SessionManager>, auth: Arc<dyn AuthPort>, interval: Duration) {
        let mut tick = tokio::time::interval(interval);
        loop {
            tick.tick().await;
            Self::sweep_once(Arc::clone(&sessions), Arc::clone(&auth)).await;
        }
    }

    async fn sweep_once(sessions: Arc<SessionManager>, auth: Arc<dyn AuthPort>) {
        let session_digests = match sessions.drain_expired() {
            Ok(t) => t,
            Err(err) => {
                tracing::warn!(?err, "session reaper: drain_expired failed");
                return;
            }
        };
        let cleaned_count = session_digests.len();
        disconnect_expired_sessions(auth, "unknown", session_digests, "session reaper").await;
        if cleaned_count > 0 {
            tracing::info!(
                count = cleaned_count,
                "session reaper: cleaned up expired sessions"
            );
        }
    }

    #[cfg(test)]
    async fn sweep_once_for_test(&self) {
        Self::sweep_once(Arc::clone(&self.sessions), Arc::clone(&self.auth)).await;
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
#[path = "session_test.rs"]
mod session_test;
