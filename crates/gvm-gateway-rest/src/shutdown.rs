// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Greenbone AG

//! Shared graceful-shutdown runtime state for the REST gateway.

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use tokio::sync::{watch, Notify};

/// Lifecycle phase of the REST gateway process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShutdownPhase {
    /// The gateway is accepting new requests normally.
    Running,
    /// The gateway is draining in-flight requests and rejecting new work.
    Draining,
    /// The gateway has finished shutdown processing.
    Stopped,
}

/// Shared shutdown runtime used by the server loop and REST middleware.
pub struct ShutdownRuntime {
    in_flight: AtomicUsize,
    phase_tx: watch::Sender<ShutdownPhase>,
    drained: Notify,
}

impl ShutdownRuntime {
    /// Create a runtime in the normal `Running` phase.
    pub fn new() -> Self {
        let (phase_tx, _phase_rx) = watch::channel(ShutdownPhase::Running);
        Self {
            in_flight: AtomicUsize::new(0),
            phase_tx,
            drained: Notify::new(),
        }
    }

    /// Current shutdown phase.
    pub fn phase(&self) -> ShutdownPhase {
        *self.phase_tx.borrow()
    }

    /// Returns whether the gateway has entered drain/stop mode.
    pub fn is_shutting_down(&self) -> bool {
        self.phase() != ShutdownPhase::Running
    }

    /// Returns the number of requests currently being processed.
    pub fn in_flight_requests(&self) -> usize {
        self.in_flight.load(Ordering::Acquire)
    }

    /// Transition from `Running` to `Draining`.
    pub fn begin_shutdown(&self) -> bool {
        let changed = self.phase_tx.send_if_modified(|phase| {
            if *phase != ShutdownPhase::Running {
                return false;
            }
            *phase = ShutdownPhase::Draining;
            true
        });
        if changed && self.in_flight_requests() == 0 {
            self.drained.notify_waiters();
        }
        changed
    }

    /// Mark shutdown complete.
    pub fn mark_stopped(&self) {
        self.phase_tx.send_replace(ShutdownPhase::Stopped);
        self.drained.notify_waiters();
    }

    /// Wait until shutdown begins.
    pub async fn wait_for_shutdown_start(&self) {
        let mut rx = self.phase_tx.subscribe();
        let _ = rx.wait_for(|phase| *phase != ShutdownPhase::Running).await;
    }

    /// Wait until all accepted requests have completed.
    pub async fn wait_for_zero_in_flight(&self) {
        loop {
            // notify_waiters observes futures created before the final guard drops.
            let drained = self.drained.notified();
            if self.in_flight_requests() == 0 {
                return;
            }
            drained.await;
        }
    }

    /// Attempt to accept a new request into the drain tracker.
    pub fn try_track_request(self: &Arc<Self>) -> Option<InFlightRequest> {
        if self.is_shutting_down() {
            return None;
        }

        self.in_flight.fetch_add(1, Ordering::AcqRel);

        if self.is_shutting_down() {
            self.finish_request();
            return None;
        }

        Some(InFlightRequest {
            runtime: Arc::clone(self),
        })
    }

    fn finish_request(&self) {
        let previous = self.in_flight.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(previous > 0, "in-flight request count underflow");
        if previous == 1 && self.is_shutting_down() {
            self.drained.notify_waiters();
        }
    }
}

impl Default for ShutdownRuntime {
    fn default() -> Self {
        Self::new()
    }
}

/// Guard returned when a request has been admitted into the in-flight set.
pub struct InFlightRequest {
    runtime: Arc<ShutdownRuntime>,
}

impl Drop for InFlightRequest {
    fn drop(&mut self) {
        self.runtime.finish_request();
    }
}

#[cfg(test)]
#[path = "shutdown_test.rs"]
mod shutdown_test;
