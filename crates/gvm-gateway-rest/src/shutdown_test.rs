// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Greenbone AG

use super::*;
use std::future::Future;

#[tokio::test]
async fn shutdown_runtime_rejects_new_requests_after_draining_starts() {
    let runtime = Arc::new(ShutdownRuntime::new());
    let _request = runtime.try_track_request().unwrap();

    assert!(runtime.begin_shutdown());
    assert!(runtime.is_shutting_down());
    assert!(runtime.try_track_request().is_none());
}

#[tokio::test]
async fn shutdown_runtime_waits_for_in_flight_requests_to_finish() {
    let runtime = Arc::new(ShutdownRuntime::new());
    let request = runtime.try_track_request().unwrap();

    runtime.begin_shutdown();
    let mut waiter = std::pin::pin!(runtime.wait_for_zero_in_flight());
    assert!(
        std::future::poll_fn(|cx| {
            std::task::Poll::Ready(waiter.as_mut().poll(cx).is_pending())
        })
        .await
    );

    drop(request);
    tokio::time::timeout(std::time::Duration::from_secs(1), waiter)
        .await
        .expect("the final guard wakes the drain waiter");
}

#[tokio::test]
async fn late_shutdown_subscriber_sees_phase_without_an_earlier_receiver() {
    let runtime = ShutdownRuntime::new();
    assert!(runtime.begin_shutdown());
    assert_eq!(
        *runtime.phase_tx.subscribe().borrow(),
        ShutdownPhase::Draining
    );
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        runtime.wait_for_shutdown_start(),
    )
    .await
    .expect("a late subscriber must not wait for another phase");
    runtime.mark_stopped();
    assert!(!runtime.begin_shutdown());
    assert_eq!(runtime.phase(), ShutdownPhase::Stopped);
}
