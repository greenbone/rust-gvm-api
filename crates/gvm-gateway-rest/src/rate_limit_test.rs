// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Greenbone AG

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    panic::{catch_unwind, AssertUnwindSafe},
    time::{Duration, Instant},
};

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{header, Method, Request},
};

use super::{
    rate_limit_subject, ClientPeerAddr, RateBucket, RateLimitConfig, RateLimiter, TrustedProxyCidr,
    MAX_RATE_LIMIT_BUCKETS, X_FORWARDED_FOR,
};

fn request(path: &str) -> Request<Body> {
    request_with_method(Method::GET, path)
}

const SESSION_PATH: &str = "/gvm/public/v1/session";

fn request_with_method(method: Method, path: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(path)
        .body(Body::empty())
        .unwrap()
}

fn request_from_ip(path: &str, ip: Ipv4Addr, port: u16) -> Request<Body> {
    with_peer(request(path), ip.into(), port)
}

fn login_from_ip(ip: &str, port: u16) -> Request<Body> {
    with_peer(
        request_with_method(Method::POST, SESSION_PATH),
        ip.parse().unwrap(),
        port,
    )
}

fn with_peer(mut request: Request<Body>, ip: IpAddr, port: u16) -> Request<Body> {
    request
        .extensions_mut()
        .insert(ConnectInfo(ClientPeerAddr(SocketAddr::new(ip, port))));
    request
}

fn trusted_loopback() -> Vec<TrustedProxyCidr> {
    vec!["127.0.0.1/32".parse().unwrap()]
}

#[test]
fn bearer_subject_uses_intentional_stable_digest() {
    // This locks the rate-limit bucket contract so Rust hasher changes or
    // process restarts cannot reshuffle authenticated subjects.
    let mut request = request("/gvm/public/v1/targets");
    request.headers_mut().insert(
        header::AUTHORIZATION,
        "Bearer gvm_sess_secret".parse().unwrap(),
    );

    assert_eq!(rate_limit_subject(&request, &[]), "bearer:7731b204acf83e17");
}

#[test]
fn basic_subject_uses_intentional_stable_digest() {
    // Request-scoped Basic auth remains separately bucketed without keeping
    // the credential material in the bucket key.
    let mut request = request("/gvm/public/v1/targets");
    request.headers_mut().insert(
        header::AUTHORIZATION,
        "Basic YWRtaW46YWRtaW4=".parse().unwrap(),
    );

    assert_eq!(rate_limit_subject(&request, &[]), "basic:53cfaadc3e07c384");
}

#[test]
fn session_creation_uses_source_ip_even_when_basic_auth_is_present() {
    // Session creation happens before the caller has an authenticated
    // subject, so brute-force pressure is bucketed by source address.
    let mut request = login_from_ip("192.0.2.10", 51_234);
    request.headers_mut().insert(
        header::AUTHORIZATION,
        "Basic YWRtaW46YWRtaW4=".parse().unwrap(),
    );
    assert_eq!(
        rate_limit_subject(&request, &[]),
        "session-create:ip:192.0.2.10"
    );
}

#[test]
fn session_creation_source_key_ignores_ephemeral_port() {
    // Multiple TCP connections from the same client IP must share the same
    // unauthenticated session-creation bucket.
    let first = login_from_ip("192.0.2.10", 40_000);
    let second = login_from_ip("192.0.2.10", 40_001);

    assert_eq!(
        rate_limit_subject(&first, &[]),
        rate_limit_subject(&second, &[])
    );
}

#[test]
fn anonymous_subject_uses_source_ip_for_protected_routes() {
    // Missing credentials on protected routes must not collapse every
    // unauthenticated caller into one shared subject bucket.
    let first = request_from_ip(
        "/gvm/public/v1/targets",
        Ipv4Addr::new(192, 0, 2, 10),
        40_000,
    );
    let second = request_from_ip(
        "/gvm/public/v1/targets",
        Ipv4Addr::new(192, 0, 2, 11),
        40_001,
    );

    assert_eq!(rate_limit_subject(&first, &[]), "anonymous:ip:192.0.2.10");
    assert_eq!(rate_limit_subject(&second, &[]), "anonymous:ip:192.0.2.11");
}

#[test]
fn anonymous_subject_ignores_ephemeral_port_for_protected_routes() {
    // A caller opening multiple connections from the same IP should still
    // consume the same unauthenticated protected-route bucket.
    let first = request_from_ip(
        "/gvm/public/v1/targets",
        Ipv4Addr::new(192, 0, 2, 10),
        40_000,
    );
    let second = request_from_ip(
        "/gvm/public/v1/targets",
        Ipv4Addr::new(192, 0, 2, 10),
        40_001,
    );

    assert_eq!(
        rate_limit_subject(&first, &[]),
        rate_limit_subject(&second, &[])
    );
}

#[test]
fn trusted_proxy_session_creation_uses_forwarded_client_ip() {
    // In the container proxy deployment, the direct TCP peer is the proxy.
    // When that proxy is explicitly trusted, unauthenticated login pressure
    // must bucket by the original client IP instead of the shared proxy IP.
    let mut request = login_from_ip("127.0.0.1", 40_000);
    request
        .headers_mut()
        .insert(X_FORWARDED_FOR, "198.51.100.10".parse().unwrap());

    assert_eq!(
        rate_limit_subject(&request, &trusted_loopback()),
        "session-create:ip:198.51.100.10"
    );
}

#[test]
fn untrusted_peer_ignores_forwarded_client_ip() {
    // X-Forwarded-For is caller-controlled unless the direct peer is a
    // configured proxy, so spoofed headers must not move the bucket key.
    let mut request = login_from_ip("203.0.113.20", 40_000);
    request
        .headers_mut()
        .insert(X_FORWARDED_FOR, "198.51.100.10".parse().unwrap());

    assert_eq!(
        rate_limit_subject(&request, &trusted_loopback()),
        "session-create:ip:203.0.113.20"
    );
}

#[test]
fn malformed_forwarded_client_ip_falls_back_to_proxy_peer() {
    // A trusted proxy with a malformed forwarded header should fail closed
    // to the direct peer instead of creating an attacker-chosen bucket.
    let mut request = login_from_ip("127.0.0.1", 40_000);
    request
        .headers_mut()
        .insert(X_FORWARDED_FOR, "not-an-ip".parse().unwrap());

    assert_eq!(
        rate_limit_subject(&request, &trusted_loopback()),
        "session-create:ip:127.0.0.1"
    );
}

#[test]
fn trusted_proxy_uses_first_forwarded_client_ip() {
    // X-Forwarded-For is an ordered chain. The first address is the client
    // that should receive the unauthenticated session-creation bucket.
    let mut request = login_from_ip("127.0.0.1", 40_000);
    request.headers_mut().insert(
        X_FORWARDED_FOR,
        "198.51.100.10, 203.0.113.30".parse().unwrap(),
    );

    assert_eq!(
        rate_limit_subject(&request, &trusted_loopback()),
        "session-create:ip:198.51.100.10"
    );
}

#[test]
fn trusted_proxy_cidr_matches_ip_ranges() {
    // CIDR matching controls the trust boundary for forwarded source IPs.
    let cidr: TrustedProxyCidr = "192.0.2.0/24".parse().unwrap();

    assert!(cidr.contains(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))));
    assert!(!cidr.contains(IpAddr::V4(Ipv4Addr::new(192, 0, 3, 10))));
}

#[test]
fn mapped_proxy_peers_and_forwarded_clients_share_canonical_ipv4_identity() {
    // The same trusted IPv4 proxy can arrive over IPv4 or over a dual-stack
    // listener. Equivalent IPv4 and mapped forwarded addresses must share
    // the same bucket as each other and the direct client.
    let trusted = trusted_loopback();
    let direct = login_from_ip("198.51.100.10", 40_000);
    for (peer, forwarded) in [
        ("127.0.0.1", "198.51.100.10"),
        ("::ffff:127.0.0.1", "::ffff:198.51.100.10"),
    ] {
        let mut proxied = login_from_ip(peer, 40_001);
        proxied
            .headers_mut()
            .insert(X_FORWARDED_FOR, forwarded.parse().unwrap());
        assert_eq!(
            rate_limit_subject(&proxied, &trusted),
            rate_limit_subject(&direct, &trusted),
        );
    }
}

#[test]
fn source_identity_preserves_explicit_ipv4_and_ipv6_proxy_trust() {
    // Trust stays scoped to the configured addresses, while ignored
    // forwarding headers fall back to the canonical TCP peer address.
    let trusted = [
        "127.0.0.1/32".parse().unwrap(),
        "2001:db8:1::/48".parse().unwrap(),
    ];
    for (peer, expected_source) in [
        ("::ffff:127.0.0.2", "127.0.0.2"),
        ("2001:db8:1::5", "2001:db8:3::10"),
        ("2001:db8:2::5", "2001:db8:2::5"),
    ] {
        let mut request = login_from_ip(peer, 40_000);
        request
            .headers_mut()
            .insert(X_FORWARDED_FOR, "2001:db8:3::10".parse().unwrap());
        assert_eq!(
            rate_limit_subject(&request, &trusted),
            format!("session-create:ip:{expected_source}"),
        );
    }

    // Existing mapped IPv6 CIDRs remain usable, but an IPv6-only trust
    // configuration must not start trusting native IPv4 socket addresses.
    let mapped_cidr: TrustedProxyCidr = "::ffff:127.0.0.0/104".parse().unwrap();
    assert!(mapped_cidr.contains("::ffff:127.0.0.1".parse().unwrap()));
    assert!(!mapped_cidr.contains("127.0.0.1".parse().unwrap()));
}

#[test]
fn monotonic_window_rounds_up_retry_delay_and_resets_at_exact_deadline() {
    // A window starts at the actual first request, not the surrounding
    // whole second. It must not reset early or return zero before expiry.
    let limiter = RateLimiter::new(
        RateLimitConfig {
            window_secs: 3,
            global_per_window: None,
            subject_per_window: Some(1),
        },
        vec![],
    );
    let started = Instant::now();
    let request = request("/gvm/public/v1/targets");
    let check = |millis| {
        limiter.check_request_with_clock(&request, || started + Duration::from_millis(millis))
    };

    assert_eq!(check(0), None);
    assert_eq!(check(1), Some(3));
    assert_eq!(check(1000), Some(2));
    assert_eq!(check(2999), Some(1));
    assert_eq!(check(3000), None);
    assert_eq!(check(3999), Some(3));
}

#[test]
fn poisoned_rate_limit_state_fails_closed() {
    // A panic while holding the limiter state must not turn rate limiting
    // into an allow-all path.
    let limiter = RateLimiter::new(
        RateLimitConfig {
            window_secs: 60,
            global_per_window: None,
            subject_per_window: Some(10),
        },
        Vec::new(),
    );

    assert!(catch_unwind(AssertUnwindSafe(|| {
        let _state = limiter.state.lock().unwrap();
        panic!("poison rate-limit state");
    }))
    .is_err());

    assert_eq!(
        limiter.check_request(&request("/gvm/public/v1/targets")),
        Some(60)
    );
}

#[test]
fn bucket_capacity_rejects_new_subject_but_allows_existing_subject() {
    // The limiter must cap distinct bucket growth without breaking callers
    // that already have a bucket in the current window.
    let limiter = RateLimiter::new(
        RateLimitConfig {
            window_secs: 60,
            global_per_window: None,
            subject_per_window: Some(10),
        },
        Vec::new(),
    );
    let started = Instant::now();
    {
        let mut state = limiter.state.lock().unwrap();
        for index in 0..MAX_RATE_LIMIT_BUCKETS {
            state.buckets.insert(
                format!("bearer:{index}"),
                RateBucket {
                    window_started_at: started,
                    count: 1,
                },
            );
        }
        state.last_pruned_at = Some(started);
    }

    let mut state = limiter.state.lock().unwrap();
    assert_eq!(
        state.check_key("bearer:0".to_string(), 10, started, 60),
        None
    );
    assert_eq!(
        state.check_key("bearer:new".to_string(), 10, started, 60),
        Some(60)
    );

    // Once the monotonic window elapses, expired buckets must yield space.
    assert_eq!(
        state.check_key(
            "bearer:new".to_string(),
            10,
            started + Duration::from_secs(60),
            60
        ),
        None
    );
    assert_eq!(state.buckets.len(), 1);
}
