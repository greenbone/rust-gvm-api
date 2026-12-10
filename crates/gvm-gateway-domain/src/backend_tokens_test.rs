// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Greenbone AG

use super::*;

/// Partial pairs must never reach an adapter, and errors must not leak secrets.
#[test]
fn rejects_empty_or_whitespace_only_credentials_without_echoing_secrets() {
    for invalid in ["", " ", "\t\r\n", "\u{2003}"] {
        for (access, refresh) in [(invalid, "refresh-secret"), ("access-secret", invalid)] {
            let error = BackendTokenPair::new(access, refresh, 0).unwrap_err();
            assert!(matches!(error, GatewayError::InvalidInput(_)));
            assert!(!format!("{error:?}").contains("secret"));
        }
    }
}

/// Whitespace around nonempty credentials and backend expiry values are opaque.
#[test]
fn preserves_original_tokens_and_all_signed_expiry_values() {
    for expiry in [i64::MIN, -1, 0, 1, i64::MAX] {
        let pair = BackendTokenPair::new(" access\n", "\trefresh ", expiry).unwrap();
        assert_eq!(pair.access_token(), " access\n");
        assert_eq!(pair.refresh_token(), "\trefresh ");
        assert_eq!(pair.refresh_expires_at(), expiry);
        assert_eq!(
            pair.into_parts(),
            (" access\n".into(), "\trefresh ".into(), expiry)
        );
    }
}

/// Both ordinary and alternate Debug must redact both credentials.
#[test]
fn debug_never_discloses_credentials() {
    let pair = BackendTokenPair::new("access-secret", "refresh-secret", 123).unwrap();
    for debug in [format!("{pair:?}"), format!("{pair:#?}")] {
        assert!(!debug.contains("access-secret"));
        assert!(!debug.contains("refresh-secret"));
        assert_eq!(debug.matches("<redacted>").count(), 2);
    }
}
