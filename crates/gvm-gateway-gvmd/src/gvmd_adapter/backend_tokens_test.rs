// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Greenbone AG

use super::*;

#[test]
fn every_untrusted_error_text_is_discarded_not_secret_substituted() {
    // Hostile backends can echo secrets in unrelated fields, so redact by
    // construction rather than searching for just the known input pair.
    let secret = "access-secret refresh-secret password-secret";
    let errors = [
        GvmError::XmlParse(secret.into()),
        GvmError::InvalidState(secret.into()),
        GvmError::Server {
            status: 401,
            message: secret.into(),
        },
        GvmError::Server {
            status: 403,
            message: secret.into(),
        },
        GvmError::Server {
            status: 400,
            message: secret.into(),
        },
        GvmError::Server {
            status: 503,
            message: secret.into(),
        },
        GvmError::Server {
            status: 599,
            message: secret.into(),
        },
        GvmError::CommandNotAdvertised {
            command: secret.into(),
        },
        GvmError::CommandDiscoveryRequired {
            command: secret.into(),
        },
    ];
    for error in errors {
        let safe = safe_token_error(error);
        assert_eq!(safe.detail(), "backend token operation failed");
        assert!(!format!("{safe:?}").contains("secret"));
    }
}

#[test]
fn typed_server_categories_are_preserved_without_exposing_backend_details() {
    // gvmd reports expired/invalid JWTs as status 400; upstream owns the
    // semantic distinction from ordinary malformed requests, for both wrappers.
    for (status, message, expected) in [
        (400, "Authentication failed", "unauthorized"),
        (400, "invalid request access-secret", "invalid"),
        (401, "access-secret", "unauthorized"),
        (403, "refresh-secret", "forbidden"),
        (503, "password-secret", "unavailable"),
    ] {
        for error in [
            GvmError::Server {
                status,
                message: message.into(),
            },
            GvmError::Parse(ParseError::ServerError {
                status,
                message: message.into(),
            }),
        ] {
            let safe = safe_token_error(error);
            let actual = match &safe {
                GatewayError::Unauthorized(_) => "unauthorized",
                GatewayError::InvalidInput(_) => "invalid",
                GatewayError::Forbidden(_) => "forbidden",
                GatewayError::ServiceUnavailable(_) => "unavailable",
                other => panic!("unexpected sanitized category: {other:?}"),
            };
            assert_eq!(actual, expected);
            assert_eq!(safe.detail(), "backend token operation failed");
            assert!(!format!("{safe:?}").contains(message));
        }
    }
}
