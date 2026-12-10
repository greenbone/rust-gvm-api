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
