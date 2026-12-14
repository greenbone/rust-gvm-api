// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Greenbone AG

//! Backend-only JWT credentials, independent of opaque REST session tokens.

use std::fmt;

use async_trait::async_trait;

use crate::GatewayError;

/// A complete, owned backend access/refresh credential pair.
///
/// This type deliberately implements neither `Clone` nor serialization. Moving it
/// into refresh or revocation prevents accidental reuse through this owner; it
/// does not erase memory, invalidate copied strings, or revoke access JWTs.
///
/// A consumed pair cannot be reused:
///
/// ```compile_fail
/// use gvm_gateway_domain::BackendTokenPair;
/// let pair = BackendTokenPair::new("access", "refresh", 123).unwrap();
/// let moved = pair;
/// println!("{:?}", pair);
/// ```
///
/// Cloning is intentionally unavailable:
///
/// ```compile_fail
/// use gvm_gateway_domain::BackendTokenPair;
/// let pair = BackendTokenPair::new("access", "refresh", 123).unwrap();
/// let duplicate = pair.clone();
/// ```
///
/// Credentials cannot be serialized accidentally:
///
/// ```compile_fail
/// use gvm_gateway_domain::BackendTokenPair;
/// let pair = BackendTokenPair::new("access", "refresh", 123).unwrap();
/// let json = serde_json::to_string(&pair).unwrap();
/// ```
pub struct BackendTokenPair {
    access_token: String,
    refresh_token: String,
    refresh_expires_at: i64,
}

impl BackendTokenPair {
    /// Constructs a complete pair, rejecting empty or whitespace-only tokens.
    ///
    /// Token bytes and the backend-provided Unix expiry timestamp are preserved;
    /// this constructor does not parse JWTs or impose a local expiry policy.
    pub fn new(
        access: impl Into<String>,
        refresh: impl Into<String>,
        expiry: i64,
    ) -> Result<Self, GatewayError> {
        let access_token = access.into();
        let refresh_token = refresh.into();
        if access_token.trim().is_empty() || refresh_token.trim().is_empty() {
            return Err(GatewayError::InvalidInput(
                "backend token pair requires nonempty access and refresh tokens".into(),
            ));
        }
        Ok(Self {
            access_token,
            refresh_token,
            refresh_expires_at: expiry,
        })
    }

    /// Borrows the confidential backend access token.
    pub fn access_token(&self) -> &str {
        &self.access_token
    }

    /// Borrows the confidential backend refresh token.
    pub fn refresh_token(&self) -> &str {
        &self.refresh_token
    }

    /// Returns the backend-provided refresh expiry as a Unix timestamp.
    pub fn refresh_expires_at(&self) -> i64 {
        self.refresh_expires_at
    }

    /// Consumes the pair into access token, refresh token, and expiry.
    ///
    /// The returned strings remain confidential and are not zeroized on drop.
    pub fn into_parts(self) -> (String, String, i64) {
        (
            self.access_token,
            self.refresh_token,
            self.refresh_expires_at,
        )
    }
}

impl fmt::Debug for BackendTokenPair {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BackendTokenPair")
            .field("access_token", &"<redacted>")
            .field("refresh_token", &"<redacted>")
            .field("refresh_expires_at", &self.refresh_expires_at)
            .finish()
    }
}

/// Optional backend refresh-session renewal policy.
///
/// `None` omits the selection (gvmd's default renews), `Some(false)` rotates
/// without extending the deadline, and `Some(true)` grants the configured lifetime.
/// In every mode the replacement pair's backend-returned expiry is authoritative.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BackendTokenRefreshOptions {
    /// Whether to renew the refresh session, or leave the backend default intact.
    pub renew: Option<bool>,
}

/// Backend-only token operations, without gateway sessions or job registries.
///
/// Each operation uses a fresh backend connection. Refresh and revocation run
/// before authentication and must not require a still-valid access token.
/// There are no automatic retries or pair recovery on errors/cancellation:
/// backend side effects may already have occurred when a response is lost.
#[async_trait]
pub trait BackendTokenPort: Send + Sync {
    /// Issues a complete pair using backend username/password authentication.
    async fn issue_backend_tokens(
        &self,
        username: &str,
        password: &str,
    ) -> Result<BackendTokenPair, GatewayError>;

    /// Authenticates an access token and returns only the GMP protocol version.
    async fn authenticate_backend_token(&self, access_token: &str) -> Result<String, GatewayError>;

    /// Consumes a pair and returns its complete replacement on success only.
    async fn refresh_backend_tokens(
        &self,
        pair: BackendTokenPair,
    ) -> Result<BackendTokenPair, GatewayError>;

    /// Consumes a pair with an explicit optional renewal policy.
    ///
    /// Existing implementors keep omission behavior without source changes.
    /// Explicit choices fail closed unless implemented; never silently renew a
    /// caller's session when they requested deadline preservation. Like refresh,
    /// errors/cancellation do not return the consumed pair and are not retried.
    async fn refresh_backend_tokens_with_options(
        &self,
        pair: BackendTokenPair,
        options: BackendTokenRefreshOptions,
    ) -> Result<BackendTokenPair, GatewayError> {
        if options.renew.is_some() {
            return Err(GatewayError::NotImplemented(
                "backend token renewal options are not supported".into(),
            ));
        }
        self.refresh_backend_tokens(pair).await
    }

    /// Consumes a pair and logs out its refresh session, not its access JWT.
    async fn revoke_backend_tokens(&self, pair: BackendTokenPair) -> Result<(), GatewayError>;
}

#[cfg(test)]
#[path = "backend_tokens_test.rs"]
mod tests;
