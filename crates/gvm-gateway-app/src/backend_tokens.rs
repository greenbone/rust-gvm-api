// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Greenbone AG

//! Backend token use cases, deliberately separate from gateway sessions.

use std::sync::Arc;

use gvm_gateway_domain::{
    BackendTokenPair, BackendTokenPort, BackendTokenRefreshOptions, GatewayError,
};

/// Direct delegation of backend-only JWT operations.
///
/// No session/job registration, token caching, retries, or credential recovery
/// is performed. Errors and cancellation can leave uncertain backend effects.
pub struct BackendTokenService {
    backend: Arc<dyn BackendTokenPort>,
}

impl BackendTokenService {
    /// Constructs a service requiring only the backend token capability.
    pub fn new(backend: Arc<dyn BackendTokenPort>) -> Self {
        Self { backend }
    }

    /// Issues backend tokens without creating an opaque REST session.
    pub async fn issue_backend_tokens(
        &self,
        username: &str,
        password: &str,
    ) -> Result<BackendTokenPair, GatewayError> {
        self.backend.issue_backend_tokens(username, password).await
    }

    /// Authenticates the access token and returns only the GMP version.
    pub async fn authenticate_backend_token(
        &self,
        access_token: &str,
    ) -> Result<String, GatewayError> {
        self.backend.authenticate_backend_token(access_token).await
    }

    /// Moves a pair into refresh; only successful replacement returns a pair.
    pub async fn refresh_backend_tokens(
        &self,
        pair: BackendTokenPair,
    ) -> Result<BackendTokenPair, GatewayError> {
        self.backend.refresh_backend_tokens(pair).await
    }

    /// Moves a pair into refresh with optional session renewal; no retries.
    /// The backend's complete replacement and expiration are returned unchanged.
    pub async fn refresh_backend_tokens_with_options(
        &self,
        pair: BackendTokenPair,
        options: BackendTokenRefreshOptions,
    ) -> Result<BackendTokenPair, GatewayError> {
        self.backend
            .refresh_backend_tokens_with_options(pair, options)
            .await
    }

    /// Moves a pair into backend refresh-session logout.
    ///
    /// This does not cryptographically invalidate its access JWT.
    pub async fn revoke_backend_tokens(&self, pair: BackendTokenPair) -> Result<(), GatewayError> {
        self.backend.revoke_backend_tokens(pair).await
    }
}

#[cfg(test)]
#[path = "backend_tokens_test.rs"]
mod tests;
