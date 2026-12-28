// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Greenbone AG

//! Isolated backend credentials: never register a gateway session or retry.

use async_trait::async_trait;
use gvm_client::{GmpClient, GvmError};
use gvm_connection::UnixSocketConnection;
use gvm_gateway_domain::{
    BackendTokenPair, BackendTokenPort, BackendTokenRefreshOptions, GatewayError,
};
use gvm_gmp::commands::authentication::{AuthenticateRequest, LogoutRequest, RefreshTokenRequest};
use gvm_gmp::commands::features::GetFeaturesRequest;
use gvm_gmp::responses::{AuthenticateResponse, ParseError};
use gvm_gmp::GmpServerErrorKind;

use super::GvmdAdapter;

impl GvmdAdapter {
    async fn token_client(&self) -> Result<GmpClient<UnixSocketConnection>, GatewayError> {
        GmpClient::connect(UnixSocketConnection::with_path(&self.socket_path))
            .await
            .map_err(safe_token_error)
    }
}

#[async_trait]
impl BackendTokenPort for GvmdAdapter {
    async fn issue_backend_tokens(
        &self,
        username: &str,
        password: &str,
    ) -> Result<BackendTokenPair, GatewayError> {
        let mut client = self.token_client().await?;
        let mut request = AuthenticateRequest::new(username, password);
        request.request_token = Some(true);
        let response = client.execute(request).await.map_err(safe_token_error)?;
        // gvmd requires authentication for discovery. Use this exact client,
        // immediately after login, before diagnosing absent issuance fields.
        let features = client
            .get_features(GetFeaturesRequest::new())
            .await
            .map_err(|error| safe_operation_error(error, "backend JWT feature discovery failed"))?;
        match features
            .features
            .iter()
            .find(|feature| feature.name == "ENABLE_JWT_AUTH")
        {
            Some(feature) if feature.enabled => {}
            Some(_) => {
                return Err(GatewayError::NotImplemented(
                    "JWT authentication is disabled on the backend".into(),
                ))
            }
            None => {
                return Err(GatewayError::NotImplemented(
                    "backend does not advertise JWT authentication".into(),
                ))
            }
        }
        complete_pair(response)
    }

    async fn authenticate_backend_token(&self, access_token: &str) -> Result<String, GatewayError> {
        let mut client = self.token_client().await?;
        client
            .execute(AuthenticateRequest::with_token(access_token))
            .await
            .map_err(safe_token_error)?;
        // Negotiated typed version only: no caller-asserted username or retained client.
        Ok(client.version().to_string())
    }

    async fn refresh_backend_tokens(
        &self,
        pair: BackendTokenPair,
    ) -> Result<BackendTokenPair, GatewayError> {
        self.refresh_backend_tokens_with_options(pair, BackendTokenRefreshOptions::default())
            .await
    }

    async fn refresh_backend_tokens_with_options(
        &self,
        pair: BackendTokenPair,
        options: BackendTokenRefreshOptions,
    ) -> Result<BackendTokenPair, GatewayError> {
        let mut client = self.token_client().await?;
        // Deliberately do not authenticate or validate access expiry first.
        let mut request = RefreshTokenRequest::new(pair.access_token(), pair.refresh_token());
        request.renew = options.renew;
        let response = client
            .refresh_token(request)
            .await
            .map_err(safe_token_error)?;
        complete_pair(response)
    }

    async fn revoke_backend_tokens(&self, pair: BackendTokenPair) -> Result<(), GatewayError> {
        let mut client = self.token_client().await?;
        client
            .logout(LogoutRequest::with_tokens(
                pair.access_token(),
                pair.refresh_token(),
            ))
            .await
            .map_err(safe_token_error)?;
        Ok(())
    }
}

fn complete_pair(response: AuthenticateResponse) -> Result<BackendTokenPair, GatewayError> {
    match (
        response.token,
        response.refresh_token,
        response.refresh_token_expiration_time,
    ) {
        (Some(access), Some(refresh), Some(expiry)) => {
            BackendTokenPair::new(access, refresh, expiry).map_err(|_| incomplete_pair())
        }
        _ => Err(incomplete_pair()),
    }
}

fn incomplete_pair() -> GatewayError {
    GatewayError::BackendUnavailable("backend returned an incomplete token pair".into())
}

// Never format an upstream error: transport, parser, validation and status text
// can all contain credentials. Delegate semantic classification to upstream
// before discarding details; never interpret GMP status text locally.
fn safe_token_error(error: GvmError) -> GatewayError {
    safe_operation_error(error, "backend token operation failed")
}

fn safe_operation_error(error: GvmError, detail: &'static str) -> GatewayError {
    let kind = match &error {
        GvmError::Parse(error) => error.server_error_kind(),
        error => error.server_error_kind(),
    };
    let detail = detail.to_string();
    match kind {
        Some(GmpServerErrorKind::AuthenticationFailure) => {
            return GatewayError::Unauthorized(detail);
        }
        Some(GmpServerErrorKind::PermissionDenied) => return GatewayError::Forbidden(detail),
        Some(GmpServerErrorKind::InvalidInput) => return GatewayError::InvalidInput(detail),
        _ => {}
    }
    match error {
        GvmError::UnsupportedCommand { .. }
        | GvmError::UnsupportedVersion(..)
        | GvmError::CommandDiscoveryRequired { .. }
        | GvmError::CommandNotAdvertised { .. } => GatewayError::NotImplemented(detail),
        GvmError::Timeout(_) => GatewayError::GatewayTimeout(detail),
        GvmError::Request(_) => GatewayError::InvalidInput(detail),
        GvmError::Server { status: 401, .. }
        | GvmError::Parse(ParseError::ServerError { status: 401, .. }) => {
            GatewayError::Unauthorized(detail)
        }
        GvmError::Server { status: 403, .. }
        | GvmError::Parse(ParseError::ServerError { status: 403, .. }) => {
            GatewayError::Forbidden(detail)
        }
        GvmError::Server { status: 400, .. }
        | GvmError::Parse(ParseError::ServerError { status: 400, .. }) => {
            GatewayError::InvalidInput(detail)
        }
        GvmError::Server { status: 503, .. }
        | GvmError::Parse(ParseError::ServerError { status: 503, .. }) => {
            GatewayError::ServiceUnavailable(detail)
        }
        _ => GatewayError::BackendUnavailable(detail),
    }
}

#[cfg(test)]
#[path = "backend_tokens_test.rs"]
mod backend_tokens_test;
