//! Stage 1–2 of Matrix's next-gen (OAuth2/OIDC-delegated) auth: server
//! metadata discovery (MSC2965) and OAuth 2.0 Dynamic Client Registration
//! (MSC2966, RFC7591). This module deliberately stops there — no
//! authorization-code flow, no browser, no token exchange yet. See
//! CLAUDE.md for the full staged plan (discovery → registration →
//! PKCE authorization request → local callback listener → token
//! exchange + persistence).
//!
//! These are plain OAuth2/REST calls, not Matrix Client-Server API calls,
//! so they go through `reqwest` directly rather than `http.rs`'s
//! ruma-typed `send()`.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// OAuth 2.0 authorization server metadata, as returned by a homeserver's
/// `/_matrix/client/v1/auth_metadata` endpoint (MSC2965). The real
/// response has more fields (`jwks_uri`, `scopes_supported`, ...); we only
/// pull out what this client needs. Unknown fields are ignored by default
/// (serde only rejects them under `#[serde(deny_unknown_fields)]`, which
/// we deliberately don't set here).
#[derive(Debug, Clone, Deserialize)]
pub struct AuthMetadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub registration_endpoint: Option<String>,
}

/// Check whether `homeserver` delegates authentication to an OAuth
/// 2.0/OIDC provider (MAS or similar), per MSC2965.
///
/// Returns `Ok(None)` if the endpoint 404s — the normal, expected signal
/// that this server still uses classic password login — and only
/// returns `Err` for a genuine network or parse failure.
pub async fn discover_auth_metadata(homeserver: &str) -> Result<Option<AuthMetadata>> {
    let url = format!(
        "{}/_matrix/client/v1/auth_metadata",
        homeserver.trim_end_matches('/')
    );
    let client = reqwest::Client::new();
    let resp = client
        .get(&url)
        .send()
        .await
        .context("auth_metadata request failed")?;

    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !resp.status().is_success() {
        anyhow::bail!("unexpected status {} from {url}", resp.status());
    }

    let metadata: AuthMetadata = resp
        .json()
        .await
        .context("failed to parse auth_metadata response")?;
    Ok(Some(metadata))
}

/// Request body for OAuth 2.0 Dynamic Client Registration (RFC7591, used
/// per MSC2966).
///
/// `application_type: "native"` + `token_endpoint_auth_method: "none"`
/// together mean: this is a *public* client — a native/CLI app can't keep
/// a client secret confidential, so instead of one it'll be secured by
/// PKCE during the authorization-code exchange (stage 3, not implemented
/// yet).
#[derive(Debug, Serialize)]
struct ClientRegistrationRequest<'a> {
    application_type: &'a str,
    client_name: &'a str,
    token_endpoint_auth_method: &'a str,
    grant_types: &'a [&'a str],
    redirect_uris: &'a [&'a str],
    response_types: &'a [&'a str],
}

#[derive(Debug, Deserialize)]
struct ClientRegistrationResponse {
    client_id: String,
}

/// Register `matrix-tui` as an OAuth client with the server's
/// `registration_endpoint`, and return the `client_id` it's assigned.
///
/// Real clients persist this and skip re-registering on future logins —
/// that persistence isn't wired up yet (stage 5). `redirect_uri` must
/// match exactly what's later sent in the authorization request (stage 3)
/// and the token exchange (stage 5); for a native app this is normally a
/// loopback address like `http://127.0.0.1:<port>/callback`.
pub async fn register_client(metadata: &AuthMetadata, redirect_uri: &str) -> Result<String> {
    let Some(registration_endpoint) = &metadata.registration_endpoint else {
        anyhow::bail!(
            "server's auth_metadata has no registration_endpoint — it may require a \
             pre-registered client_id instead of dynamic registration, which this client \
             doesn't support yet"
        );
    };

    let body = ClientRegistrationRequest {
        application_type: "native",
        client_name: "matrix-tui",
        token_endpoint_auth_method: "none",
        grant_types: &["authorization_code", "refresh_token"],
        redirect_uris: &[redirect_uri],
        response_types: &["code"],
    };

    let client = reqwest::Client::new();
    let resp = client
        .post(registration_endpoint)
        .json(&body)
        .send()
        .await
        .context("client registration request failed")?;

    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        anyhow::bail!("client registration failed ({status}): {text}");
    }

    let registered: ClientRegistrationResponse = resp
        .json()
        .await
        .context("failed to parse client registration response")?;
    Ok(registered.client_id)
}
