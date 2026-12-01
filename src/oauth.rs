//! Matrix's next-gen (OAuth2/OIDC-delegated) auth, staged per the real
//! spec (MSC2965/2966/2964/2967): server metadata discovery, dynamic
//! client registration, a PKCE authorization-code flow via the system
//! browser + a local callback listener, and token exchange/refresh. See
//! CLAUDE.md for how each stage maps to the functions below.
//!
//! These are plain OAuth2/REST calls, not Matrix Client-Server API calls,
//! so they go through `reqwest` directly rather than `http.rs`'s
//! ruma-typed `send()`.

use anyhow::{Context, Result};
use base64::Engine as _;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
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
    client_uri: &'a str,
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
        // Placeholder "homepage" URL for the client, per RFC7591 — most
        // servers don't fetch it, just require a syntactically valid URI.
        // Swap this for a real project URL if you put one up.
        client_uri: "https://bigland.cc/matrix-tui",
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

// ---------------------------------------------------------------------
// Stages 3-5: PKCE authorization request, local callback listener, and
// token exchange (+ refresh, for subsequent logins without a browser).
// ---------------------------------------------------------------------


/// Generate a cryptographically random string of `byte_len` random bytes,
/// base64url-encoded (no padding). Used for both the PKCE `code_verifier`
/// and the `state` parameter — both just need to be unguessable, not
/// human-readable.
fn random_url_safe(byte_len: usize) -> String {
    let mut bytes = vec![0u8; byte_len];
    rand::thread_rng().fill_bytes(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// A random, Matrix-valid device ID (uppercase alphanumeric, 10 chars —
/// the same shape Synapse generates for password logins). For the OAuth
/// flow *we* choose it, since it has to be embedded in the requested
/// scope (`urn:matrix:client:device:<id>`) before the server ever sees a
/// login attempt.
fn random_device_id() -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rng = rand::thread_rng();
    (0..10)
        .map(|_| CHARS[(rng.next_u32() as usize) % CHARS.len()] as char)
        .collect()
}

/// PKCE `code_challenge` (S256 method), derived from a `code_verifier`
/// per RFC7636: `BASE64URL(SHA256(code_verifier))`.
fn pkce_code_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
}


/// The result of a completed authorization-code + PKCE flow (stages 3-4):
/// everything needed to exchange the code for tokens in stage 5.
pub struct AuthorizationResult {
    pub code: String,
    pub code_verifier: String,
    pub device_id: String,
}

/// Stages 3-4: build the PKCE authorization request, open the system
/// browser to it, and block waiting for the local callback carrying the
/// authorization code.
///
/// `listener` must already be bound (so the caller can learn the actual
/// port and build a matching `redirect_uri` *before* calling
/// `register_client` — the same URI has to appear in registration, this
/// authorization request, and the token exchange).
pub async fn authorize(
    metadata: &AuthMetadata,
    client_id: &str,
    redirect_uri: &str,
    listener: tokio::net::TcpListener,
) -> Result<AuthorizationResult> {
    let code_verifier = random_url_safe(32);
    let code_challenge = pkce_code_challenge(&code_verifier);
    let state = random_url_safe(16);
    let device_id = random_device_id();

    let scope = format!("urn:matrix:client:api:* urn:matrix:client:device:{device_id}");

    let mut auth_url = reqwest::Url::parse(&metadata.authorization_endpoint)
        .context("invalid authorization_endpoint")?;
    auth_url
        .query_pairs_mut()
        // response_mode=query (not the spec's default "fragment") because
        // our redirect target is a raw local listener reading the request
        // line, not a page that can read a URL fragment client-side.
        .append_pair("response_type", "code")
        .append_pair("response_mode", "query")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", &scope)
        .append_pair("state", &state)
        .append_pair("code_challenge_method", "S256")
        .append_pair("code_challenge", &code_challenge);

    println!("Opening your browser to sign in. If it doesn't open automatically, visit:");
    println!("  {auth_url}");
    // Best-effort: if this fails silently, the user can still click/paste
    // the URL printed above. Linux-only for now (xdg-open) -- swap for
    // the `open` crate if cross-platform support is ever needed.
    let _ = std::process::Command::new("xdg-open").arg(auth_url.as_str()).spawn();

    let (mut stream, _) = listener
        .accept()
        .await
        .context("failed to accept the browser's redirect")?;

    let mut reader = tokio::io::BufReader::new(&mut stream);
    let mut request_line = String::new();
    tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut request_line)
        .await
        .context("failed to read the browser's redirect")?;

    // Request line looks like: "GET /callback?code=...&state=... HTTP/1.1"
    let path_and_query = request_line
        .split_whitespace()
        .nth(1)
        .context("malformed redirect request")?;
    let callback_url = reqwest::Url::parse(&format!("http://localhost{path_and_query}"))
        .context("failed to parse redirect query string")?;
    let params: HashMap<String, String> = callback_url.query_pairs().into_owned().collect();

    let response_body = if params.get("code").is_some() {
        "<html><body>Signed in — you can close this tab and return to the terminal.</body></html>"
    } else {
        "<html><body>Sign-in failed or was cancelled — you can close this tab.</body></html>"
    };
    let http_response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{}",
        response_body.len(),
        response_body
    );
    let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, http_response.as_bytes()).await;

    let returned_state = params.get("state").context("no state in redirect")?;
    if returned_state != &state {
        anyhow::bail!("state mismatch on OAuth redirect — possible CSRF, aborting");
    }
    let code = params
        .get("code")
        .context("no authorization code in redirect (sign-in may have been cancelled)")?
        .clone();

    Ok(AuthorizationResult { code, code_verifier, device_id })
}

/// A successful OAuth2 token response (RFC6749 §5.1) — same shape whether
/// it came from an authorization-code exchange or a refresh.
#[derive(Debug, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub refresh_token: Option<String>,
}

/// Stage 5: exchange an authorization code (from `authorize()`) for an
/// access token + refresh token.
pub async fn exchange_code_for_token(
    metadata: &AuthMetadata,
    client_id: &str,
    redirect_uri: &str,
    code: &str,
    code_verifier: &str,
) -> Result<TokenResponse> {
    let params = [
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("client_id", client_id),
        ("code_verifier", code_verifier),
    ];
    post_token_request(&metadata.token_endpoint, &params).await
}

/// Refresh an access token using a previously-issued refresh token,
/// skipping the browser entirely. Used on startup when a saved session
/// has OAuth credentials from a prior run.
pub async fn refresh_access_token(
    token_endpoint: &str,
    client_id: &str,
    refresh_token: &str,
) -> Result<TokenResponse> {
    let params = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
        ("client_id", client_id),
    ];
    post_token_request(token_endpoint, &params).await
}

async fn post_token_request(token_endpoint: &str, params: &[(&str, &str)]) -> Result<TokenResponse> {
    let client = reqwest::Client::new();
    let resp = client
        .post(token_endpoint)
        .form(&params)
        .send()
        .await
        .context("token request failed")?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        anyhow::bail!("token request failed ({status}): {text}");
    }
    resp.json().await.context("failed to parse token response")
}
