//! Turns a `ruma` request type into an actual HTTP call and back into the
//! matching response type.
//!
//! `ruma` deliberately does *not* ship an HTTP client — it only gives you
//! strongly-typed request/response structs and knows how to serialize a
//! request to an `http::Request<Vec<u8>>` and parse an `http::Response`
//! back into itself. Wiring that through an actual HTTP client (reqwest,
//! here) is exactly what `matrix-sdk` does internally, and it's the piece
//! you write yourself when you're building "from the ground up".

use anyhow::{anyhow, Result};
use ruma::api::auth_scheme::{AuthScheme, SendAccessToken};
use ruma::api::path_builder::PathBuilder;
use ruma::api::{IncomingResponse, MatrixVersion, OutgoingRequest, SupportedVersions};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::sync::RwLock;

pub struct HttpClient {
    client: reqwest::Client,
    homeserver: String,
    access_token: RwLock<Option<String>>,
}

impl HttpClient {
    pub fn new(homeserver: String) -> Self {
        Self {
            client: reqwest::Client::new(),
            homeserver,
            access_token: RwLock::new(None),
        }
    }

    pub fn set_access_token(&self, token: Option<String>) {
        *self.access_token.write().unwrap() = token;
    }

    pub fn homeserver(&self) -> &str {
        &self.homeserver
    }

    /// Send any ruma client-api request and get back its typed response.
    ///
    /// Bounded to endpoints whose path is selected by Matrix-version
    /// negotiation (`VersionHistory`/`SupportedVersions`) and whose auth is
    /// a plain access token (`SendAccessToken`) — which covers every
    /// endpoint this client actually calls (login, sync, keys/*,
    /// to-device, send). An endpoint using a fixed, unversioned path
    /// (ruma's `SinglePath`, `Input<'_> = ()`) wouldn't satisfy this bound
    /// and would need its own overload.
    pub async fn send<R>(&self, request: R) -> Result<R::IncomingResponse>
    where
        R: OutgoingRequest,
        for<'a> R::Authentication: AuthScheme<Input<'a> = SendAccessToken<'a>>,
        for<'a> R::PathBuilder: PathBuilder<Input<'a> = Cow<'a, SupportedVersions>>,
    {
        // Extract an owned copy in one expression so the (non-`Send`)
        // RwLockReadGuard drops immediately at the end of this statement —
        // never bound to a variable, so it can't get captured across the
        // `.await` further down and make this whole future non-`Send`.
        let token: Option<String> = self.access_token.read().unwrap().clone();
        let send_token = match token.as_deref() {
            Some(t) => SendAccessToken::IfRequired(t),
            None => SendAccessToken::None,
        };

        // We only rely on stable, long-established endpoints (login, sync,
        // send, keys/*, to-device, joined_members), so pinning an early
        // stable Matrix version here is fine — no need to negotiate.
        //
        // NOTE: if `SupportedVersions` turns out to be #[non_exhaustive]
        // (common in ruma), this struct literal will fail to compile with
        // a "cannot construct ... due to private fields" error — in that
        // case swap it for whatever constructor `cargo check`'s error
        // points at (likely `SupportedVersions::new(versions, features)`).
        let supported_versions = SupportedVersions {
            versions: BTreeSet::from([MatrixVersion::V1_1]),
            features: BTreeSet::new(),
        };
        let http_request = request
            .try_into_http_request::<Vec<u8>>(
                &self.homeserver,
                send_token,
                Cow::Owned(supported_versions),
            )
            .map_err(|e| anyhow!("failed to build request: {e}"))?;

        let (parts, body) = http_request.into_parts();
        let method =
            reqwest::Method::from_bytes(parts.method.as_str().as_bytes())?;
        let mut reqwest_req = self.client.request(method, parts.uri.to_string());
        for (name, value) in parts.headers.iter() {
            reqwest_req = reqwest_req.header(name.as_str(), value.as_bytes());
        }
        reqwest_req = reqwest_req.body(body);

        let resp = reqwest_req.send().await?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp.bytes().await?;

        let mut http_response_builder = http::Response::builder()
            .status(http::StatusCode::from_u16(status.as_u16())?);
        for (name, value) in headers.iter() {
            http_response_builder =
                http_response_builder.header(name.as_str(), value.as_bytes());
        }
        let http_response = http_response_builder.body(bytes.to_vec())?;

        R::IncomingResponse::try_from_http_response(http_response)
            .map_err(|e| anyhow!("server returned an error: {e}"))
    }
}
