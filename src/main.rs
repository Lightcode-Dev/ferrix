mod app;
mod config;
mod crypto;
mod http;
mod oauth;
mod state;
mod sync;
mod ui;

use anyhow::{Context, Result};
use crossterm::{
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{backend::CrosstermBackend, Terminal};
use ruma::api::client::{session::login, uiaa};
use std::io::{stdout, Write};
use std::sync::Arc;
use tokio::sync::{watch, Mutex};

use crate::config::Session;
use crate::crypto::Crypto;
use crate::http::HttpClient;
use crate::state::AppState;

#[tokio::main]
async fn main() -> Result<()> {
    // Log to a file, not stdout -- stdout belongs to the TUI once it starts.
    let data_dir = directories::ProjectDirs::from("cc", "bigland", "matrix-tui")
        .context("no home directory")?
        .data_dir()
        .to_path_buf();
    std::fs::create_dir_all(&data_dir)?;
    let file_appender = tracing_appender::rolling::never(&data_dir, "matrix-tui.log");
    let (non_blocking, _guard) = tracing_appender::non_blocking(file_appender);
    tracing_subscriber::fmt().with_writer(non_blocking).init();

    let session = match config::load_session()? {
        Some(s) => refresh_or_reuse_session(s).await?,
        None => interactive_login().await?,
    };

    let http = Arc::new(HttpClient::new(session.homeserver.clone()));
    http.set_access_token(Some(session.access_token.clone()));

    let mut crypto = Crypto::load_or_create(session.user_id.clone(), session.device_id.clone())?;
    crypto.upload_identity_and_otks(&http).await?;
    let crypto = Arc::new(Mutex::new(crypto));

    // Shared so the sync loop can refresh + persist a new access token
    // mid-session (OAuth tokens are short-lived) without main() knowing
    // about it.
    let session = Arc::new(Mutex::new(session));

    let state = Arc::new(Mutex::new(AppState::new()));
    let (redraw_tx, redraw_rx) = watch::channel(());

    let sync_handle = tokio::spawn(sync::run(
        http.clone(),
        state.clone(),
        crypto.clone(),
        session.clone(),
        redraw_tx,
    ));

    enable_raw_mode()?;
    let mut stdout_h = stdout();
    execute!(stdout_h, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout_h);
    let mut terminal = Terminal::new(backend)?;

    let result = app::run(&mut terminal, http, state, crypto, redraw_rx).await;

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    sync_handle.abort();

    result
}

/// Blocking stdin prompts, run before we take over the terminal for the
/// TUI. Password isn't masked -- good enough for a first pass; swap in the
/// `rpassword` crate if that bugs you.
async fn interactive_login() -> Result<Session> {
    let homeserver = prompt("Homeserver URL (e.g. https://matrix.org): ")?;

    // Stage 1: detect OAuth-delegated auth (MAS or similar) before
    // assuming classic password login will work. See oauth.rs and
    // CLAUDE.md for the staged plan.
    if let Some(metadata) = oauth::discover_auth_metadata(&homeserver).await? {
        println!("This server delegates authentication via OAuth2/OIDC.");
        println!("  issuer: {}", metadata.issuer);
        return oauth_login(homeserver, metadata).await;
    }

    let username = prompt("Username (localpart or full @user:server): ")?;
    let password = prompt("Password: ")?;

    let http = HttpClient::new(homeserver.clone());

    let identifier = uiaa::UserIdentifier::Matrix(uiaa::MatrixUserIdentifier::new(username));
    let login_info = login::v3::LoginInfo::Password(login::v3::Password::new(identifier, password));
    let mut request = login::v3::Request::new(login_info);
    request.initial_device_display_name = Some("matrix-tui".to_string());

    let response = http.send(request).await.context("login failed")?;

    let session = Session {
        homeserver,
        user_id: response.user_id,
        device_id: response.device_id,
        access_token: response.access_token,
        oauth: None,
    };
    config::save_session(&session)?;
    println!("Logged in as {} ({}).", session.user_id, session.device_id);
    Ok(session)
}

/// Stages 3-5: complete an OAuth2/OIDC login against a server whose
/// auth_metadata was already discovered (stage 1). Binds a loopback
/// listener first so the redirect_uri's port is known before
/// registration, since the same URI must appear in registration, the
/// authorization request, and the token exchange.
async fn oauth_login(homeserver: String, metadata: oauth::AuthMetadata) -> Result<Session> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .context("failed to bind a local port for the OAuth callback")?;
    let port = listener.local_addr()?.port();
    let redirect_uri = format!("http://127.0.0.1:{port}/callback");

    let client_id = oauth::register_client(&metadata, &redirect_uri).await?;

    let auth_result = oauth::authorize(&metadata, &client_id, &redirect_uri, listener).await?;

    let tokens = oauth::exchange_code_for_token(
        &metadata,
        &client_id,
        &redirect_uri,
        &auth_result.code,
        &auth_result.code_verifier,
    )
    .await?;

    // The token response doesn't include the mxid -- ask the server via
    // /whoami, same as any other authenticated request from here on.
    let http = HttpClient::new(homeserver.clone());
    http.set_access_token(Some(tokens.access_token.clone()));
    let whoami = http
        .send(ruma::api::client::account::whoami::v3::Request::new())
        .await
        .context("whoami failed after OAuth login")?;

    let device_id = whoami
        .device_id
        .unwrap_or_else(|| auth_result.device_id.clone().into());

    let session = Session {
        homeserver,
        user_id: whoami.user_id,
        device_id,
        access_token: tokens.access_token,
        oauth: Some(config::OAuthExtras {
            client_id,
            token_endpoint: metadata.token_endpoint.clone(),
            refresh_token: tokens
                .refresh_token
                .context("server didn't issue a refresh token")?,
        }),
    };
    config::save_session(&session)?;
    println!("Logged in as {} ({}) via OAuth.", session.user_id, session.device_id);
    Ok(session)
}

/// On startup, a saved OAuth session gets its access token refreshed
/// before use (tokens are typically short-lived) rather than reused
/// as-is. Falls back to a full interactive login if the refresh token
/// itself has expired or been revoked. Classic password sessions pass
/// through unchanged -- they don't expire the same way.
async fn refresh_or_reuse_session(session: Session) -> Result<Session> {
    let Some(oauth_extras) = &session.oauth else {
        return Ok(session);
    };

    match oauth::refresh_access_token(
        &oauth_extras.token_endpoint,
        &oauth_extras.client_id,
        &oauth_extras.refresh_token,
    )
    .await
    {
        Ok(tokens) => {
            let mut updated = session.clone();
            updated.access_token = tokens.access_token;
            if let Some(new_refresh_token) = tokens.refresh_token {
                updated.oauth.as_mut().unwrap().refresh_token = new_refresh_token;
            }
            config::save_session(&updated)?;
            Ok(updated)
        }
        Err(e) => {
            eprintln!("OAuth token refresh failed ({e}) -- signing in again.");
            interactive_login().await
        }
    }
}

fn prompt(label: &str) -> Result<String> {
    print!("{label}");
    stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_string())
}
