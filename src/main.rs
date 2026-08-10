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
        Some(s) => s,
        None => interactive_login().await?,
    };

    let http = Arc::new(HttpClient::new(session.homeserver.clone()));
    http.set_access_token(Some(session.access_token.clone()));

    let mut crypto = Crypto::load_or_create(session.user_id.clone(), session.device_id.clone())?;
    crypto.upload_identity_and_otks(&http).await?;
    let crypto = Arc::new(Mutex::new(crypto));

    let state = Arc::new(Mutex::new(AppState::new()));
    let (redraw_tx, redraw_rx) = watch::channel(());

    let sync_handle = tokio::spawn(sync::run(
        http.clone(),
        state.clone(),
        crypto.clone(),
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

    // Stage 1-2 checkpoint: detect OAuth-delegated auth (MAS or similar)
    // before assuming classic password login will work. See oauth.rs and
    // CLAUDE.md for the staged plan — stages 3-5 (the actual browser
    // flow) aren't wired up yet, so this branch currently stops after
    // proving discovery + registration succeed against the real server.
    if let Some(metadata) = oauth::discover_auth_metadata(&homeserver).await? {
        println!("This server delegates authentication via OAuth2/OIDC.");
        println!("  issuer:                 {}", metadata.issuer);
        println!("  authorization_endpoint: {}", metadata.authorization_endpoint);
        println!("  token_endpoint:         {}", metadata.token_endpoint);

        // Fixed for now; stage 4 (local callback listener) will pick a
        // free port dynamically instead of assuming this one is open.
        let redirect_uri = "http://127.0.0.1:8765/callback";
        let client_id = oauth::register_client(&metadata, redirect_uri).await?;
        println!("Registered as OAuth client: {client_id}");

        anyhow::bail!(
            "Discovery and dynamic registration succeeded, but the browser-based \
             authorization flow (PKCE request, local callback listener, token exchange) \
             isn't implemented yet — see CLAUDE.md for the remaining stages. This server \
             doesn't support the password login below, so there's no fallback to fall \
             back to yet."
        );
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
    };
    config::save_session(&session)?;
    println!("Logged in as {} ({}).", session.user_id, session.device_id);
    Ok(session)
}

fn prompt(label: &str) -> Result<String> {
    print!("{label}");
    stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_string())
}
