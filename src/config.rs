//! On-disk persistence for the login session and the Olm identity.
//!
//! Two things get saved between runs:
//!   1. The Matrix session (homeserver, user id, device id, access token) —
//!      so you don't have to log in every time.
//!   2. The pickled vodozemac `Account` — this IS your device's E2EE
//!      identity. If you lose it, other devices can no longer decrypt
//!      history they encrypted to your old identity, and you look like a
//!      brand-new (unverified) device to everyone else.
//!
//! NOTE: for simplicity the pickle key lives on disk next to the pickle
//! itself (file permissions 0600). A real client should put that key in
//! the OS keyring instead. Also: only the Olm *account* is persisted here,
//! not the Megolm in/outbound group sessions — those live in memory only
//! for this proof-of-concept, so decrypting old messages after a restart
//! depends on the sender re-sharing keys. See crypto.rs for more on this
//! tradeoff.

use anyhow::{Context, Result};
use directories::ProjectDirs;
use ruma::{OwnedDeviceId, OwnedUserId};
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub homeserver: String,
    pub user_id: OwnedUserId,
    pub device_id: OwnedDeviceId,
    pub access_token: String,
    /// Present only for OAuth2/OIDC-delegated logins (MAS or similar).
    /// `#[serde(default)]` so session.json files saved before this field
    /// existed (classic password logins) still deserialize fine.
    #[serde(default)]
    pub oauth: Option<OAuthExtras>,
}

/// Enough to refresh an OAuth session on startup without reopening the
/// browser: the client_id we registered as, the token_endpoint to refresh
/// against, and the refresh_token itself.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthExtras {
    pub client_id: String,
    pub token_endpoint: String,
    pub refresh_token: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CryptoStore {
    /// Base64 (standard, no padding) of the pickled vodozemac Account.
    pub account_pickle: String,
    /// The pickle key, base64-encoded. See module docs re: keyring.
    pub pickle_key: String,
}

fn project_dirs() -> Result<ProjectDirs> {
    ProjectDirs::from("cc", "bigland", "matrix-tui")
        .context("could not determine a home directory to store config in")
}

fn data_dir() -> Result<PathBuf> {
    let dirs = project_dirs()?;
    let dir = dirs.data_dir().to_path_buf();
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn session_path() -> Result<PathBuf> {
    Ok(data_dir()?.join("session.json"))
}

fn crypto_path() -> Result<PathBuf> {
    Ok(data_dir()?.join("crypto.json"))
}

fn write_private(path: &PathBuf, contents: &str) -> Result<()> {
    fs::write(path, contents)?;
    // Best-effort tighten permissions; these files hold the access token
    // and the E2EE identity key, so no group/world read.
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_mode(0o600);
    fs::set_permissions(path, perms)?;
    Ok(())
}

pub fn load_session() -> Result<Option<Session>> {
    let path = session_path()?;
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(path)?;
    Ok(Some(serde_json::from_str(&raw)?))
}

pub fn save_session(session: &Session) -> Result<()> {
    let path = session_path()?;
    write_private(&path, &serde_json::to_string_pretty(session)?)
}

pub fn load_crypto_store() -> Result<Option<CryptoStore>> {
    let path = crypto_path()?;
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(path)?;
    Ok(Some(serde_json::from_str(&raw)?))
}

pub fn save_crypto_store(store: &CryptoStore) -> Result<()> {
    let path = crypto_path()?;
    write_private(&path, &serde_json::to_string_pretty(store)?)
}
