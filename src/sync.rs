//! The `/sync` loop. Runs as its own tokio task, mutates the shared
//! `AppState`/`Crypto` behind their mutexes, and pings a channel so the UI
//! knows to redraw. This is the same long-polling pattern every Matrix
//! client uses: send `/sync` with the last `next_batch` token (empty on
//! first run), get back everything new, loop.

use ruma::api::client::sync::sync_events;
use ruma::serde::Raw;
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{watch, Mutex};

use crate::config::{self, Session};
use crate::crypto::Crypto;
use crate::http::HttpClient;
use crate::oauth;
use crate::state::{AppState, DisplayMessage, RoomState};

/// Crude but effective: ruma's error `Display` includes the Matrix
/// errcode (e.g. "[401 / M_UNKNOWN_TOKEN] Token is not active"), and
/// there's no structured errcode surfaced through `http.rs`'s
/// `anyhow::Error` today. Matching on the string is a shortcut that
/// works now; a cleaner fix would have `http.rs` return a typed error
/// exposing the errcode directly.
fn looks_like_expired_token(e: &anyhow::Error) -> bool {
    let s = e.to_string();
    s.contains("M_UNKNOWN_TOKEN") || s.contains("M_MISSING_TOKEN")
}

pub async fn run(
    http: Arc<HttpClient>,
    state: Arc<Mutex<AppState>>,
    crypto: Arc<Mutex<Crypto>>,
    session: Arc<Mutex<Session>>,
    redraw: watch::Sender<()>,
) {
    let mut since: Option<String> = None;
    loop {
        let mut request = sync_events::v3::Request::new();
        request.since = since.clone();
        request.timeout = Some(Duration::from_secs(25));
        // First sync: no `since` token, so don't block for 25s waiting for
        // something that isn't there yet.
        if since.is_none() {
            request.timeout = None;
        }

        let response = match http.send(request).await {
            Ok(r) => r,
            Err(e) if looks_like_expired_token(&e) => {
                match try_refresh(&http, &session).await {
                    Ok(()) => {
                        // Retry immediately with the new token instead of
                        // sleeping — the cause is fixed, no need to wait.
                        continue;
                    }
                    Err(refresh_err) => {
                        let mut s = state.lock().await;
                        s.status = format!(
                            "session expired and refresh failed ({refresh_err}) — \
                             restart matrix-tui to sign in again"
                        );
                        drop(s);
                        let _ = redraw.send(());
                        // Refresh token is likely dead too at this point;
                        // back off harder so this doesn't spam the token
                        // endpoint while waiting for a restart.
                        tokio::time::sleep(Duration::from_secs(30)).await;
                        continue;
                    }
                }
            }
            Err(e) => {
                let mut s = state.lock().await;
                s.status = format!("sync error: {e} — retrying");
                drop(s);
                let _ = redraw.send(());
                tokio::time::sleep(Duration::from_secs(3)).await;
                continue;
            }
        };


        since = Some(response.next_batch.clone());

        // --- to-device events first: these carry Megolm room keys ---
        {
            let mut c = crypto.lock().await;
            for raw in &response.to_device.events {
                let Ok(value) = raw.deserialize_as::<Value>() else { continue };
                let Some(sender) = value.get("sender").and_then(|v| v.as_str()) else {
                    continue;
                };
                let Ok(sender) = ruma::UserId::parse(sender) else { continue };
                let event_type = value
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                let content = value.get("content").cloned().unwrap_or_default();
                c.handle_to_device(&sender, event_type, &content);
            }
        }

        // --- joined rooms: state (for the display name) + timeline ---
        {
            let mut s = state.lock().await;
            let mut c = crypto.lock().await;

            for (room_id, joined) in &response.rooms.join {
                let room = s
                    .rooms
                    .entry(room_id.clone())
                    .or_insert_with(|| RoomState::new(room_id.clone()));

                // `state` holds events before the timeline slice (room
                // name, encryption flag, membership at that point);
                // `timeline.events` can *also* contain state events
                // interleaved with messages, so we run both passes over
                // both — `apply_state_event` is a no-op for message events.
                // `state` is `Before(StateEvents)` unless the request set
                // `use_state_after` (ours doesn't, so it's always
                // `Before`) — non_exhaustive, so a wildcard arm is
                // required even though only one variant is reachable here.
                let state_events: &[Raw<_>] = match &joined.state {
                    ruma::api::client::sync::sync_events::v3::State::Before(s)
                    | ruma::api::client::sync::sync_events::v3::State::After(s) => &s.events,
                    _ => &[],
                };
                for raw in state_events {
                    apply_state_event(room, raw);
                }
                for raw in &joined.timeline.events {
                    apply_state_event(room, raw);
                    apply_timeline_event(room, raw, &mut c);
                }
                if !s.room_order.contains(room_id) {
                    s.room_order.push(room_id.clone());
                }
            }

            for (room_id, _left) in &response.rooms.leave {
                s.rooms.remove(room_id);
                s.room_order.retain(|r| r != room_id);
            }

            if s.status.starts_with("sync error") || s.status == "connecting…" {
                s.status.clear();
            }
        }

        let _ = redraw.send(());
    }
}

/// Refresh the access token for an OAuth-based session using its
/// refresh_token, update both the persisted session and the live
/// `HttpClient`'s in-memory token, and return `Err` if the session isn't
/// OAuth-based at all (nothing to refresh) or the refresh itself fails
/// (refresh token expired/revoked too — needs a full interactive login,
/// which can't happen from here while the TUI owns the terminal).
async fn try_refresh(http: &HttpClient, session: &Mutex<Session>) -> anyhow::Result<()> {
    let mut s = session.lock().await;
    let oauth_extras = s
        .oauth
        .clone()
        .ok_or_else(|| anyhow::anyhow!("this session isn't OAuth-based, nothing to refresh"))?;

    let tokens = oauth::refresh_access_token(
        &oauth_extras.token_endpoint,
        &oauth_extras.client_id,
        &oauth_extras.refresh_token,
    )
    .await?;

    s.access_token = tokens.access_token.clone();
    if let Some(new_refresh_token) = tokens.refresh_token {
        s.oauth.as_mut().unwrap().refresh_token = new_refresh_token;
    }
    config::save_session(&s)?;
    http.set_access_token(Some(tokens.access_token));
    Ok(())
}

fn apply_state_event<T>(room: &mut RoomState, raw: &Raw<T>) {
    let Ok(value) = raw.deserialize_as::<Value>() else { return };
    let event_type = value.get("type").and_then(|v| v.as_str()).unwrap_or_default();
    match event_type {
        "m.room.name" => {
            if let Some(name) = value
                .get("content")
                .and_then(|c| c.get("name"))
                .and_then(|v| v.as_str())
            {
                room.name = name.to_string();
            }
        }
        "m.room.encryption" => {
            room.encrypted = true;
        }
        "m.room.member" => {
            if let Some(state_key) = value.get("state_key").and_then(|v| v.as_str()) {
                if let Ok(user_id) = ruma::UserId::parse(state_key) {
                    let membership = value
                        .get("content")
                        .and_then(|c| c.get("membership"))
                        .and_then(|v| v.as_str());
                    match membership {
                        Some("join") | Some("invite") => {
                            room.members.insert(user_id);
                        }
                        _ => {
                            room.members.remove(&user_id);
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

fn apply_timeline_event<T>(room: &mut RoomState, raw: &Raw<T>, crypto: &mut Crypto) {
    let Ok(value) = raw.deserialize_as::<Value>() else { return };
    let event_type = value.get("type").and_then(|v| v.as_str()).unwrap_or_default();
    let Some(sender) = value.get("sender").and_then(|v| v.as_str()) else { return };
    let Ok(sender) = ruma::UserId::parse(sender).map(|u| u.to_owned()) else { return };
    let ts = value
        .get("origin_server_ts")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);

    match event_type {
        "m.room.message" => {
            let body = value
                .get("content")
                .and_then(|c| c.get("body"))
                .and_then(|v| v.as_str())
                .unwrap_or("<no body>")
                .to_string();
            room.timeline.push(DisplayMessage { sender, body, encrypted: false, ts });
        }
        "m.room.encrypted" => {
            let content = value.get("content").cloned().unwrap_or_default();
            let (Some(session_id), Some(ciphertext)) = (
                content.get("session_id").and_then(|v| v.as_str()),
                content.get("ciphertext").and_then(|v| v.as_str()),
            ) else {
                return;
            };
            let decrypted = crypto.decrypt_room_event(&room.room_id, session_id, ciphertext);
            let body = match decrypted {
                Some(inner) => inner
                    .get("content")
                    .and_then(|c| c.get("body"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("<empty>")
                    .to_string(),
                None => "🔒 unable to decrypt (waiting for keys)".to_string(),
            };
            room.timeline.push(DisplayMessage { sender, body, encrypted: true, ts });
        }
        _ => {}
    }
}
