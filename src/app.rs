//! Ties everything together: reads keyboard events (via crossterm's async
//! `EventStream`) and redraw pings from the sync task (via a `watch`
//! channel) in a `tokio::select!` loop, and handles sending a message
//! when the user hits Enter.

use anyhow::Result;
use crossterm::event::{Event, EventStream, KeyCode, KeyModifiers};
use futures_util::StreamExt;
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use ruma::api::client::message::send_message_event;
use ruma::TransactionId;
use serde_json::json;
use std::sync::Arc;
use tokio::sync::{watch, Mutex};

use crate::crypto::Crypto;
use crate::http::HttpClient;
use crate::state::AppState;

pub async fn run(
    terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    http: Arc<HttpClient>,
    state: Arc<Mutex<AppState>>,
    crypto: Arc<Mutex<Crypto>>,
    mut redraw: watch::Receiver<()>,
) -> Result<()> {
    let mut events = EventStream::new();

    // Draw once immediately so the UI isn't blank while waiting on the
    // first /sync response.
    {
        let s = state.lock().await;
        terminal.draw(|f| crate::ui::draw(f, &s))?;
    }

    loop {
        tokio::select! {
            _ = redraw.changed() => {
                let s = state.lock().await;
                terminal.draw(|f| crate::ui::draw(f, &s))?;
            }
            maybe_event = events.next() => {
                let Some(Ok(event)) = maybe_event else { continue };
                if let Event::Key(key) = event {
                    if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
                        return Ok(());
                    }
                    let mut s = state.lock().await;
                    match key.code {
                        KeyCode::Esc => return Ok(()),
                        KeyCode::Tab | KeyCode::Down => {
                            if !s.room_order.is_empty() {
                                s.selected = (s.selected + 1) % s.room_order.len();
                            }
                        }
                        KeyCode::Up => {
                            if !s.room_order.is_empty() {
                                s.selected = s.selected.checked_sub(1).unwrap_or(s.room_order.len() - 1);
                            }
                        }
                        KeyCode::Char(c) => s.input.push(c),
                        KeyCode::Backspace => { s.input.pop(); }
                        KeyCode::Enter => {
                            let body = std::mem::take(&mut s.input);
                            let room_id = s.selected_room_id();
                            let encrypted = room_id.as_ref().map(|id| s.rooms[id].encrypted).unwrap_or(false);
                            let members = room_id.as_ref().map(|id| s.rooms[id].members.clone()).unwrap_or_default();
                            drop(s);
                            if let Some(room_id) = room_id {
                                if !body.is_empty() {
                                    if let Err(e) = send_message(&http, &crypto, &room_id, &members, encrypted, &body).await {
                                        let mut s = state.lock().await;
                                        s.status = format!("send failed: {e}");
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        // Cheap redraw after every handled key so typing feels responsive
        // even between sync ticks.
        let s = state.lock().await;
        terminal.draw(|f| crate::ui::draw(f, &s))?;
    }
}

async fn send_message(
    http: &HttpClient,
    crypto: &Mutex<Crypto>,
    room_id: &ruma::OwnedRoomId,
    members: &std::collections::HashSet<ruma::OwnedUserId>,
    encrypted: bool,
    body: &str,
) -> Result<()> {
    let txn_id = TransactionId::new();

    if encrypted {
        let plain = json!({ "msgtype": "m.text", "body": body });
        let mut c = crypto.lock().await;
        let content = c
            .encrypt_for_room(http, room_id, members, "m.room.message", plain)
            .await?;
        drop(c);
        let request = send_message_event::v3::Request::new_raw(
            room_id.to_owned(),
            txn_id,
            "m.room.encrypted".into(),
            ruma::serde::Raw::new(&content)?.cast(), // cast: Raw<T> -> Raw<AnyMessageLikeEventContent>, `new_raw` expects the umbrella type
        );
        http.send(request).await?;
    } else {
        let content = json!({ "msgtype": "m.text", "body": body });
        let request = send_message_event::v3::Request::new_raw(
            room_id.to_owned(),
            txn_id,
            "m.room.message".into(),
            ruma::serde::Raw::new(&content)?.cast_unchecked(), // hand-built JSON, not a typed AnyMessageLikeEventContent
        );
        http.send(request).await?;
    }
    Ok(())
}
