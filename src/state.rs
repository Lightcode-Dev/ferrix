//! The state shared between the sync task and the UI/input loop, behind
//! a `tokio::sync::Mutex` (see main.rs). Kept deliberately dumb — plain
//! data, no behaviour — so both sides can reason about it easily.

use ruma::{OwnedRoomId, OwnedUserId};
use std::collections::{HashSet, BTreeMap};

pub struct DisplayMessage {
    pub sender: OwnedUserId,
    pub body: String,
    pub encrypted: bool,
    pub ts: u64,
}

pub struct RoomState {
    pub room_id: OwnedRoomId,
    pub name: String,
    pub encrypted: bool,
    pub timeline: Vec<DisplayMessage>,
    pub members: HashSet<OwnedUserId>,
}

impl RoomState {
    pub fn new(room_id: OwnedRoomId) -> Self {
        let name = room_id.to_string();
        Self { room_id, name, encrypted: false, timeline: Vec::new(), members: HashSet::new() }
    }
}

pub struct AppState {
    pub rooms: BTreeMap<OwnedRoomId, RoomState>,
    /// Display order (rooms as they were first seen in sync).
    pub room_order: Vec<OwnedRoomId>,
    pub selected: usize,
    pub input: String,
    pub status: String,
}

impl AppState {
    pub fn new() -> Self {
        Self {
            rooms: BTreeMap::new(),
            room_order: Vec::new(),
            selected: 0,
            input: String::new(),
            status: "connecting…".to_string(),
        }
    }

    pub fn selected_room_id(&self) -> Option<OwnedRoomId> {
        self.room_order.get(self.selected).cloned()
    }
}
