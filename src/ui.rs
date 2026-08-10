//! Everything ratatui: a left sidebar of rooms, a timeline on the right,
//! and a one-line compose box at the bottom. Pure rendering — this module
//! never mutates `AppState`, it only reads it.

use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, Paragraph, Wrap},
    Frame,
};

use crate::state::AppState;

pub fn draw(frame: &mut Frame, state: &AppState) {
    let area = frame.size();

    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(1), Constraint::Length(1)])
        .split(area);

    let main = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(24), Constraint::Min(1)])
        .split(outer[0]);

    draw_room_list(frame, main[0], state);
    draw_timeline(frame, main[1], state);
    draw_status(frame, outer[1], state);
}

fn draw_room_list(frame: &mut Frame, area: Rect, state: &AppState) {
    let items: Vec<ListItem> = state
        .room_order
        .iter()
        .enumerate()
        .map(|(i, room_id)| {
            let room = &state.rooms[room_id];
            let lock = if room.encrypted { "🔒 " } else { "" };
            let label = format!("{lock}{}", room.name);
            let style = if i == state.selected {
                Style::default().add_modifier(Modifier::REVERSED)
            } else {
                Style::default()
            };
            ListItem::new(label).style(style)
        })
        .collect();

    let list = List::new(items).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Rooms (↑/↓, Tab) "),
    );
    frame.render_widget(list, area);
}

fn draw_timeline(frame: &mut Frame, area: Rect, state: &AppState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(1), Constraint::Length(3)])
        .split(area);

    let title = state
        .selected_room_id()
        .map(|id| state.rooms[&id].name.clone())
        .unwrap_or_else(|| "no room selected".to_string());

    let lines: Vec<Line> = match state.selected_room_id() {
        Some(id) => state.rooms[&id]
            .timeline
            .iter()
            .map(|m| {
                let lock = if m.encrypted { "🔒 " } else { "" };
                Line::from(vec![
                    Span::styled(
                        format!("{lock}{}: ", m.sender),
                        Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(m.body.clone()),
                ])
            })
            .collect(),
        None => vec![Line::from("Pick a room on the left, or wait for sync to find one.")],
    };

    // Show the most recent messages that fit the pane.
    let visible_height = chunks[0].height.saturating_sub(2) as usize;
    let start = lines.len().saturating_sub(visible_height);
    let visible = lines[start..].to_vec();

    let timeline = Paragraph::new(visible)
        .wrap(Wrap { trim: true })
        .block(Block::default().borders(Borders::ALL).title(format!(" {title} ")));
    frame.render_widget(timeline, chunks[0]);

    let input = Paragraph::new(state.input.as_str())
        .block(Block::default().borders(Borders::ALL).title(" Message (Enter to send) "));
    frame.render_widget(input, chunks[1]);
}

fn draw_status(frame: &mut Frame, area: Rect, state: &AppState) {
    let text = if state.status.is_empty() {
        "Tab: switch room · Enter: send · Esc/Ctrl-C: quit".to_string()
    } else {
        state.status.clone()
    };
    frame.render_widget(Paragraph::new(text).style(Style::default().fg(Color::DarkGray)), area);
}
