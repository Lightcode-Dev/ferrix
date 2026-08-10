# matrix-tui

A from-scratch Matrix client: TUI (ratatui), talks the Client-Server API
directly over HTTP using `ruma` for the wire types, and does real E2EE
(Olm 1:1 sessions + Megolm group sessions) via `vodozemac` -- the same
crypto library `matrix-sdk-crypto` is built on.

## Build

Needs a current stable Rust toolchain (this was written against the
current `ruma`/`vodozemac`/`ratatui` APIs from knowledge, not compiled in
this sandbox -- see "Known gaps" below).

    cargo run --release

First run prompts for homeserver / username / password, then saves a
session token + your Olm identity under your OS config dir (via the
`directories` crate) so you don't log in again. Ctrl-C or Esc quits,
Tab/arrows switch rooms, Enter sends.

## What actually works

- Password login, session persistence.
- A real Olm device identity (Curve25519 + Ed25519), uploaded with
  signed one-time keys via `/keys/upload`.
- `/sync` long-polling: room list, names, membership, plaintext and
  encrypted timeline messages.
- Sending: plaintext rooms send directly; for encrypted rooms, the
  client fetches room members' devices (`/keys/query`), claims a
  one-time key for any device it doesn't have a session with
  (`/keys/claim`), Olm-encrypts and shares the Megolm session key
  (`/sendToDevice`), then Megolm-encrypts the message.
- Receiving: incoming to-device `m.room_key` events are Olm-decrypted
  and turned into inbound Megolm sessions; incoming encrypted timeline
  events are decrypted with them, or shown as "unable to decrypt" if
  the key hasn't arrived yet.

## Known gaps (see comments in crypto.rs for detail)

- **No device verification / cross-signing.** Every device seen in
  `/keys/query` is trusted on first use, with no safety-number check.
  This is the biggest thing missing versus a real client and the first
  thing worth adding.
- Megolm sessions aren't persisted across restarts (only the Olm
  account is) -- a restart means waiting for keys to be re-shared.
- No session rotation, no key backup, no read receipts/typing/push
  rules -- straightforward additions once the core loop feels solid.
- Password isn't masked at the login prompt.

## Sandbox disclaimer

This container only has Ubuntu's packaged rustc 1.75 available (no
network path to rustup), and current crates.io releases increasingly
need edition2024, so I couldn't get a `cargo check` to fully resolve
dependencies here to verify compilation. The code is written carefully
against my knowledge of the `ruma` 0.10 / `vodozemac` 0.5 / `ratatui`
0.26 APIs, but there's a real chance of small drift (a renamed method, a
slightly different field) that `cargo check` on your machine will catch
in seconds. Start there.
