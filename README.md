# matrix-tui

A from-scratch Matrix client: TUI (ratatui), talks the Client-Server API
directly over HTTP using `ruma` for the wire types, and does real E2EE
(Olm 1:1 sessions + Megolm group sessions) via `vodozemac` — the same
crypto library `matrix-sdk-crypto` is built on.

## Status

Compiles cleanly (verified against a real `rustc 1.97` toolchain — see
`CLAUDE.md` for the debugging trail if you're curious how many rounds of
`ruma` API drift that took). Login + discovery work end-to-end against a
real homeserver. The sync loop, room list, and E2EE send/receive haven't
been exercised against a live account yet — that's the next milestone,
not something to assume works just because it compiles.

## Build

Needs a current stable Rust toolchain (current `ruma` requires 1.89+).

    cargo run --release

First run prompts for a homeserver URL, then:

- **Classic password login** — prompts for username/password, saves a
  session token + your Olm identity under your OS config dir (via the
  `directories` crate) so you don't log in again.
- **OAuth2/OIDC-delegated servers** (MAS or similar, e.g. Matrix.org's
  current setup) — detected automatically via `/_matrix/client/v1/auth_metadata`
  (MSC2965). Only discovery + dynamic client registration are implemented
  so far (see "OAuth2/MAS login" below); the actual browser-based sign-in
  isn't wired up yet, so login against these servers currently stops
  after confirming those two steps succeed.

Once logged in: Ctrl-C or Esc quits, Tab/arrows switch rooms, Enter sends.

## What works

- Password login, session persistence.
- OAuth2/OIDC discovery (MSC2965) and dynamic client registration
  (MSC2966) — see `src/oauth.rs`.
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

## OAuth2/MAS login (in progress)

Staged per the real spec (MSC2965/2966/2964/2967):

1. **Discovery** (done) — detect whether a homeserver delegates auth to
   an OAuth2/OIDC provider.
2. **Dynamic client registration** (done) — register as a public client
   (PKCE, no client secret) and get a `client_id`.
3. **PKCE authorization request** (not started) — open the system
   browser to sign in.
4. **Local callback listener** (not started) — catch the browser
   redirect with the authorization code.
5. **Token exchange + persistence** (not started) — trade the code for
   an access/refresh token, persist the refresh token so future logins
   skip the browser.

See `CLAUDE.md` for the full breakdown of each stage.

## Known gaps (see comments in crypto.rs for detail)

- **No device verification / cross-signing.** Every device seen in
  `/keys/query` is trusted on first use, with no safety-number check.
  This is the biggest thing missing versus a real client.
- Megolm sessions aren't persisted across restarts (only the Olm
  account is) — a restart means waiting for keys to be re-shared.
- No session rotation, no key backup, no read receipts/typing/push
  rules — straightforward additions once the core loop is validated
  end-to-end.
- Password isn't masked at the login prompt.
- OAuth2 login (see above) stops after stage 2 for now.
