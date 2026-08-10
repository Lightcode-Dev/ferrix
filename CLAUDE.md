# matrix-tui

A from-scratch Matrix client: TUI (ratatui) + direct Client-Server API
calls via `ruma` (types only, no HTTP client of its own — that's hand
rolled in `http.rs`) + real E2EE (Olm/Megolm) via `vodozemac`, the same
crypto library `matrix-sdk-crypto` uses.

This file exists because the code was written in a sandbox with no
working Rust toolchain (rustc 1.75, current `ruma` needs 1.89+), so
**nothing in this repo has been compiled yet.** It was written carefully
against docs/source lookups, but treat every API call as "probably
right, unverified" until `cargo check` says otherwise. That's the main
job here.

## First thing to do

```
cargo check
```

Fix errors top to bottom. Most likely failure points, in order of
suspicion:

1. **`upload_keys`, `get_keys`, `claim_keys`, `send_event_to_device`
   request construction in `crypto.rs`.** These are the least-verified
   part of the codebase — I confirmed the general shape of the ruma API
   (e.g. `Request::new(...)` constructor pattern, `sync_events::v3::Response`
   field names) but not the exact field names/types on these four. If
   something doesn't compile, it's probably here.
2. **vodozemac version drift.** Already hit and fixed once: as of
   vodozemac ~0.9+, `Account::create_outbound_session`,
   `Account::create_inbound_session`, and `Session::encrypt` (the Olm
   1:1 ones, not `GroupSession::encrypt`) became fallible (`Result`),
   and `create_inbound_session` gained a required `SessionConfig` first
   arg. If it's bumped again since, expect similar shape changes.
3. **`ruma` version drift generally.** Pinned to `"0.15"` in Cargo.toml
   (the version the ruma README currently cites as stable) but I saw
   evidence of 0.17 existing too. Bumping the pin is fine and probably
   a good idea — just re-check anything that touches `keys::*` and
   `to_device::*` afterward, that's where the API has moved most.
4. Type mismatches around `Raw<T>` — a lot of the crypto code builds
   `serde_json::Value` payloads by hand and wraps them in `Raw::new(&v)`.
   If `Raw` needs a concrete event-content type instead of `Value`
   somewhere, that's a fifteen-minute fix (deserialize into the right
   ruma type) not a design problem.

## OAuth2/MAS login (in progress)

The dev homeserver (`matrix.bigland.cc`) uses MAS (Matrix Authentication
Service) for OAuth2/OIDC-delegated auth — classic `m.login.password`
returns `404 M_UNRECOGNIZED` there, confirmed against the real server.
`src/oauth.rs` implements this staged, grounded in the real spec
(areweoidcyet.com's client implementation guide, MSC2965/2966/2964/2967):

- **Stage 1 (done):** `oauth::discover_auth_metadata` — `GET
  <homeserver>/_matrix/client/v1/auth_metadata`. `None` means the server
  uses classic password login (fall back to the existing flow); `Some`
  means OAuth is required and gives you `authorization_endpoint`,
  `token_endpoint`, `registration_endpoint`.
- **Stage 2 (done):** `oauth::register_client` — POSTs client metadata
  (`application_type: "native"`, `token_endpoint_auth_method: "none"` —
  a public client secured by PKCE, not a secret) to
  `registration_endpoint`, returns a `client_id`. Wired into
  `main.rs::interactive_login`, which now checks for OAuth before
  prompting for a password and bails with a clear message if discovery
  succeeds (since stages 3-5 aren't there yet to actually finish login).
- **Stage 3 (not started):** PKCE authorization request — generate
  `code_verifier`/`code_challenge` (S256), a random `state`, and a
  client-generated `device_id` (goes in the scope string:
  `urn:matrix:client:api:* urn:matrix:client:device:<device_id>` — this
  becomes the real Matrix device ID). Open the system browser
  (`xdg-open` or the `open` crate) to `authorization_endpoint` with
  `response_mode=query` (not `fragment` — our redirect target is a plain
  HTTP loopback listener, not a page that can read a URL fragment).
- **Stage 4 (not started):** local callback listener — one-shot HTTP
  server on `127.0.0.1:<port>` (raw `tokio::net::TcpListener` is enough,
  no need for a real HTTP server crate) waiting for the browser redirect
  to `/callback?code=...&state=...`; verify `state` matches before
  trusting `code`. `main.rs` currently hardcodes port 8765 for the
  redirect URI passed to `register_client` — stage 4 should pick a free
  port dynamically instead.
- **Stage 5 (not started):** token exchange + persistence — POST `code`,
  `code_verifier`, `redirect_uri`, `client_id`,
  `grant_type=authorization_code` to `token_endpoint` for
  `access_token`/`refresh_token`/`expires_in`. Persist `client_id` +
  `refresh_token` in `config.rs` (extend `Session` or add a parallel
  store) so future logins try a `refresh_token` grant first and skip the
  browser entirely unless the refresh token itself is expired/revoked.

None of this touches `http.rs`'s ruma-typed `send()` — OAuth calls are
plain REST via `reqwest` directly (see `oauth.rs`), since they're not
Matrix Client-Server API endpoints.

## Architecture

```
src/
  main.rs     entry point: login prompt, terminal setup/teardown, task wiring
  config.rs   session + crypto identity persistence (~/.local/share/matrix-tui or platform equiv)
  http.rs     generic transport: ruma request -> reqwest -> ruma response
  crypto.rs   Olm/Megolm via vodozemac — the core of the E2EE support
  sync.rs     the /sync long-poll loop, its own tokio task
  state.rs    shared in-memory state (rooms, timeline, input) behind a Mutex
  ui.rs       ratatui rendering, reads state only, never mutates it
  app.rs      event loop: tokio::select! over keyboard events + sync redraw pings
```

Data flow: `sync.rs` runs as a background tokio task, mutates
`Arc<Mutex<AppState>>` and `Arc<Mutex<Crypto>>`, and pings a
`tokio::sync::watch` channel after each `/sync` response. `app.rs`
`select!`s between that channel and a crossterm `EventStream` of
keyboard input, redrawing via `ui.rs` on either.

## What works (by design, pending compile-verification)

- Password login, session persistence.
- Real Olm device identity (Curve25519 + Ed25519), signed one-time keys
  uploaded via `/keys/upload`.
- `/sync` long-polling: room list, names, membership, plaintext and
  encrypted timeline messages.
- Sending in encrypted rooms: fetch members' devices (`/keys/query`),
  claim one-time keys for devices without an existing Olm session
  (`/keys/claim`), Olm-encrypt + share the Megolm session key
  (`/sendToDevice`), then Megolm-encrypt the message.
- Receiving: to-device `m.room_key` events get Olm-decrypted into
  inbound Megolm sessions; encrypted timeline events decrypt with them
  or show "unable to decrypt" if the key hasn't arrived yet.

## Known, deliberate gaps (not bugs — see comments in crypto.rs)

- **No device verification / cross-signing.** Every device from
  `/keys/query` is trusted on first use (TOFU), no safety-number check.
  Biggest thing missing vs. a real client — good candidate for the
  first real feature once this compiles and runs.
- Megolm sessions aren't persisted across restarts, only the Olm
  account is. A restart means waiting for keys to be re-shared.
- No session rotation, key backup, read receipts, typing notifications,
  or push rules.
- Login password prompt isn't masked.

## Local model notes

Dev machine: Arch Linux, 64GB RAM, 6GB VRAM. If working with a local
model via Ollama instead of a hosted one, on this hardware:

- `qwen3-coder:30b` — MoE, 30B total / ~3.3B active params, is the better fit for
  this RAM/VRAM ratio than a large dense model (the 32B dense models
  end up running almost entirely off system RAM anyway on 6GB VRAM).
  Try this first. (Note: the Ollama tag is just `30b`, not `30b-a3b` —
  the "A3B" naming is how Qwen/HF describe the architecture, Ollama's
  library doesn't use that suffix.)
- `qwen2.5-coder:7b` — fallback for fast, low-latency edits where deep
  reasoning about ruma/vodozemac API shape isn't needed.
- Whichever model is doing the work, treat any fix inside `crypto.rs`
  or `http.rs` with extra scrutiny — those touch the least-documented,
  fastest-moving APIs in the project (see "First thing to do" above),
  and a smaller/local model is more likely to produce a
  compiles-but-wrong fix there than in the rest of the codebase. Prefer
  checking the fix against the actual installed source
  (`~/.cargo/registry/src/.../vodozemac-*/src`, `ruma-*`) over trusting
  the diff on sight.

Invocation used for local models:

```bash
CLAUDE_CODE_MAX_CONTEXT_TOKENS=32768 claude --model qwen3-coder:30b --bare
```

`--bare` skips Claude Code's attribution header, which otherwise
invalidates the KV cache on local models and can make inference
dramatically slower (needs `ANTHROPIC_API_KEY` set to any placeholder
value since it also disables OAuth). Bump `CLAUDE_CODE_MAX_CONTEXT_TOKENS`
above 32768 only if context is getting truncated sooner than you'd
like — higher context costs real VRAM/RAM on this hardware, it's not
free just because the model supports it natively.

## Conventions for this project

- Walk through non-trivial code changes rather than just dropping a
  diff — explain what changed and why, especially in crypto.rs where
  correctness actually matters.
- Keep the E2EE simplifications (TOFU, no persistence of group
  sessions) as explicit, commented tradeoffs if they remain — don't
  quietly paper over them.
- Prefer fixing a wrong API call by reading the actual installed crate
  source (`~/.cargo/registry/src/.../vodozemac-*/src` or `ruma-*`) over
  guessing again — you have a real toolchain and `cargo doc --open`
  here, which is exactly what the previous pass didn't have.
