//! Minimal Matrix E2EE: device identity, Olm 1:1 sessions (for sharing
//! room keys over to-device messages) and Megolm group sessions (for
//! encrypting/decrypting the actual room timeline).
//!
//! What this DOES do, faithfully:
//!   - Generates a real Olm identity (Curve25519 + Ed25519) via vodozemac,
//!     the same crypto library `matrix-sdk-crypto` uses.
//!   - Uploads device + one-time keys with `/keys/upload`.
//!   - Claims one-time keys and establishes real Olm sessions to share a
//!     Megolm session key with other devices in a room.
//!   - Encrypts outgoing messages with Megolm, decrypts incoming ones.
//!
//! What this deliberately DOESN'T do (left as TODOs for a v2):
//!   - Device verification / SAS / cross-signing. Every device we see in
//!     `/keys/query` is trusted on first use (TOFU) with no UI to check
//!     safety numbers. That's the single biggest gap vs. a real client.
//!   - Key backup / secret storage (so if you lose crypto.json, old
//!     messages become unreadable — same caveat Element gives you without
//!     backup enabled).
//!   - Persisting Megolm sessions across restarts (only the Olm *account*
//!     is persisted — see config.rs). A restart means waiting for keys to
//!     be re-shared before old-ish messages decrypt again.
//!   - Session rotation (outbound Megolm sessions live forever / until
//!     restart, rather than rotating after N messages or M hours).

use anyhow::{anyhow, Context, Result};
use ruma::{
    api::client::keys::{claim_keys, get_keys, upload_keys},
    api::client::to_device::send_event_to_device,
    encryption::{DeviceKeys as RumaDeviceKeys, OneTimeKey},
    events::{
        room::encrypted::{
            EncryptedEventScheme, MegolmV1AesSha2ContentInit, RoomEncryptedEventContent,
        },
        AnyToDeviceEventContent, ToDeviceEventType,
    },
    serde::Raw,
    to_device::DeviceIdOrAllDevices,
    DeviceKeyAlgorithm, DeviceKeyId, OneTimeKeyAlgorithm, OneTimeKeyId, OwnedDeviceId,
    OwnedOneTimeKeyId, OwnedRoomId, OwnedUserId, TransactionId, UserId,
};
use base64::Engine as _;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use vodozemac::olm::{Account, AccountPickle, OlmMessage, Session};
use vodozemac::megolm::{
    GroupSession, InboundGroupSession, MegolmMessage, SessionConfig as MegolmSessionConfig,
};
use vodozemac::{Curve25519PublicKey, Ed25519Signature};

use crate::config::{self, CryptoStore};
use crate::http::HttpClient;

/// One outbound (sending) Megolm session for a room, plus a rough
/// message counter used only to decide when it's worth rotating (unused
/// for now, see module docs).
struct OutboundSession {
    session: GroupSession,
    /// Devices we've already shared this session's key with.
    shared_with: HashSet<(OwnedUserId, OwnedDeviceId)>,
}

pub struct Crypto {
    user_id: OwnedUserId,
    device_id: OwnedDeviceId,
    account: Account,
    /// 1:1 Olm sessions, keyed by the other side's Curve25519 identity key
    /// (base64). Real clients track several sessions per device; we keep
    /// it to one for simplicity.
    olm_sessions: HashMap<String, Session>,
    /// Megolm sessions we're sending with, one per room.
    outbound: HashMap<OwnedRoomId, OutboundSession>,
    /// Megolm sessions we can decrypt with, keyed by (room, session_id).
    inbound: HashMap<(OwnedRoomId, String), InboundGroupSession>,
    /// Cached device keys from `/keys/query`, per user.
    device_cache: HashMap<OwnedUserId, HashMap<OwnedDeviceId, DeviceInfo>>,
}

#[derive(Clone)]
struct DeviceInfo {
    curve25519: Curve25519PublicKey,
    ed25519_key: String,
}

impl Crypto {
    /// Load a persisted identity, or create + persist a brand new one.
    pub fn load_or_create(user_id: OwnedUserId, device_id: OwnedDeviceId) -> Result<Self> {
        let account = match config::load_crypto_store()? {
            Some(CryptoStore { account_pickle, pickle_key }) => {
                let key_bytes = base64::engine::general_purpose::STANDARD.decode(pickle_key)
                    .context("bad pickle key encoding")?;
                let _key: [u8; 32] = key_bytes
                    .try_into()
                    .map_err(|_| anyhow!("pickle key was not 32 bytes"))?; // not yet used to encrypt the pickle — see module docs TODO
                let pickle: AccountPickle =
                    serde_json::from_slice(&base64::engine::general_purpose::STANDARD.decode(account_pickle)?)?;
                Account::from_pickle(pickle)
            }
            None => {
                let account = Account::new();
                let key: [u8; 32] = rand::random();
                let pickle = account.pickle();
                config::save_crypto_store(&CryptoStore {
                    account_pickle: base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&pickle)?),
                    pickle_key: base64::engine::general_purpose::STANDARD.encode(key),
                })?;
                account
            }
        };

        Ok(Self {
            user_id,
            device_id,
            account,
            olm_sessions: HashMap::new(),
            outbound: HashMap::new(),
            inbound: HashMap::new(),
            device_cache: HashMap::new(),
        })
    }

    pub fn curve25519(&self) -> Curve25519PublicKey {
        self.account.curve25519_key()
    }

    fn ed25519_signature_for(&self, canonical_json: &str) -> Ed25519Signature {
        self.account.sign(canonical_json)
    }

    /// Build and send `/keys/upload`: our device identity keys, signed,
    /// plus a batch of one-time keys for others to claim when they want
    /// to start an Olm session with us.
    pub async fn upload_identity_and_otks(&mut self, http: &HttpClient) -> Result<()> {
        let device_key_id_curve = DeviceKeyId::from_parts(
            DeviceKeyAlgorithm::Curve25519,
            self.device_id.as_ref(),
        );
        let device_key_id_ed = DeviceKeyId::from_parts(
            DeviceKeyAlgorithm::Ed25519,
            self.device_id.as_ref(),
        );

        let mut keys = HashMap::new();
        keys.insert(device_key_id_curve, self.account.curve25519_key().to_base64());
        keys.insert(device_key_id_ed.clone(), self.account.ed25519_key().to_base64());

        // Canonical JSON of the device-keys object (sans "signatures") is
        // what gets signed, per the Matrix spec's signing algorithm.
        let unsigned = json!({
            "algorithms": ["m.olm.v1.curve25519-aes-sha2", "m.megolm.v1.aes-sha2"],
            "device_id": self.device_id,
            "user_id": self.user_id,
            "keys": keys,
        });
        let canonical = ruma::canonical_json::to_canonical_value(&unsigned)?.to_string();
        let signature = self.ed25519_signature_for(&canonical);

        let mut signatures = HashMap::new();
        let mut inner = HashMap::new();
        inner.insert(device_key_id_ed, signature.to_base64());
        signatures.insert(self.user_id.clone(), inner);

        let device_keys: RumaDeviceKeys = serde_json::from_value(json!({
            "algorithms": ["m.olm.v1.curve25519-aes-sha2", "m.megolm.v1.aes-sha2"],
            "device_id": self.device_id,
            "user_id": self.user_id,
            "keys": keys,
            "signatures": signatures,
        }))?;

        // Generate a batch of one-time keys and sign each one (Matrix
        // requires "signed" one-time keys for Olm, not raw curve25519).
        self.account.generate_one_time_keys(20);
        let mut one_time_keys: BTreeMap<OwnedOneTimeKeyId, Raw<OneTimeKey>> = BTreeMap::new();
        for (key_id, key) in self.account.one_time_keys() {
            let key_id = OneTimeKeyId::from_parts(
                OneTimeKeyAlgorithm::SignedCurve25519,
                key_id.to_base64().as_str().into(),
            );
            let unsigned = json!({ "key": key.to_base64() });
            let canonical = ruma::canonical_json::to_canonical_value(&unsigned)?.to_string();
            let sig = self.ed25519_signature_for(&canonical);
            let mut sig_map = HashMap::new();
            let mut inner = HashMap::new();
            let ed_id = DeviceKeyId::from_parts(DeviceKeyAlgorithm::Ed25519, self.device_id.as_ref());
            inner.insert(ed_id, sig.to_base64());
            sig_map.insert(self.user_id.clone(), inner);
            let signed = json!({ "key": key.to_base64(), "signatures": sig_map });
            one_time_keys.insert(key_id, Raw::new(&signed)?.cast_unchecked());
        }

        let mut request = upload_keys::v3::Request::new();
        request.device_keys = Some(Raw::new(&device_keys)?);
        request.one_time_keys = one_time_keys;

        http.send(request).await?;
        self.account.mark_keys_as_published();
        self.persist()?;
        Ok(())
    }

    fn persist(&self) -> Result<()> {
        let pickle = self.account.pickle();
        let existing = config::load_crypto_store()?;
        let pickle_key = existing
            .map(|s| s.pickle_key)
            .context("pickle key vanished")?;
        config::save_crypto_store(&CryptoStore {
            account_pickle: base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&pickle)?),
            pickle_key,
        })?;
        Ok(())
    }

    /// Refresh our cache of a user's devices + their identity keys.
    pub async fn query_devices(
        &mut self,
        http: &HttpClient,
        users: &[OwnedUserId],
    ) -> Result<()> {
        let mut request = get_keys::v3::Request::new();
        for user in users {
            request.device_keys.insert(user.clone(), Vec::new());
        }
        let response = http.send(request).await?;

        for (user_id, devices) in response.device_keys {
            let mut entry = HashMap::new();
            for (device_id, raw_keys) in devices {
                let Ok(keys) = raw_keys.deserialize() else { continue };
                let curve_id =
                    DeviceKeyId::from_parts(DeviceKeyAlgorithm::Curve25519, device_id.as_ref());
                let ed_id =
                    DeviceKeyId::from_parts(DeviceKeyAlgorithm::Ed25519, device_id.as_ref());
                let (Some(curve_b64), Some(ed_b64)) =
                    (keys.keys.get(&curve_id), keys.keys.get(&ed_id))
                else {
                    continue;
                };
                let Ok(curve25519) = Curve25519PublicKey::from_base64(curve_b64) else {
                    continue;
                };
                // NOTE (TOFU): we're not verifying the ed25519 self-signature
                // on `keys` here before trusting it. A real client checks
                // `signatures[user_id][ed25519:device_id]` against the
                // device's own ed25519 key before caching it.
                entry.insert(
                    device_id,
                    DeviceInfo { curve25519, ed25519_key: ed_b64.to_string() },
                );
            }
            self.device_cache.insert(user_id, entry);
        }
        Ok(())
    }

    /// Make sure we have a working Megolm session for `room_id` and that
    /// every device belonging to `members` has been given the key over
    /// Olm, then encrypt `plaintext_content` with it. Returns the
    /// `m.room.encrypted` content to send.
    pub async fn encrypt_for_room(
        &mut self,
        http: &HttpClient,
        room_id: &OwnedRoomId,
        members: &HashSet<OwnedUserId>,
        event_type: &str,
        plaintext_content: Value,
    ) -> Result<RoomEncryptedEventContent> {
        if !self.outbound.contains_key(room_id) {
            let session = GroupSession::new(MegolmSessionConfig::version_1());
            self.outbound.insert(
                room_id.clone(),
                OutboundSession { session, shared_with: HashSet::new() },
            );
        }

        self.query_devices(http, &members.iter().cloned().collect::<Vec<_>>())
            .await?;
        self.share_room_key_if_needed(http, room_id, members).await?;

        let outbound = self.outbound.get_mut(room_id).unwrap();
        let payload = json!({
            "type": event_type,
            "content": plaintext_content,
            "room_id": room_id,
        });
        let ciphertext = outbound.session.encrypt(payload.to_string().as_bytes());

        Ok(RoomEncryptedEventContent::new(
            EncryptedEventScheme::MegolmV1AesSha2(
                MegolmV1AesSha2ContentInit {
                    ciphertext: ciphertext.to_base64(),
                    sender_key: self.account.curve25519_key().to_base64(),
                    session_id: outbound.session.session_id(),
                    device_id: self.device_id.clone(),
                }
                .into(),
            ),
            None,
        ))
    }

    /// Send our current outbound Megolm session key, Olm-encrypted, to
    /// any device in `members` we haven't already shared it with.
    async fn share_room_key_if_needed(
        &mut self,
        http: &HttpClient,
        room_id: &OwnedRoomId,
        members: &HashSet<OwnedUserId>,
    ) -> Result<()> {
        let (session_id, session_key_b64) = {
            let outbound = self.outbound.get(room_id).unwrap();
            (outbound.session.session_id(), outbound.session.session_key().to_base64())
        };

        let mut targets: Vec<(OwnedUserId, OwnedDeviceId, Curve25519PublicKey)> = Vec::new();
        for user in members {
            let Some(devices) = self.device_cache.get(user) else { continue };
            for (device_id, info) in devices {
                if device_id == &self.device_id && user == &self.user_id {
                    continue; // don't share with ourselves
                }
                let already = self
                    .outbound
                    .get(room_id)
                    .unwrap()
                    .shared_with
                    .contains(&(user.clone(), device_id.clone()));
                if !already {
                    targets.push((user.clone(), device_id.clone(), info.curve25519));
                }
            }
        }
        if targets.is_empty() {
            return Ok(());
        }

        // Claim one one-time key per target device that we don't already
        // have an Olm session with, so we can bootstrap a session.
        let mut wanted: BTreeMap<OwnedUserId, BTreeMap<OwnedDeviceId, OneTimeKeyAlgorithm>> =
            BTreeMap::new();
        for (user, device_id, curve) in &targets {
            if !self.olm_sessions.contains_key(&curve.to_base64()) {
                wanted
                    .entry(user.clone())
                    .or_default()
                    .insert(device_id.clone(), OneTimeKeyAlgorithm::SignedCurve25519);
            }
        }
        let claimed = if !wanted.is_empty() {
            let request = claim_keys::v3::Request::new(wanted);
            Some(http.send(request).await?)
        } else {
            None
        };

        let room_key_content = json!({
            "algorithm": "m.megolm.v1.aes-sha2",
            "room_id": room_id,
            "session_id": session_id,
            "session_key": session_key_b64,
        });

        let mut messages: BTreeMap<
            OwnedUserId,
            BTreeMap<DeviceIdOrAllDevices, Raw<AnyToDeviceEventContent>>,
        > = BTreeMap::new();

        for (user, device_id, curve) in &targets {
            let curve_key = curve.to_base64();
            if !self.olm_sessions.contains_key(&curve_key) {
                let Some(claimed) = &claimed else { continue };
                let Some(otk) = claimed
                    .one_time_keys
                    .get(user)
                    .and_then(|m| m.get(device_id))
                    // We only ever requested one algorithm per device, so
                    // there's at most one entry in this innermost map —
                    // grab it rather than indexing by a specific key ID.
                    .and_then(|by_key_id| by_key_id.values().next())
                else {
                    continue; // device had no OTKs left, skip for now
                };
                let key_b64 = match otk.deserialize_as::<Value>()? {
                    Value::Object(o) => o
                        .get("key")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                        .context("malformed one-time key")?,
                    _ => anyhow::bail!("malformed one-time key"),
                };
                let one_time_key = Curve25519PublicKey::from_base64(&key_b64)?;
                let session = self.account.create_outbound_session(
                    vodozemac::olm::SessionConfig::version_1(),
                    *curve,
                    one_time_key,
                )?; // vodozemac >=0.9: fallible (each step can need a fresh DH)
                self.olm_sessions.insert(curve_key.clone(), session);
            }

            let session = self.olm_sessions.get_mut(&curve_key).unwrap();
            let to_device_payload = json!({
                "type": "m.room_key",
                "content": room_key_content,
                "sender": self.user_id,
                "sender_device": self.device_id,
                "keys": { "ed25519": self.account.ed25519_key().to_base64() },
                "recipient": user,
                "recipient_keys": { "ed25519": "" },
            });
            let olm_message = session.encrypt(to_device_payload.to_string().as_bytes())?; // fallible since vodozemac 0.9; takes raw bytes
            let (msg_type, ciphertext_b64) = match olm_message {
                OlmMessage::PreKey(m) => (0u8, m.to_base64()),
                OlmMessage::Normal(m) => (1u8, m.to_base64()),
            };
            let encrypted_content = json!({
                "algorithm": "m.olm.v1.curve25519-aes-sha2",
                "sender_key": self.account.curve25519_key().to_base64(),
                "ciphertext": {
                    curve_key.clone(): { "type": msg_type, "body": ciphertext_b64 }
                }
            });

            messages
                .entry(user.clone())
                .or_default()
                .insert(
                    DeviceIdOrAllDevices::DeviceId(device_id.clone()),
                    Raw::new(&encrypted_content)?.cast_unchecked(), // hand-built JSON, not a typed AnyToDeviceEventContent
                );

            self.outbound
                .get_mut(room_id)
                .unwrap()
                .shared_with
                .insert((user.clone(), device_id.clone()));
        }

        if !messages.is_empty() {
            let txn_id = TransactionId::new();
            let request = send_event_to_device::v3::Request::new_raw(
                ToDeviceEventType::RoomEncrypted,
                txn_id,
                messages,
            );
            http.send(request).await?;
        }
        self.persist()?;
        Ok(())
    }

    /// Handle an incoming to-device event. If it's an Olm-encrypted
    /// `m.room_key`, decrypt it and store the resulting inbound Megolm
    /// session so we can read the room it belongs to.
    pub fn handle_to_device(&mut self, sender: &UserId, event_type: &str, content: &Value) {
        if event_type != "m.room.encrypted" {
            return;
        }
        let Some(sender_key_b64) = content.get("sender_key").and_then(|v| v.as_str()) else {
            return;
        };
        let Some(ciphertext) = content.get("ciphertext").and_then(|v| v.as_object()) else {
            return;
        };
        let our_key = self.account.curve25519_key().to_base64();
        let Some(entry) = ciphertext.get(&our_key) else {
            return; // not addressed to us
        };
        let Some(body) = entry.get("body").and_then(|v| v.as_str()) else { return };
        let msg_type = entry.get("type").and_then(|v| v.as_u64()).unwrap_or(1);

        let Ok(sender_curve) = Curve25519PublicKey::from_base64(sender_key_b64) else { return };

        let plaintext: Option<Vec<u8>> = (|| {
            if msg_type == 0 {
                // PreKey message: either continues an existing inbound
                // session or (more likely, first contact) creates one.
                let pre_key = vodozemac::olm::PreKeyMessage::from_base64(body).ok()?;
                let result = self
                    .account
                    .create_inbound_session(
                        vodozemac::olm::SessionConfig::version_1(),
                        sender_curve,
                        &pre_key,
                    ) // vodozemac >=0.9: SessionConfig is now a required first arg
                    .ok()?;
                self.olm_sessions
                    .insert(sender_key_b64.to_string(), result.session);
                Some(result.plaintext)
            } else {
                let session = self.olm_sessions.get_mut(sender_key_b64)?;
                let message = vodozemac::olm::Message::from_base64(body).ok()?;
                session.decrypt(&OlmMessage::Normal(message)).ok()
            }
        })();

        let Some(plaintext) = plaintext else { return };
        let Ok(inner) = serde_json::from_slice::<Value>(&plaintext) else { return };
        if inner.get("type").and_then(|v| v.as_str()) != Some("m.room_key") {
            return;
        }
        let Some(inner_content) = inner.get("content") else { return };
        let (Some(room_id), Some(session_id), Some(session_key)) = (
            inner_content.get("room_id").and_then(|v| v.as_str()),
            inner_content.get("session_id").and_then(|v| v.as_str()),
            inner_content.get("session_key").and_then(|v| v.as_str()),
        ) else {
            return;
        };
        let Ok(room_id) = OwnedRoomId::try_from(room_id) else { return };
        let Ok(key) = vodozemac::megolm::SessionKey::from_base64(session_key) else { return };
        let session = InboundGroupSession::new(&key, MegolmSessionConfig::version_1());
        self.inbound
            .insert((room_id, session_id.to_string()), session);
        let _ = sender; // sender identity isn't verified here (see TOFU note above)
        let _ = self.persist();
    }

    /// Decrypt a `m.room.encrypted` timeline event. Returns `None` if we
    /// don't (yet) have the session — normal right after joining, or if
    /// the key hasn't arrived over to-device yet.
    pub fn decrypt_room_event(
        &mut self,
        room_id: &OwnedRoomId,
        session_id: &str,
        ciphertext_b64: &str,
    ) -> Option<Value> {
        let session = self.inbound.get_mut(&(room_id.clone(), session_id.to_string()))?;
        let message = MegolmMessage::from_base64(ciphertext_b64).ok()?;
        let decrypted = session.decrypt(&message).ok()?;
        serde_json::from_slice(&decrypted.plaintext).ok()
    }
}
