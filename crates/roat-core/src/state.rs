use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use xsro_rs::{EnvelopeV3, RecipientPublic, SignerPublic};

use crate::identity::ContactCard;

#[derive(Clone, Serialize, Deserialize)]
pub struct Contact {
    pub userid: String,
    pub name: String,
    pub recipient_public: RecipientPublic,
    pub signer_public: SignerPublic,
    /// True when this contact was created from a group descriptor / friend
    /// request we sent and the other side has not accepted yet.
    #[serde(default)]
    pub pending: bool,
    /// Their profile picture (JPEG, base64url) from their contact card, if shared.
    #[serde(default)]
    pub pic_b64: String,
}

impl Contact {
    pub fn from_card(card: ContactCard, petname: String) -> Self {
        Self {
            userid: card.userid,
            name: if petname.is_empty() {
                card.name.unwrap_or_default()
            } else {
                petname
            },
            recipient_public: card.recipient_public,
            signer_public: card.signer_public,
            pending: false,
            pic_b64: card.pic_b64.clone(),
        }
    }
    pub fn recipient_key_id(&self) -> String {
        self.recipient_public.key_id()
    }
    pub fn sender_key_id(&self) -> String {
        self.signer_public.key_id()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct GroupMember {
    pub userid: String,
    pub recipient_public: RecipientPublic,
    pub signer_public: SignerPublic,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pic_b64: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct GroupDescriptor {
    pub group_id: String,
    pub name: String,
    pub owner_userid: String,
    pub owner_signer_public: SignerPublic,
    pub revision: u64,
    pub created_ms: u64,
    pub members: Vec<GroupMember>,
    #[serde(default)]
    pub sig_ed_b64: String,
    #[serde(default)]
    pub sig_pq_b64: String,
}

impl GroupDescriptor {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut clone = self.clone();
        clone.sig_ed_b64 = String::new();
        clone.sig_pq_b64 = String::new();
        // Profile pics are excluded from the signed bytes so older clients
        // (whose member struct has no pic field) still verify descriptors.
        for m in clone.members.iter_mut() {
            m.pic_b64.clear();
        }
        serde_json::to_vec(&clone).expect("descriptor json")
    }
    pub fn member(&self, userid: &str) -> Option<&GroupMember> {
        self.members.iter().find(|m| m.userid == userid)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct GroupState {
    pub descriptor: GroupDescriptor,
    pub accepted: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct FileData {
    pub name: String,
    pub mime: String,
    pub size: u64,
    pub data_b64: String,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct HistoryMsg {
    pub id: String,
    pub dir: String, // "in" | "out" | "sys"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_userid: Option<String>,
    pub ts: u64,
    pub body: String,
    #[serde(default)]
    pub delivered: bool,
    #[serde(default)]
    pub sent: bool,
    #[serde(default)]
    pub read: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<FileData>,
    #[serde(default)]
    pub reactions: BTreeMap<String, String>,
    #[serde(default)]
    pub edited: bool,
    #[serde(default)]
    pub deleted: bool,
    /// User IDs mentioned with @ in this message (for highlight/notify).
    #[serde(default)]
    pub mentions: Vec<String>,
    /// User IDs who have read this (outgoing) message, from sealed receipts.
    #[serde(default)]
    pub read_by: Vec<String>,
    /// Local-only star (saved message). Never sent over the wire.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub starred: bool,
}

/// An inbound friend request: the sender's full contact card, received in a
/// sealed `friend_request` DM, waiting for Accept/Decline in the UI.
#[derive(Clone, Serialize, Deserialize)]
pub struct FriendRequest {
    pub userid: String,
    pub name: String,
    pub card: ContactCard,
    #[serde(default)]
    pub ts: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct OutboxEntry {
    pub id: String,
    pub to_userid: String,
    pub envelope: EnvelopeV3,
    #[serde(default)]
    pub attempts: u32,
    /// Earliest next delivery attempt (epoch ms); 0 = now.
    #[serde(default)]
    pub next_attempt_ms: u64,
    /// History message id to mark delivered once the relay accepts this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_id: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ServerGroupRef {
    pub group_id: String,
    pub name: String,
    /// Optional sidebar category header inside the server ("" = uncategorized).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub category: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ServerDescriptor {
    /// Wire name stays "rack_id": descriptors are owner-signed over their
    /// JSON bytes, so renaming the key would break verification of every
    /// descriptor minted by older clients.
    #[serde(rename = "rack_id")]
    pub server_id: String,
    pub name: String,
    pub owner_userid: String,
    pub owner_signer_public: SignerPublic,
    pub revision: u64,
    pub created_ms: u64,
    pub members: Vec<GroupMember>,
    pub groups: Vec<ServerGroupRef>,
    /// Server picture (JPEG, base64url). Excluded from signed bytes (like
    /// member pics) so older clients still verify; only the owner-bound
    /// envelope sender can set it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pic_b64: String,
    /// Server description. Also excluded from signed bytes for old-client
    /// verification; owner-bound sender only.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// Channel opened when the server header is clicked ("" = none).
    /// Unsigned like pic/description for old-client verification.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub default_group_id: String,
    #[serde(default)]
    pub sig_ed_b64: String,
    #[serde(default)]
    pub sig_pq_b64: String,
}

impl ServerDescriptor {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut clone = self.clone();
        clone.sig_ed_b64 = String::new();
        clone.sig_pq_b64 = String::new();
        // Member pics ride along unsigned (see GroupDescriptor): old clients
        // verify these descriptors without knowing the pic field. Server
        // pic/description follow the same rule.
        for m in clone.members.iter_mut() {
            m.pic_b64.clear();
        }
        clone.pic_b64.clear();
        clone.description.clear();
        clone.default_group_id.clear();
        for g in clone.groups.iter_mut() {
            g.category.clear();
        }
        serde_json::to_vec(&clone).expect("server descriptor json")
    }
    pub fn member(&self, userid: &str) -> Option<&GroupMember> {
        self.members.iter().find(|m| m.userid == userid)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ServerState {
    pub descriptor: ServerDescriptor,
    pub accepted: bool,
}

/// A pasteable group/server invitation: the (pic-stripped, owner-signed)
/// descriptor plus the relay node addresses the inviter uses, so redeeming
/// bootstraps a fresh install that shares no node with the group yet.
/// Personal by design: the descriptor must already list the redeemer as a
/// member, which `Core::redeem_invite` verifies before trusting anything.
#[derive(Clone, Serialize, Deserialize)]
pub struct InviteCode {
    pub v: u32,
    /// "group" or "server" (wire value "rack" for pre-rename codes).
    pub kind: String,
    /// Relay addresses (`host:port` or `https://...`) to add on redeem.
    pub nodes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descriptor: Option<GroupDescriptor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Wire name stays "rack" so codes minted by older clients still decode.
    #[serde(rename = "rack")]
    pub server: Option<ServerDescriptor>,
}

pub const MAX_INVITE_NODES: usize = 8;
pub const MAX_INVITE_LEN: usize = 2 * 1024 * 1024;

impl InviteCode {
    pub fn encode(&self) -> String {
        let json = serde_json::to_vec(self).expect("invite json");
        xsro_rs::b64u_encode(&json)
    }

    pub fn decode(encoded: &str) -> Result<Self, String> {
        let trimmed = encoded.trim();
        if trimmed.len() > MAX_INVITE_LEN {
            return Err("invite code too large".into());
        }
        let raw = xsro_rs::b64u_decode_strict(trimmed).map_err(|e| e.to_string())?;
        let code: InviteCode = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
        if code.v != 1 {
            return Err("unsupported invite version".into());
        }
        match code.kind.as_str() {
            "group" => {
                if code.descriptor.is_none() || code.server.is_some() {
                    return Err("group invite missing its descriptor".into());
                }
            }
            "rack" | "server" => {
                if code.server.is_none() || code.descriptor.is_some() {
                    return Err("server invite missing its descriptor".into());
                }
            }
            _ => return Err("unknown invite kind".into()),
        }
        if code.nodes.len() > MAX_INVITE_NODES {
            return Err("invite carries too many nodes".into());
        }
        if code
            .nodes
            .iter()
            .any(|n| n.trim().is_empty() || n.len() > 253)
        {
            return Err("invite carries an invalid node address".into());
        }
        Ok(code)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct AppState {
    pub version: u32,
    #[serde(default)]
    pub identity_entropy_b64: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub contacts: BTreeMap<String, Contact>,
    #[serde(default)]
    pub groups: BTreeMap<String, GroupState>,
    #[serde(default)]
    pub history: BTreeMap<String, Vec<HistoryMsg>>,
    #[serde(default)]
    pub outbox: Vec<OutboxEntry>,
    #[serde(default)]
    pub claimed: Vec<String>,
    #[serde(default)]
    pub pinned: Vec<String>,
    #[serde(default)]
    pub archived: Vec<String>,
    /// Optional client-side PIN lock (UI gate only; identity still sealed
    /// by seed/device keys underneath).
    #[serde(default)]
    pub lock_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_pin_hash: Option<String>,
    /// Auto-lock after this many seconds of inactivity (0 = never).
    #[serde(default)]
    pub lock_timeout_sec: u64,
    /// Inbound friend requests awaiting a decision.
    #[serde(default)]
    pub friend_requests: Vec<FriendRequest>,
    /// My own profile picture (JPEG, base64url), shared on my contact card.
    #[serde(default)]
    pub profile_pic_b64: String,
    /// Group servers (containers listing groups), by server_id.
    #[serde(default, alias = "racks")]
    pub servers: BTreeMap<String, ServerState>,
    /// Unsent composer drafts by conversation id (inside sealed state).
    #[serde(default)]
    pub drafts: BTreeMap<String, String>,
    /// Conversations muted locally (no sound/desktop alerts).
    #[serde(default)]
    pub muted: Vec<String>,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            version: 1,
            identity_entropy_b64: String::new(),
            display_name: String::new(),
            contacts: BTreeMap::new(),
            groups: BTreeMap::new(),
            history: BTreeMap::new(),
            outbox: Vec::new(),
            claimed: Vec::new(),
            pinned: Vec::new(),
            archived: Vec::new(),
            lock_enabled: false,
            lock_pin_hash: None,
            lock_timeout_sec: 0,
            friend_requests: Vec::new(),
            profile_pic_b64: String::new(),
            servers: BTreeMap::new(),
            drafts: BTreeMap::new(),
            muted: Vec::new(),
        }
    }
}

impl AppState {
    pub fn contact_by_sender_key_id(&self, sender_key_id: &str) -> Option<&Contact> {
        self.contacts
            .values()
            .find(|c| c.sender_key_id() == sender_key_id)
    }
    pub fn push_history(&mut self, conv: &str, msg: HistoryMsg) {
        let v = self.history.entry(conv.to_string()).or_default();
        v.push(msg);
        const MAX_PER_CONV: usize = 2000;
        if v.len() > MAX_PER_CONV {
            let drop_n = v.len() - MAX_PER_CONV;
            v.drain(..drop_n);
        }
    }
    pub fn claimed_set(&self) -> HashSet<String> {
        self.claimed.iter().cloned().collect()
    }
    pub fn sync_claimed(&mut self, set: &HashSet<String>) {
        // Bounded prune: keep ids still referenced by any history, plus up
        // to 5000 of the rest (the set is unordered, so "most recent" is
        // approximated by arbitrary survivors beyond the referenced ones).
        const MAX_UNREFERENCED: usize = 5000;
        let mut history_ids: HashSet<&str> = HashSet::new();
        for msgs in self.history.values() {
            for m in msgs {
                history_ids.insert(m.id.as_str());
            }
        }
        let mut kept: Vec<String> = Vec::new();
        let mut extra: Vec<String> = Vec::new();
        for id in set {
            if history_ids.contains(id.as_str()) {
                kept.push(id.clone());
            } else {
                extra.push(id.clone());
            }
        }
        extra.truncate(MAX_UNREFERENCED.saturating_sub(kept.len().min(MAX_UNREFERENCED)));
        if kept.len() + extra.len() > MAX_UNREFERENCED {
            kept.truncate(MAX_UNREFERENCED);
            extra.clear();
        }
        kept.extend(extra);
        self.claimed = kept;
    }
}

pub fn new_local_id() -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("getrandom");
    xsro_rs::b64u_encode(&b)
}

// ---- sealed state file: Argon2id + XChaCha20-Poly1305 ----

#[derive(Serialize, Deserialize)]
struct SealedFile {
    v: u32,
    salt_b64: String,
    nonce_b64: String,
    data_b64: String,
    /// "passphrase" (user password) or "auto" (random device key file).
    /// Stored in plaintext like salt/nonce; it only selects the unlock path.
    #[serde(default = "default_seal_mode")]
    mode: String,
}

fn default_seal_mode() -> String {
    "passphrase".to_string()
}

fn seal_key(password: &str, salt: &[u8]) -> Result<[u8; 32], String> {
    use argon2::password_hash::SaltString;
    use argon2::{Argon2, PasswordHasher};
    let salt_str = SaltString::encode_b64(salt).map_err(|e| e.to_string())?;
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt_str)
        .map_err(|e| e.to_string())?;
    let output = hash.hash.expect("argon2 output");
    let mut key = [0u8; 32];
    key.copy_from_slice(&output.as_bytes()[..32]);
    Ok(key)
}

pub fn save_sealed(path: &str, password: &str, state: &AppState) -> Result<(), String> {
    save_sealed_mode(path, password, state, "passphrase")
}

pub fn derive_seal_key(password: &str, salt: &[u8]) -> Result<[u8; 32], String> {
    seal_key(password, salt)
}

/// Seed mode: the seal key derives directly from the BIP39 entropy via
/// HKDF. The phrase is a 256-bit secret, so no password stretching is
/// needed; whoever has the phrase holds the identity by design.
pub fn derive_seal_key_from_entropy(entropy: &[u8], salt: &[u8]) -> Result<[u8; 32], String> {
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(salt), entropy);
    let mut key = [0u8; 32];
    hk.expand(b"roat/seal-key-v1", &mut key)
        .map_err(|e| e.to_string())?;
    Ok(key)
}

fn write_sealed_file(
    path: &str,
    key: &[u8; 32],
    salt: &[u8],
    state: &AppState,
    mode: &str,
) -> Result<(), String> {
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::XChaCha20Poly1305;
    if let Some(parent) = std::path::Path::new(path).parent() {
        crate::proto::create_private_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let mut nonce = vec![0u8; 24];
    getrandom::fill(&mut nonce).map_err(|e| e.to_string())?;
    let plain = serde_json::to_vec(state).map_err(|e| e.to_string())?;
    let cipher = XChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(key));
    let data = cipher
        .encrypt(
            chacha20poly1305::XNonce::from_slice(&nonce),
            plain.as_slice(),
        )
        .map_err(|e| e.to_string())?;
    let file = SealedFile {
        v: 1,
        salt_b64: xsro_rs::b64u_encode(salt),
        nonce_b64: xsro_rs::b64u_encode(&nonce),
        data_b64: xsro_rs::b64u_encode(&data),
        mode: mode.to_string(),
    };
    let out = serde_json::to_vec(&file).map_err(|e| e.to_string())?;
    crate::proto::write_atomic(std::path::Path::new(path), &out).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn save_sealed_with_key(
    path: &str,
    key: &[u8; 32],
    salt: &[u8],
    state: &AppState,
    mode: &str,
) -> Result<(), String> {
    write_sealed_file(path, key, salt, state, mode)
}

pub fn save_sealed_mode(
    path: &str,
    password: &str,
    state: &AppState,
    mode: &str,
) -> Result<(), String> {
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|e| e.to_string())?;
    let key = seal_key(password, &salt)?;
    write_sealed_file(path, &key, &salt, state, mode)
}

pub fn load_sealed(path: &str, password: &str) -> Result<AppState, String> {
    Ok(load_sealed_with_mode(path, password)?.0)
}

pub fn load_sealed_with_key(
    path: &str,
    key: &[u8; 32],
) -> Result<(AppState, String, Vec<u8>), String> {
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::XChaCha20Poly1305;
    let raw = std::fs::read(path).map_err(|e| format!("no saved state: {e}"))?;
    let file: SealedFile = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    if file.v != 1 {
        return Err("unsupported sealed state version".into());
    }
    let salt = xsro_rs::b64u_decode_strict(&file.salt_b64).map_err(|e| e.to_string())?;
    if salt.is_empty() || salt.len() > 64 {
        return Err("corrupt sealed state: bad salt".into());
    }
    let nonce = xsro_rs::b64u_decode_strict(&file.nonce_b64).map_err(|e| e.to_string())?;
    check_nonce(&nonce)?;
    let data = xsro_rs::b64u_decode_strict(&file.data_b64).map_err(|e| e.to_string())?;
    let cipher = XChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(key));
    let plain = cipher
        .decrypt(
            chacha20poly1305::XNonce::from_slice(&nonce),
            data.as_slice(),
        )
        .map_err(|_| "wrong passphrase".to_string())?;
    let state: AppState = serde_json::from_slice(&plain).map_err(|e| e.to_string())?;
    Ok((state, file.mode, salt))
}

pub fn peek_seal_salt(path: &str) -> Option<Vec<u8>> {
    let raw = std::fs::read(path).ok()?;
    let v: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    let s = v.get("salt_b64")?.as_str()?;
    xsro_rs::b64u_decode_strict(s).ok()
}

pub fn load_sealed_with_mode(path: &str, password: &str) -> Result<(AppState, String), String> {
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::XChaCha20Poly1305;
    let raw = std::fs::read(path).map_err(|e| format!("no saved state: {e}"))?;
    let file: SealedFile = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    if file.v != 1 {
        return Err("unsupported sealed state version".into());
    }
    let salt = xsro_rs::b64u_decode_strict(&file.salt_b64).map_err(|e| e.to_string())?;
    if salt.is_empty() || salt.len() > 64 {
        return Err("corrupt sealed state: bad salt".into());
    }
    let nonce = xsro_rs::b64u_decode_strict(&file.nonce_b64).map_err(|e| e.to_string())?;
    check_nonce(&nonce)?;
    let data = xsro_rs::b64u_decode_strict(&file.data_b64).map_err(|e| e.to_string())?;
    let key = seal_key(password, &salt)?;
    let cipher = XChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(&key));
    let plain = cipher
        .decrypt(
            chacha20poly1305::XNonce::from_slice(&nonce),
            data.as_slice(),
        )
        .map_err(|_| "wrong passphrase".to_string())?;
    let state: AppState = serde_json::from_slice(&plain).map_err(|e| e.to_string())?;
    Ok((state, file.mode))
}

// ---- v2 sealed format: random state key wrapped by seed + device key ----

#[derive(Serialize, Deserialize)]
struct SealedFileV2 {
    v: u32,
    mode: String,
    salt_b64: String,
    wrap_seed_nonce_b64: String,
    wrap_seed_data_b64: String,
    wrap_dev_nonce_b64: String,
    wrap_dev_data_b64: String,
    nonce_b64: String,
    data_b64: String,
}

fn hkdf32(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(salt), ikm);
    let mut out = [0u8; 32];
    hk.expand(info, &mut out).expect("hkdf len");
    out
}

fn xenc(key: &[u8; 32], plain: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::XChaCha20Poly1305;
    let mut nonce = vec![0u8; 24];
    getrandom::fill(&mut nonce).map_err(|e| e.to_string())?;
    let cipher = XChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(key));
    let data = cipher
        .encrypt(chacha20poly1305::XNonce::from_slice(&nonce), plain)
        .map_err(|e| e.to_string())?;
    Ok((nonce, data))
}

fn check_nonce(nonce: &[u8]) -> Result<(), String> {
    if nonce.len() != 24 {
        return Err("corrupt sealed state: bad nonce length".into());
    }
    Ok(())
}

fn xdec(key: &[u8; 32], nonce: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::XChaCha20Poly1305;
    check_nonce(nonce)?;
    let cipher = XChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(key));
    cipher
        .decrypt(chacha20poly1305::XNonce::from_slice(nonce), data)
        .map_err(|_| "wrong recovery phrase".to_string())
}

fn write_json_file(path: &str, value: &impl Serialize) -> Result<(), String> {
    if let Some(parent) = std::path::Path::new(path).parent() {
        crate::proto::create_private_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let out = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    crate::proto::write_atomic(std::path::Path::new(path), &out).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn save_sealed_v2(
    path: &str,
    state_key: &[u8; 32],
    entropy: &[u8],
    device_key: &[u8; 32],
    state: &AppState,
) -> Result<(), String> {
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|e| e.to_string())?;
    let seed_wrap_key = hkdf32(entropy, &salt, b"roat/seal-key-v1");
    let dev_wrap_key = hkdf32(device_key, &salt, b"roat/device-wrap-v1");
    let (wsn, wsd) = xenc(&seed_wrap_key, state_key)?;
    let (wdn, wdd) = xenc(&dev_wrap_key, state_key)?;
    let (nonce, data) = xenc(
        state_key,
        &serde_json::to_vec(state).map_err(|e| e.to_string())?,
    )?;
    let file = SealedFileV2 {
        v: 2,
        mode: "seed+device".to_string(),
        salt_b64: xsro_rs::b64u_encode(&salt),
        wrap_seed_nonce_b64: xsro_rs::b64u_encode(&wsn),
        wrap_seed_data_b64: xsro_rs::b64u_encode(&wsd),
        wrap_dev_nonce_b64: xsro_rs::b64u_encode(&wdn),
        wrap_dev_data_b64: xsro_rs::b64u_encode(&wdd),
        nonce_b64: xsro_rs::b64u_encode(&nonce),
        data_b64: xsro_rs::b64u_encode(&data),
    };
    write_json_file(path, &file)
}

fn load_v2_with_wrap(
    path: &str,
    wrap_key: &[u8; 32],
    use_seed_wrap: bool,
) -> Result<(AppState, [u8; 32]), String> {
    let raw = std::fs::read(path).map_err(|e| format!("no saved state: {e}"))?;
    let file: SealedFileV2 = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    if file.v != 2 {
        return Err("not a v2 sealed state".into());
    }
    let (wn_b64, wd_b64) = if use_seed_wrap {
        (&file.wrap_seed_nonce_b64, &file.wrap_seed_data_b64)
    } else {
        (&file.wrap_dev_nonce_b64, &file.wrap_dev_data_b64)
    };
    let wn = xsro_rs::b64u_decode_strict(wn_b64).map_err(|e| e.to_string())?;
    let wd = xsro_rs::b64u_decode_strict(wd_b64).map_err(|e| e.to_string())?;
    let state_key_bytes = xdec(wrap_key, &wn, &wd)?;
    let mut state_key = [0u8; 32];
    if state_key_bytes.len() != 32 {
        return Err("corrupt wrapped state key".into());
    }
    state_key.copy_from_slice(&state_key_bytes);
    let nonce = xsro_rs::b64u_decode_strict(&file.nonce_b64).map_err(|e| e.to_string())?;
    let data = xsro_rs::b64u_decode_strict(&file.data_b64).map_err(|e| e.to_string())?;
    let plain = xdec(&state_key, &nonce, &data)?;
    let state: AppState = serde_json::from_slice(&plain).map_err(|e| e.to_string())?;
    Ok((state, state_key))
}

pub fn load_sealed_v2_seed(path: &str, entropy: &[u8]) -> Result<(AppState, [u8; 32]), String> {
    let raw = std::fs::read(path).map_err(|e| format!("no saved state: {e}"))?;
    let v: serde_json::Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    let salt = xsro_rs::b64u_decode_strict(v["salt_b64"].as_str().ok_or("corrupt state")?)
        .map_err(|e| e.to_string())?;
    let wrap_key = hkdf32(entropy, &salt, b"roat/seal-key-v1");
    load_v2_with_wrap(path, &wrap_key, true)
}

pub fn load_sealed_v2_device(
    path: &str,
    device_key: &[u8; 32],
) -> Result<(AppState, [u8; 32]), String> {
    let raw = std::fs::read(path).map_err(|e| format!("no saved state: {e}"))?;
    let v: serde_json::Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    let salt = xsro_rs::b64u_decode_strict(v["salt_b64"].as_str().ok_or("corrupt state")?)
        .map_err(|e| e.to_string())?;
    let wrap_key = hkdf32(device_key, &salt, b"roat/device-wrap-v1");
    load_v2_with_wrap(path, &wrap_key, false)
}

pub fn create_random_state_key() -> [u8; 32] {
    let mut k = [0u8; 32];
    getrandom::fill(&mut k).expect("getrandom");
    k
}

pub fn peek_seal_version(path: &str) -> u32 {
    let Ok(raw) = std::fs::read(path) else {
        return 0;
    };
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&raw) else {
        return 0;
    };
    v.get("v").and_then(|x| x.as_u64()).unwrap_or(1) as u32
}

/// Structural validation of sealed-state JSON before it replaces the live
/// file (import backup): version known, every nonce field strict-b64u and
/// 24 bytes, salt present and sane, payload non-empty.
pub fn validate_sealed_json(content: &str) -> Result<(), String> {
    let v: serde_json::Value =
        serde_json::from_str(content).map_err(|_| "not a roat backup file".to_string())?;
    let version = v
        .get("v")
        .and_then(|x| x.as_u64())
        .ok_or("not a roat backup file")?;
    let nonce_fields: &[&str] = match version {
        1 => &["nonce_b64"],
        2 => &["nonce_b64", "wrap_seed_nonce_b64", "wrap_dev_nonce_b64"],
        _ => return Err("unsupported backup version".into()),
    };
    for f in nonce_fields {
        let s = v
            .get(*f)
            .and_then(|x| x.as_str())
            .ok_or("not a roat backup file")?;
        let raw =
            xsro_rs::b64u_decode_strict(s).map_err(|_| "corrupt backup: bad nonce".to_string())?;
        check_nonce(&raw)?;
    }
    let salt = v
        .get("salt_b64")
        .and_then(|x| x.as_str())
        .ok_or("not a roat backup file")?;
    let salt_raw =
        xsro_rs::b64u_decode_strict(salt).map_err(|_| "corrupt backup: bad salt".to_string())?;
    if salt_raw.is_empty() || salt_raw.len() > 64 {
        return Err("corrupt backup: bad salt".into());
    }
    let data = v
        .get("data_b64")
        .and_then(|x| x.as_str())
        .ok_or("not a roat backup file")?;
    let data_raw =
        xsro_rs::b64u_decode_strict(data).map_err(|_| "corrupt backup: bad data".to_string())?;
    if data_raw.is_empty() {
        return Err("corrupt backup: empty data".into());
    }
    Ok(())
}

/// Peek at the auth mode of a sealed file without decrypting it.
pub fn peek_seal_mode(path: &str) -> String {
    let Ok(raw) = std::fs::read(path) else {
        return "passphrase".into();
    };
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&raw) else {
        return "passphrase".into();
    };
    v.get("mode")
        .and_then(|m| m.as_str())
        .unwrap_or("passphrase")
        .to_string()
}
