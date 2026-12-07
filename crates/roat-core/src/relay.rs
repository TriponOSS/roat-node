use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};

use sha2::{Digest, Sha256};

use crate::identity::{derive_userid_from_signer, ed_verify, hex_lower, mailbox_token, now_ms};
use crate::proto::{
    create_private_dir_all, read_frame_bytes, ts_fresh, write_atomic, write_frame_bytes, ClientReq,
    RelayResp, StoredMsg, PQ_PUBKEY_LEN,
};

pub const UNAUTHORIZED: &str = "unauthorized";
const MAX_MAILBOX_MSGS: usize = 1000;
const MAX_MAILBOX_BYTES: usize = 8 * 1024 * 1024;
const POLL_PAGE_BYTES: usize = 1_400_000;
const DEPOSIT_RATE_PER_MIN: usize = 120;
const MAX_CONNS: usize = 512;
const IDLE_TIMEOUT_SECS: u64 = 60;

pub struct RelayConfig {
    pub data_dir: PathBuf,
}

/// Exactly 64 lowercase hex chars. Also the path-traversal defense: every
/// token reaching `mailbox_path` has passed this check.
fn valid_token(token: &str) -> bool {
    token.len() == 64
        && token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn envelope_estimated_size(env: &xsro_rs::EnvelopeV3) -> usize {
    env.version.to_string().len()
        + env.suite.len()
        + env.recipient_key_id.len()
        + env.sender_key_id.len()
        + env.message_id.len()
        + env.encapsulation.len()
        + env.ciphertext.len()
        + env.signature.len()
        + env.signature_pq.len()
        + 160
}

fn stored_estimated_size(m: &StoredMsg) -> usize {
    64 + m.id.len() + envelope_estimated_size(&m.envelope)
}

fn strict_b64u(s: &str) -> bool {
    xsro_rs::b64u_decode_strict(s).is_ok()
}

/// Envelope sanity beyond the size cap: non-empty strict-b64u message id and
/// length-capped string fields. Returns Err(error-string) on violation.
fn validate_envelope(env: &xsro_rs::EnvelopeV3) -> Result<(), &'static str> {
    if env.version != 3 {
        return Err("invalid envelope");
    }
    if env.message_id.is_empty() || env.message_id.len() > 128 || !strict_b64u(&env.message_id) {
        return Err("invalid envelope");
    }
    let caps = [
        (env.suite.len(), 256usize),
        (env.recipient_key_id.len(), 128),
        (env.sender_key_id.len(), 128),
        (env.encapsulation.len(), 4096),
        (env.signature.len(), 256),
        (env.signature_pq.len(), 8192),
        (env.ciphertext.len(), 1_600_000),
    ];
    if caps.iter().any(|(len, max)| *len > *max) {
        return Err("envelope too large");
    }
    // Suite is NOT b64u (contains '+'); require the exact v3 suite instead.
    if env.suite != xsro_rs::ENVELOPE_SUITE_V3 {
        return Err("invalid envelope");
    }
    for s in [
        &env.recipient_key_id,
        &env.sender_key_id,
        &env.encapsulation,
        &env.signature,
        &env.signature_pq,
        &env.ciphertext,
    ] {
        if !strict_b64u(s) {
            return Err("invalid envelope");
        }
    }
    Ok(())
}

struct RelayState {
    dir: PathBuf,
    registry: BTreeMap<String, String>, // token -> signer_ed_b64
    mailboxes: HashMap<String, Vec<Arc<StoredMsg>>>,
    mailbox_bytes: HashMap<String, usize>,
    /// (token, sha256(sig_b64)) -> expiry ms, for replay rejection.
    seen_sigs: HashMap<(String, String), u64>,
    /// token -> recent deposit timestamps (ms), sliding 60s window.
    deposit_times: HashMap<String, VecDeque<u64>>,
}

impl RelayState {
    fn registry_path(&self) -> PathBuf {
        self.dir.join("registry.json")
    }
    fn mailbox_path(&self, token: &str) -> PathBuf {
        debug_assert!(
            valid_token(token),
            "mailbox_path requires a validated token"
        );
        self.dir.join("mailboxes").join(format!("{token}.jsonl"))
    }
    fn save_registry(&self) -> std::io::Result<()> {
        create_private_dir_all(&self.dir)?;
        let s = serde_json::to_string(&self.registry)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        write_atomic(&self.registry_path(), s.as_bytes())
    }
    fn load_registry(dir: &std::path::Path) -> BTreeMap<String, String> {
        let p = dir.join("registry.json");
        std::fs::read(p)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }
    fn load_mailbox(&self, token: &str) -> Vec<Arc<StoredMsg>> {
        let p = self.mailbox_path(token);
        let Ok(raw) = std::fs::read_to_string(p) else {
            return Vec::new();
        };
        raw.lines()
            .filter_map(|l| serde_json::from_str::<StoredMsg>(l).ok())
            .map(Arc::new)
            .collect()
    }
    fn mailbox_arc(&mut self, token: &str) -> &Vec<Arc<StoredMsg>> {
        if !self.mailboxes.contains_key(token) {
            let loaded = self.load_mailbox(token);
            let bytes: usize = loaded.iter().map(|m| stored_estimated_size(m)).sum();
            self.mailbox_bytes.insert(token.to_string(), bytes);
            self.mailboxes.insert(token.to_string(), loaded);
        }
        self.mailboxes.get(token).expect("just inserted")
    }
    fn save_mailbox(&self, token: &str, msgs: &[Arc<StoredMsg>]) -> std::io::Result<()> {
        create_private_dir_all(&self.dir.join("mailboxes"))?;
        let mut s = String::new();
        for m in msgs {
            let l = serde_json::to_string(&**m)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            s.push_str(&l);
            s.push('\n');
        }
        write_atomic(&self.mailbox_path(token), s.as_bytes())
    }
    fn append_mailbox(&self, token: &str, msg: &StoredMsg) -> std::io::Result<()> {
        use std::io::Write as _;
        create_private_dir_all(&self.dir.join("mailboxes"))?;
        let line = serde_json::to_string(msg)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.mailbox_path(token))?;
        f.write_all(line.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()
    }
    /// Returns false on replay (same token+sig seen inside the window).
    fn claim_sig(&mut self, token: &str, sig_b64: &str) -> bool {
        let now = now_ms();
        if self.seen_sigs.len() > 10_000 {
            self.seen_sigs.retain(|_, exp| *exp > now);
        }
        let mut h = Sha256::new();
        h.update(sig_b64.as_bytes());
        let key = (token.to_string(), hex_lower(&h.finalize()));
        if let Some(exp) = self.seen_sigs.get(&key) {
            if *exp > now {
                return false;
            }
            self.seen_sigs.remove(&key);
        }
        self.seen_sigs.insert(key, now + 10 * 60 * 1000);
        true
    }
    fn deposit_rate_limited(&mut self, token: &str) -> bool {
        let now = now_ms();
        let limited = {
            let dq = self.deposit_times.entry(token.to_string()).or_default();
            while let Some(front) = dq.front() {
                if now.saturating_sub(*front) > 60_000 {
                    dq.pop_front();
                } else {
                    break;
                }
            }
            if dq.len() >= DEPOSIT_RATE_PER_MIN {
                true
            } else {
                dq.push_back(now);
                false
            }
        };
        if limited {
            return true;
        }
        // Opportunistic pruning of empty rows.
        if self.deposit_times.len() > 10_000 {
            self.deposit_times.retain(|_, d| !d.is_empty());
        }
        false
    }
}

fn unauthorized() -> RelayResp {
    RelayResp::Err {
        error: UNAUTHORIZED.into(),
    }
}

async fn handle_conn(stream: TcpStream, state: Arc<std::sync::Mutex<RelayState>>) {
    let _ = stream.set_nodelay(true);
    let (mut rd, mut wr) = stream.into_split();
    loop {
        let bytes = match tokio::time::timeout(
            std::time::Duration::from_secs(IDLE_TIMEOUT_SECS),
            read_frame_bytes(&mut rd),
        )
        .await
        {
            Ok(Ok(Some(b))) => b,
            _ => return,
        };
        let req: ClientReq = match serde_json::from_slice(&bytes) {
            Ok(r) => r,
            Err(e) => {
                let err_bytes = serde_json::to_vec(&RelayResp::Err {
                    error: format!("bad frame: {e}"),
                })
                .unwrap_or_default();
                let _ = write_frame_bytes(&mut wr, &err_bytes).await;
                continue;
            }
        };
        let resp = handle_req(req, &state);
        let resp_bytes = serde_json::to_vec(&resp).unwrap_or_default();
        if write_frame_bytes(&mut wr, &resp_bytes).await.is_err() {
            return;
        }
    }
}

fn handle_req(req: ClientReq, state_arc: &Arc<std::sync::Mutex<RelayState>>) -> RelayResp {
    let mut st = state_arc.lock().unwrap_or_else(|e| e.into_inner());
    match req {
        ClientReq::Register {
            token,
            userid,
            signer_ed_b64,
            signer_pq_b64,
            ts,
            sig_b64,
        } => {
            if !valid_token(&token) || !ts_fresh(ts) {
                return unauthorized();
            }
            let Ok(ed_raw) = xsro_rs::b64u_decode_strict(&signer_ed_b64) else {
                return unauthorized();
            };
            let Ok(pq_raw) = xsro_rs::b64u_decode_strict(&signer_pq_b64) else {
                return unauthorized();
            };
            if ed_raw.len() != 32 || pq_raw.len() != PQ_PUBKEY_LEN {
                return unauthorized();
            }
            if userid != derive_userid_from_signer(&ed_raw, &pq_raw) {
                return unauthorized();
            }
            if token != mailbox_token(&userid) {
                return unauthorized();
            }
            let msg = crate::proto::register_sig_msg(&token, ts);
            if ed_verify(&signer_ed_b64, &msg, &sig_b64).is_err() {
                return unauthorized();
            }
            if !st.claim_sig(&token, &sig_b64) {
                return unauthorized();
            }
            if let Some(existing) = st.registry.get(&token) {
                if existing != &signer_ed_b64 {
                    return unauthorized();
                }
                return RelayResp::OkRegister;
            }
            st.registry.insert(token.clone(), signer_ed_b64);
            if let Err(e) = st.save_registry() {
                st.registry.remove(&token);
                return RelayResp::Err {
                    error: format!("storage error: {e}"),
                };
            }
            RelayResp::OkRegister
        }
        ClientReq::Deposit {
            token,
            recipient_signer_ed_b64,
            envelope,
        } => {
            if !valid_token(&token) {
                return unauthorized();
            }
            match st.registry.get(&token) {
                None => return unauthorized(),
                Some(pubkey) if pubkey != &recipient_signer_ed_b64 => return unauthorized(),
                _ => {}
            }
            if let Err(e) = validate_envelope(&envelope) {
                return RelayResp::Err { error: e.into() };
            }
            let size = envelope_estimated_size(&envelope);
            if size > crate::proto::MAX_ENVELOPE_JSON {
                return RelayResp::Err {
                    error: "envelope too large".into(),
                };
            }
            let id = envelope.message_id.clone();
            let est_id_bytes = 64 + id.len() + size;
            {
                let msgs = st.mailbox_arc(&token);
                if msgs.iter().any(|m| m.id == id) {
                    return RelayResp::OkDeposit { id };
                }
                if msgs.len() >= MAX_MAILBOX_MSGS {
                    return RelayResp::Err {
                        error: "mailbox full".into(),
                    };
                }
            }
            let current = *st.mailbox_bytes.get(&token).unwrap_or(&0);
            if current + est_id_bytes > MAX_MAILBOX_BYTES {
                return RelayResp::Err {
                    error: "mailbox full".into(),
                };
            }
            if st.deposit_rate_limited(&token) {
                return RelayResp::Err {
                    error: "rate limited".into(),
                };
            }
            let stored = StoredMsg {
                id: id.clone(),
                envelope,
            };
            if let Err(e) = st.append_mailbox(&token, &stored) {
                return RelayResp::Err {
                    error: format!("storage error: {e}"),
                };
            }
            *st.mailbox_bytes.entry(token.clone()).or_insert(0) += est_id_bytes;
            st.mailboxes
                .entry(token)
                .or_default()
                .push(Arc::new(stored));
            RelayResp::OkDeposit { id }
        }
        ClientReq::Poll { token, ts, sig_b64 } => {
            if !valid_token(&token) || !ts_fresh(ts) {
                return unauthorized();
            }
            let signer = match st.registry.get(&token) {
                Some(s) => s.clone(),
                None => return unauthorized(),
            };
            let msg = crate::proto::poll_sig_msg(&token, ts);
            if ed_verify(&signer, &msg, &sig_b64).is_err() {
                return unauthorized();
            }
            if !st.claim_sig(&token, &sig_b64) {
                return unauthorized();
            }
            let msgs = st.mailbox_arc(&token);
            let mut page: Vec<StoredMsg> = Vec::new();
            let mut bytes: usize = 0;
            for m in msgs.iter() {
                let sz = stored_estimated_size(m);
                if !page.is_empty() && bytes + sz >= POLL_PAGE_BYTES {
                    break;
                }
                bytes += sz;
                page.push((**m).clone());
            }
            let has_more = page.len() < msgs.len();
            RelayResp::OkPoll {
                messages: page,
                has_more,
            }
        }
        ClientReq::Delete {
            token,
            ids,
            ts,
            sig_b64,
        } => {
            if !valid_token(&token)
                || !ts_fresh(ts)
                || ids.len() > 1000
                || ids.iter().any(|i| i.is_empty() || i.len() > 128)
            {
                return unauthorized();
            }
            let signer = match st.registry.get(&token) {
                Some(s) => s.clone(),
                None => return unauthorized(),
            };
            let msg = crate::proto::delete_sig_msg(&token, &ids, ts);
            if ed_verify(&signer, &msg, &sig_b64).is_err() {
                return unauthorized();
            }
            if !st.claim_sig(&token, &sig_b64) {
                return unauthorized();
            }
            let drop_ids: HashSet<&str> = ids.iter().map(|s| s.as_str()).collect();
            let kept: Vec<Arc<StoredMsg>> = st
                .mailbox_arc(&token)
                .iter()
                .filter(|m| !drop_ids.contains(m.id.as_str()))
                .cloned()
                .collect();
            if let Err(e) = st.save_mailbox(&token, &kept) {
                return RelayResp::Err {
                    error: format!("storage error: {e}"),
                };
            }
            let kept_bytes: usize = kept.iter().map(|m| stored_estimated_size(m)).sum();
            st.mailbox_bytes.insert(token.clone(), kept_bytes);
            st.mailboxes.insert(token, kept);
            RelayResp::OkDelete { deleted: ids.len() }
        }
    }
}

pub async fn serve_listener(listener: TcpListener, config: RelayConfig) -> std::io::Result<()> {
    let _ = create_private_dir_all(&config.data_dir);
    let _ = create_private_dir_all(&config.data_dir.join("mailboxes"));
    let registry = RelayState::load_registry(&config.data_dir);
    let state = Arc::new(std::sync::Mutex::new(RelayState {
        dir: config.data_dir,
        registry,
        mailboxes: HashMap::new(),
        mailbox_bytes: HashMap::new(),
        seen_sigs: HashMap::new(),
        deposit_times: HashMap::new(),
    }));
    let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONNS));
    loop {
        let (stream, _peer) = listener.accept().await?;
        let permit = match sem.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => continue,
        };
        let st = state.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_conn(stream, st).await;
        });
    }
}

pub async fn serve(bind: &str, data_dir: &str) -> std::io::Result<()> {
    let listener = TcpListener::bind(bind).await?;
    eprintln!("roat-relayd listening on {bind} data={data_dir}");
    serve_listener(
        listener,
        RelayConfig {
            data_dir: PathBuf::from(data_dir),
        },
    )
    .await
}
