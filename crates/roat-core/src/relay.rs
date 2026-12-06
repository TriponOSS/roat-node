use std::collections::BTreeMap;
use std::path::PathBuf;
use tokio::net::{TcpListener, TcpStream};

use crate::identity::{ed_verify, now_ms};
use crate::proto::{
    read_frame, write_frame, ClientReq, RelayResp, StoredMsg, MAX_ENVELOPE_JSON,
};

pub struct RelayConfig {
    pub data_dir: PathBuf,
}

struct RelayState {
    dir: PathBuf,
    registry: BTreeMap<String, String>, // token -> signer_ed_b64
}

impl RelayState {
    fn registry_path(&self) -> PathBuf {
        self.dir.join("registry.json")
    }
    fn mailbox_path(&self, token: &str) -> PathBuf {
        self.dir.join("mailboxes").join(format!("{token}.jsonl"))
    }
    fn save_registry(&self) {
        let _ = std::fs::create_dir_all(&self.dir);
        if let Ok(s) = serde_json::to_string(&self.registry) {
            let _ = std::fs::write(self.registry_path(), s);
        }
    }
    fn load_registry(dir: &std::path::Path) -> BTreeMap<String, String> {
        let p = dir.join("registry.json");
        std::fs::read(p)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }
    fn load_mailbox(&self, token: &str) -> Vec<StoredMsg> {
        let p = self.mailbox_path(token);
        let Ok(raw) = std::fs::read_to_string(p) else { return Vec::new() };
        raw.lines()
            .filter_map(|l| serde_json::from_str::<StoredMsg>(l).ok())
            .collect()
    }
    fn save_mailbox(&self, token: &str, msgs: &[StoredMsg]) {
        let p = self.mailbox_path(token);
        if let Some(parent) = p.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let mut s = String::new();
        for m in msgs {
            if let Ok(l) = serde_json::to_string(m) {
                s.push_str(&l);
                s.push('\n');
            }
        }
        let _ = std::fs::write(&p, s);
    }
}

fn ts_fresh(ts: u64) -> bool {
    let now = now_ms();
    now.abs_diff(ts) < 10 * 60 * 1000
}

async fn handle_conn(stream: TcpStream, state: std::sync::Arc<std::sync::Mutex<RelayState>>) {
    let (mut rd, mut wr) = stream.into_split();
    loop {
        let frame = match read_frame(&mut rd).await {
            Ok(Some(v)) => v,
            _ => return,
        };
        let req: ClientReq = match serde_json::from_value(frame) {
            Ok(r) => r,
            Err(e) => {
                let _ = write_frame(&mut wr, &serde_json::to_value(RelayResp::Err { error: format!("bad frame: {e}") }).unwrap()).await;
                continue;
            }
        };
        let resp = handle_req(req, &state);
        let v = serde_json::to_value(&resp).unwrap();
        if write_frame(&mut wr, &v).await.is_err() {
            return;
        }
    }
}

fn handle_req(req: ClientReq, state_arc: &std::sync::Arc<std::sync::Mutex<RelayState>>) -> RelayResp {
    let mut st = state_arc.lock().unwrap();
    match req {
        ClientReq::Register { token, signer_ed_b64, ts, sig_b64 } => {
            if !ts_fresh(ts) {
                return RelayResp::Err { error: "stale timestamp".into() };
            }
            let msg = crate::proto::register_sig_msg(&token, ts);
            if let Err(e) = ed_verify(&signer_ed_b64, msg.as_bytes(), &sig_b64) {
                return RelayResp::Err { error: e };
            }
            if let Some(existing) = st.registry.get(&token) {
                if existing != &signer_ed_b64 {
                    return RelayResp::Err { error: "mailbox already registered to another key".into() };
                }
            } else {
                st.registry.insert(token, signer_ed_b64);
                st.save_registry();
            }
            RelayResp::OkRegister
        }
        ClientReq::Deposit { token, recipient_signer_ed_b64, envelope } => {
            match st.registry.get(&token) {
                None => return RelayResp::Err { error: "mailbox not registered".into() },
                Some(pubkey) if pubkey != &recipient_signer_ed_b64 => {
                    return RelayResp::Err { error: "recipient signer mismatch".into() }
                }
                _ => {}
            }
            let size = serde_json::to_vec(&envelope).map(|v| v.len()).unwrap_or(usize::MAX);
            if size > MAX_ENVELOPE_JSON {
                return RelayResp::Err { error: "envelope too large".into() };
            }
            let mut msgs = st.load_mailbox(&token);
            if msgs.len() >= 1000 {
                return RelayResp::Err { error: "mailbox full".into() };
            }
            let id = envelope.message_id.clone();
            if msgs.iter().any(|m| m.id == id) {
                return RelayResp::OkDeposit { id };
            }
            msgs.push(StoredMsg { id: id.clone(), envelope });
            st.save_mailbox(&token, &msgs);
            RelayResp::OkDeposit { id }
        }
        ClientReq::Poll { token, ts, sig_b64 } => {
            if !ts_fresh(ts) {
                return RelayResp::Err { error: "stale timestamp".into() };
            }
            let signer = match st.registry.get(&token) {
                Some(s) => s.clone(),
                None => return RelayResp::Err { error: "mailbox not registered".into() },
            };
            let msg = crate::proto::poll_sig_msg(&token, ts);
            if let Err(e) = ed_verify(&signer, msg.as_bytes(), &sig_b64) {
                return RelayResp::Err { error: e };
            }
            RelayResp::OkPoll { messages: st.load_mailbox(&token) }
        }
        ClientReq::Delete { token, ids, ts, sig_b64 } => {
            if !ts_fresh(ts) {
                return RelayResp::Err { error: "stale timestamp".into() };
            }
            let signer = match st.registry.get(&token) {
                Some(s) => s.clone(),
                None => return RelayResp::Err { error: "mailbox not registered".into() },
            };
            let msg = crate::proto::delete_sig_msg(&token, &ids, ts);
            if let Err(e) = ed_verify(&signer, msg.as_bytes(), &sig_b64) {
                return RelayResp::Err { error: e };
            }
            let msgs = st.load_mailbox(&token);
            let kept: Vec<StoredMsg> = msgs.into_iter().filter(|m| !ids.contains(&m.id)).collect();
            let deleted = ids.len().saturating_sub(0);
            st.save_mailbox(&token, &kept);
            RelayResp::OkDelete { deleted }
        }
    }
}

pub async fn serve_listener(listener: TcpListener, config: RelayConfig) -> std::io::Result<()> {
    std::fs::create_dir_all(&config.data_dir).ok();
    std::fs::create_dir_all(config.data_dir.join("mailboxes")).ok();
    let registry = RelayState::load_registry(&config.data_dir);
    let state = std::sync::Arc::new(std::sync::Mutex::new(RelayState {
        dir: config.data_dir,
        registry,
    }));
    loop {
        let (stream, _peer) = listener.accept().await?;
        let st = state.clone();
        tokio::spawn(async move {
            let _ = handle_conn(stream, st).await;
        });
    }
}

pub async fn serve(bind: &str, data_dir: &str) -> std::io::Result<()> {
    let listener = TcpListener::bind(bind).await?;
    eprintln!("roat-relayd listening on {bind} data={data_dir}");
    serve_listener(
        listener,
        RelayConfig { data_dir: PathBuf::from(data_dir) },
    )
    .await
}
