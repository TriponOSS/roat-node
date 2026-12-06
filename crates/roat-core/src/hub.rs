//! Roat Hub: directory-only server. Nodes register signed descriptors and
//! heartbeat; clients fetch the list. The Hub stores no mailboxes and
//! never learns user->node mappings (clients place mail by hash locally).

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

use crate::identity::now_ms;
use crate::proto::{
    read_frame, write_frame, verify_descriptor_record, DescriptorRecord, HubConfig, HubReq,
    HubResp, NodeDescriptor,
};

pub const HEARTBEAT_STALE_MS: u64 = 90_000;
pub const MAX_DESCRIPTORS: usize = 10_000;

pub fn load_or_create_key_file(path: &PathBuf) -> Result<[u8; 32], String> {
    if let Ok(raw) = std::fs::read(path) {
        if raw.len() == 32 {
            let mut k = [0u8; 32];
            k.copy_from_slice(&raw);
            return Ok(k);
        }
        if let Ok(s) = std::str::from_utf8(&raw) {
            if let Ok(dec) = xsro_rs::b64u_decode_strict(s.trim()) {
                if dec.len() == 32 {
                    let mut k = [0u8; 32];
                    k.copy_from_slice(&dec);
                    return Ok(k);
                }
            }
        }
    }
    let mut k = [0u8; 32];
    getrandom::fill(&mut k).map_err(|e| e.to_string())?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    use std::io::Write;
    let mut f = opts.open(path).map_err(|e| e.to_string())?;
    f.write_all(&k).map_err(|e| e.to_string())?;
    Ok(k)
}

pub fn ed25519_pubkey_b64(seed: &[u8; 32]) -> String {
    use ed25519_dalek::SigningKey;
    let sk = SigningKey::from_bytes(seed);
    xsro_rs::b64u_encode(&sk.verifying_key().to_bytes())
}

pub fn sign_record(seed: &[u8; 32], descriptor: NodeDescriptor, ts: u64) -> DescriptorRecord {
    use ed25519_dalek::{Signer, SigningKey};
    let sk = SigningKey::from_bytes(seed);
    let msg = crate::proto::descriptor_signing_bytes(&descriptor, ts);
    DescriptorRecord {
        sig_b64: xsro_rs::b64u_encode(&sk.sign(&msg).to_bytes()),
        descriptor,
        ts,
    }
}

fn sign_with(seed: &[u8; 32], msg: &[u8]) -> Vec<u8> {
    use ed25519_dalek::{Signer, SigningKey};
    SigningKey::from_bytes(seed).sign(msg).to_bytes().to_vec()
}

fn verify_with_pubkey(pub_b64: &str, msg: &[u8], sig_b64: &str) -> bool {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let Ok(pub_raw) = xsro_rs::b64u_decode_strict(pub_b64) else { return false };
    let Ok(sig_raw) = xsro_rs::b64u_decode_strict(sig_b64) else { return false };
    if pub_raw.len() != 32 || sig_raw.len() != 64 {
        return false;
    }
    let Ok(pk) = VerifyingKey::from_bytes(pub_raw.as_slice().try_into().unwrap()) else { return false };
    let sig_arr: [u8; 64] = sig_raw.as_slice().try_into().unwrap();
    pk.verify(msg, &Signature::from_bytes(&sig_arr)).is_ok()
}

struct HubEntry {
    record: DescriptorRecord,
    last_seen_ms: u64,
}

struct HubState {
    dir: PathBuf,
    identity_seed: [u8; 32],
    entries: BTreeMap<String, HubEntry>,
    register_rate: HashMap<String, (u64, u64)>, // ip -> (window_start_ms, count)
}

impl HubState {
    fn registry_path(&self) -> PathBuf {
        self.dir.join("hub-registry.json")
    }
    fn persist(&self) {
        let list: Vec<serde_json::Value> = self
            .entries
            .values()
            .map(|e| {
                serde_json::json!({"record": e.record, "last_seen_ms": e.last_seen_ms})
            })
            .collect();
        let _ = std::fs::write(self.registry_path(), serde_json::to_vec(&list).unwrap_or_default());
    }
    fn load(dir: &PathBuf) -> BTreeMap<String, HubEntry> {
        let Ok(raw) = std::fs::read(dir.join("hub-registry.json")) else { return BTreeMap::new() };
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(&raw) else { return BTreeMap::new() };
        let mut map = BTreeMap::new();
        if let Some(arr) = v.as_array() {
            for item in arr {
                if let (Ok(record), Some(last)) = (
                    serde_json::from_value::<DescriptorRecord>(item["record"].clone()),
                    item["last_seen_ms"].as_u64(),
                ) {
                    map.insert(record.descriptor.node_id.clone(), HubEntry { record, last_seen_ms: last });
                }
            }
        }
        map
    }
    fn ack_sig(&self, kind: &str, hub_ts: u64) -> String {
        xsro_rs::b64u_encode(&sign_with(
            &self.identity_seed,
            &crate::proto::hub_ack_signing_bytes(kind, hub_ts),
        ))
    }
}

fn ts_fresh(ts: u64) -> bool {
    now_ms().abs_diff(ts) < 10 * 60 * 1000
}

fn rate_limited(state: &mut HubState, ip: &str) -> bool {
    let now = now_ms();
    let entry = state.register_rate.entry(ip.to_string()).or_insert((now, 0));
    if now.saturating_sub(entry.0) > 600_000 {
        *entry = (now, 0);
    }
    entry.1 += 1;
    entry.1 > 20
}

fn handle_hub_req(req: HubReq, peer_ip: &str, state: &mut HubState) -> HubResp {
    let now = now_ms();
    match req {
        HubReq::Register { record } => {
            let d = &record.descriptor;
            if d.addrs.is_empty()
                || !(d.node_type == "node" || d.node_type == "hub")
                || d.expires_ms <= now
                || !ts_fresh(record.ts)
                || !verify_descriptor_record(&record)
            {
                return HubResp::Err { error: "invalid descriptor".into() };
            }
            if state.entries.len() >= MAX_DESCRIPTORS
                && !state.entries.contains_key(&d.node_id)
            {
                return HubResp::Err { error: "directory full".into() };
            }
            if rate_limited(state, peer_ip) {
                return HubResp::Err { error: "rate limited".into() };
            }
            state.entries.insert(
                d.node_id.clone(),
                HubEntry { record, last_seen_ms: now },
            );
            state.persist();
            HubResp::OkRegister {
                hub_ts: now,
                sig_b64: state.ack_sig("register", now),
            }
        }
        HubReq::Heartbeat { node_id, ts, sig_b64 } => {
            if !ts_fresh(ts) {
                return HubResp::Err { error: "stale timestamp".into() };
            }
            let Some(entry) = state.entries.get_mut(&node_id) else {
                return HubResp::Err { error: "unknown node".into() };
            };
            let pub_b64 = entry.record.descriptor.signer_pub_b64.clone();
            if !verify_with_pubkey(&pub_b64, &crate::proto::heartbeat_signing_bytes(&node_id, ts), &sig_b64) {
                return HubResp::Err { error: "invalid heartbeat signature".into() };
            }
            entry.last_seen_ms = now;
            state.persist();
            HubResp::OkHeartbeat {
                hub_ts: now,
                sig_b64: state.ack_sig("heartbeat", now),
            }
        }
        HubReq::List => {
            let mut records: Vec<DescriptorRecord> = state
                .entries
                .values()
                .filter(|e| {
                    e.record.descriptor.expires_ms > now
                        && now.saturating_sub(e.last_seen_ms) < HEARTBEAT_STALE_MS
                })
                .map(|e| e.record.clone())
                .collect();
            // Hubs first, then by first addr: stable, type-grouped order.
            records.sort_by(|a, b| {
                let at = if a.descriptor.node_type == "hub" { 0 } else { 1 };
                let bt = if b.descriptor.node_type == "hub" { 0 } else { 1 };
                at.cmp(&bt).then_with(|| {
                    a.descriptor
                        .addrs
                        .first()
                        .cmp(&b.descriptor.addrs.first())
                })
            });
            let sig = xsro_rs::b64u_encode(&sign_with(
                &state.identity_seed,
                &crate::proto::hub_list_signing_bytes(now, &records),
            ));
            HubResp::OkList { hub_ts: now, records, sig_b64: sig }
        }
    }
}

async fn handle_conn(stream: TcpStream, state: std::sync::Arc<std::sync::Mutex<HubState>>) {
    let peer_ip = stream
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "unknown".into());
    let (mut rd, mut wr) = stream.into_split();
    loop {
        let frame = match read_frame(&mut rd).await {
            Ok(Some(v)) => v,
            _ => return,
        };
        let resp = {
            let mut st = state.lock().unwrap();
            match serde_json::from_value::<HubReq>(frame) {
                Ok(req) => handle_hub_req(req, &peer_ip, &mut st),
                Err(e) => HubResp::Err { error: format!("bad frame: {e}") },
            }
        };
        if write_frame(&mut wr, &serde_json::to_value(&resp).unwrap()).await.is_err() {
            return;
        }
    }
}

pub async fn serve_hub_listener(
    listener: TcpListener,
    data_dir: PathBuf,
    identity_seed: [u8; 32],
) -> std::io::Result<()> {
    std::fs::create_dir_all(&data_dir).ok();
    let entries = HubState::load(&data_dir);
    let state = std::sync::Arc::new(std::sync::Mutex::new(HubState {
        dir: data_dir,
        identity_seed,
        entries,
        register_rate: HashMap::new(),
    }));
    loop {
        let (stream, _peer) = listener.accept().await?;
        let st = state.clone();
        tokio::spawn(async move {
            let _ = handle_conn(stream, st).await;
        });
    }
}

pub async fn serve_hub(bind: &str, data_dir: &str) -> std::io::Result<()> {
    let dir = PathBuf::from(data_dir);
    std::fs::create_dir_all(&dir).ok();
    let seed = load_or_create_key_file(&dir.join("hub.key")).expect("hub identity key");
    let hub_id = ed25519_pubkey_b64(&seed);
    let listener = TcpListener::bind(bind).await?;
    eprintln!("roat-hub listening on {bind} data={data_dir} hub_id={hub_id}");
    serve_hub_listener(listener, dir, seed).await
}

// ---- client side ----

async fn hub_send(addr: &str, req: &HubReq) -> Result<HubResp, String> {
    use tokio::io::AsyncWriteExt;
    let mut stream = tokio::time::timeout(
        Duration::from_secs(5),
        TcpStream::connect(addr),
    )
    .await
    .map_err(|_| format!("connect {addr} timed out"))?
    .map_err(|e| format!("connect {addr}: {e}"))?;
    let v = serde_json::to_value(req).map_err(|e| e.to_string())?;
    write_frame(&mut stream, &v).await.map_err(|e| e.to_string())?;
    let _ = stream.flush().await;
    let resp_v = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut stream))
        .await
        .map_err(|_| "hub response timed out".to_string())?
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "hub closed connection".to_string())?;
    serde_json::from_value(resp_v).map_err(|e| e.to_string())
}

fn verify_ack(fingerprint: Option<&str>, kind: &str, hub_ts: u64, sig_b64: &str) -> Result<(), String> {
    let Some(fp) = fingerprint else { return Ok(()) };
    let msg = crate::proto::hub_ack_signing_bytes(kind, hub_ts);
    if verify_with_pubkey(fp, &msg, sig_b64) {
        Ok(())
    } else {
        Err("hub fingerprint mismatch".into())
    }
}

pub async fn register_node(hub: &HubConfig, record: &DescriptorRecord) -> Result<(), String> {
    match hub_send(&hub.addr, &HubReq::Register { record: record.clone() }).await? {
        HubResp::OkRegister { hub_ts, sig_b64 } => {
            verify_ack(hub.fingerprint.as_deref(), "register", hub_ts, &sig_b64)
        }
        HubResp::Err { error } => Err(error),
        _ => Err("unexpected hub response".into()),
    }
}

pub async fn heartbeat_node(hub: &HubConfig, node_id: &str, seed: &[u8; 32]) -> Result<(), String> {
    use ed25519_dalek::{Signer, SigningKey};
    let ts = now_ms();
    let msg = crate::proto::heartbeat_signing_bytes(node_id, ts);
    let sig = SigningKey::from_bytes(seed).sign(&msg).to_bytes();
    match hub_send(
        &hub.addr,
        &HubReq::Heartbeat {
            node_id: node_id.to_string(),
            ts,
            sig_b64: xsro_rs::b64u_encode(&sig),
        },
    )
    .await?
    {
        HubResp::OkHeartbeat { hub_ts, sig_b64 } => {
            verify_ack(hub.fingerprint.as_deref(), "heartbeat", hub_ts, &sig_b64)
        }
        HubResp::Err { error } => Err(error),
        _ => Err("unexpected hub response".into()),
    }
}

pub async fn fetch_directory(hub: &HubConfig) -> Result<Vec<DescriptorRecord>, String> {
    match hub_send(&hub.addr, &HubReq::List).await? {
        HubResp::OkList { hub_ts, records, sig_b64 } => {
            if let Some(fp) = &hub.fingerprint {
                let msg = crate::proto::hub_list_signing_bytes(hub_ts, &records);
                if !verify_with_pubkey(fp, &msg, &sig_b64) {
                    return Err("hub fingerprint mismatch".into());
                }
            }
            let now = now_ms();
            Ok(records
                .into_iter()
                .filter(|r| r.descriptor.expires_ms > now && verify_descriptor_record(r))
                .collect())
        }
        HubResp::Err { error } => Err(error),
        _ => Err("unexpected hub response".into()),
    }
}

pub fn make_descriptor(
    seed: &[u8; 32],
    addrs: Vec<String>,
    node_type: &str,
    capacity: u64,
    region: &str,
    ttl_ms: u64,
) -> DescriptorRecord {
    let pub_b64 = ed25519_pubkey_b64(seed);
    let descriptor = NodeDescriptor {
        node_id: pub_b64.clone(),
        signer_pub_b64: pub_b64,
        addrs,
        node_type: node_type.to_string(),
        capacity,
        region: region.to_string(),
        protocol: 1,
        expires_ms: now_ms() + ttl_ms,
    };
    sign_record(seed, descriptor, now_ms())
}
