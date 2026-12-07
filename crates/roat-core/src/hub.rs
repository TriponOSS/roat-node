//! Roat Hub: directory-only server. Nodes register signed descriptors and
//! heartbeat; clients fetch the list. The Hub stores no mailboxes and
//! never learns user->node mappings (clients place mail by hash locally).

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

use crate::identity::{ed_verify, now_ms};
use crate::proto::{
    create_private_dir_all, read_frame, ts_fresh, verify_descriptor_record, write_atomic,
    write_frame, DescriptorRecord, HubConfig, HubReq, HubResp, NodeDescriptor,
};

pub const HEARTBEAT_STALE_MS: u64 = 90_000;
pub const MAX_DESCRIPTORS: usize = 10_000;
const MAX_TTL_MS: u64 = 24 * 3600 * 1000;
const MAX_CONNS: usize = 512;

fn enforce_0600(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

pub fn load_or_create_key_file(path: &PathBuf) -> Result<[u8; 32], String> {
    match std::fs::read(path) {
        Ok(raw) => {
            // File exists: parse strictly, never silently rotate a corrupt key.
            if raw.len() == 32 {
                let mut k = [0u8; 32];
                k.copy_from_slice(&raw);
                enforce_0600(path);
                return Ok(k);
            }
            if let Ok(s) = std::str::from_utf8(&raw) {
                if let Ok(dec) = xsro_rs::b64u_decode_strict(s.trim()) {
                    if dec.len() == 32 {
                        let mut k = [0u8; 32];
                        k.copy_from_slice(&dec);
                        enforce_0600(path);
                        return Ok(k);
                    }
                }
            }
            return Err(format!("corrupt key file {}", path.display()));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("read key file {}: {e}", path.display())),
    }
    let mut k = [0u8; 32];
    getrandom::fill(&mut k).map_err(|e| e.to_string())?;
    if let Some(parent) = path.parent() {
        create_private_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    use std::io::Write;
    let mut f = opts.open(path).map_err(|e| e.to_string())?;
    f.write_all(&k).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    enforce_0600(path);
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
    ed_verify(pub_b64, msg, sig_b64).is_ok()
}

fn valid_addr_syntax(addr: &str) -> bool {
    if addr.is_empty() || addr.len() > 256 {
        return false;
    }
    if addr.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    if let Some(rest) = addr.strip_prefix("https://") {
        return !rest.is_empty() && !rest.starts_with('/');
    }
    // host:port (also accepts bracketed IPv6 literal)
    let Some((host, port)) = addr.rsplit_once(':') else {
        return false;
    };
    if host.is_empty() || host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) {
        return false;
    }
    matches!(port.parse::<u16>(), Ok(p) if p > 0)
}

fn is_loopback_addr(addr: &str) -> bool {
    let after = addr.split_once("://").map(|(_, r)| r).unwrap_or(addr);
    let host = after.split('/').next().unwrap_or(after);
    let host = host.rsplit_once('@').map(|(_, h)| h).unwrap_or(host);
    let host = if host.starts_with('[') {
        host.split(']')
            .next()
            .unwrap_or(host)
            .trim_start_matches('[')
    } else {
        host.split(':').next().unwrap_or(host)
    };
    host == "localhost" || host == "::1" || host.starts_with("127.")
}

fn fingerprint_required_error(addr: &str) -> Result<(), String> {
    if is_loopback_addr(addr) {
        Ok(())
    } else {
        Err("hub fingerprint required for non-loopback hub".into())
    }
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
    list_rate: HashMap<String, (u64, u64)>,
}

impl HubState {
    fn registry_path(&self) -> PathBuf {
        self.dir.join("hub-registry.json")
    }
    fn persist(&self) -> std::io::Result<()> {
        let list: Vec<serde_json::Value> = self
            .entries
            .values()
            .map(|e| serde_json::json!({"record": e.record, "last_seen_ms": e.last_seen_ms}))
            .collect();
        let bytes = serde_json::to_vec(&list)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        write_atomic(&self.registry_path(), &bytes)
    }
    fn prune(&mut self, now: u64) {
        self.entries
            .retain(|_, e| e.record.descriptor.expires_ms > now);
        self.register_rate
            .retain(|_, (start, _)| now.saturating_sub(*start) <= 600_000);
        self.list_rate
            .retain(|_, (start, _)| now.saturating_sub(*start) <= 600_000);
    }
    fn load(dir: &std::path::Path) -> BTreeMap<String, HubEntry> {
        let Ok(raw) = std::fs::read(dir.join("hub-registry.json")) else {
            return BTreeMap::new();
        };
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(&raw) else {
            return BTreeMap::new();
        };
        let mut map = BTreeMap::new();
        if let Some(arr) = v.as_array() {
            for item in arr {
                if let (Ok(record), Some(last)) = (
                    serde_json::from_value::<DescriptorRecord>(item["record"].clone()),
                    item["last_seen_ms"].as_u64(),
                ) {
                    map.insert(
                        record.descriptor.node_id.clone(),
                        HubEntry {
                            record,
                            last_seen_ms: last,
                        },
                    );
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

fn rate_limited(map: &mut HashMap<String, (u64, u64)>, ip: &str, limit: u64) -> bool {
    let now = now_ms();
    let entry = map.entry(ip.to_string()).or_insert((now, 0));
    if now.saturating_sub(entry.0) > 600_000 {
        *entry = (now, 0);
    }
    entry.1 += 1;
    entry.1 > limit
}

fn descriptor_valid(d: &NodeDescriptor, now: u64) -> bool {
    d.node_id.len() <= 128
        && d.signer_pub_b64.len() <= 64
        && !d.addrs.is_empty()
        && d.addrs.len() <= 8
        && d.addrs.iter().all(|a| valid_addr_syntax(a))
        && (d.node_type == "node" || d.node_type == "hub")
        && d.region.len() <= 64
        && d.expires_ms > now
        && d.expires_ms - now <= MAX_TTL_MS
}

fn handle_hub_req(req: HubReq, peer_ip: &str, state: &mut HubState) -> HubResp {
    let now = now_ms();
    match req {
        HubReq::Register { record } => {
            state.prune(now);
            let d = &record.descriptor;
            if !descriptor_valid(d, now)
                || !ts_fresh(record.ts)
                || !verify_descriptor_record(&record)
            {
                return HubResp::Err {
                    error: "invalid descriptor".into(),
                };
            }
            if state.entries.len() >= MAX_DESCRIPTORS && !state.entries.contains_key(&d.node_id) {
                return HubResp::Err {
                    error: "directory full".into(),
                };
            }
            if rate_limited(&mut state.register_rate, peer_ip, 20) {
                return HubResp::Err {
                    error: "rate limited".into(),
                };
            }
            let node_id = d.node_id.clone();
            let prev = state.entries.insert(
                node_id.clone(),
                HubEntry {
                    record,
                    last_seen_ms: now,
                },
            );
            if let Err(e) = state.persist() {
                match prev {
                    Some(old) => {
                        state.entries.insert(node_id, old);
                    }
                    None => {
                        state.entries.remove(&node_id);
                    }
                }
                return HubResp::Err {
                    error: format!("storage error: {e}"),
                };
            }
            HubResp::OkRegister {
                hub_ts: now,
                sig_b64: state.ack_sig("register", now),
            }
        }
        HubReq::Heartbeat {
            node_id,
            ts,
            sig_b64,
        } => {
            if !ts_fresh(ts) {
                return HubResp::Err {
                    error: "stale timestamp".into(),
                };
            }
            let Some(entry) = state.entries.get_mut(&node_id) else {
                return HubResp::Err {
                    error: "unknown node".into(),
                };
            };
            let pub_b64 = entry.record.descriptor.signer_pub_b64.clone();
            if !verify_with_pubkey(
                &pub_b64,
                &crate::proto::heartbeat_signing_bytes(&node_id, ts),
                &sig_b64,
            ) {
                return HubResp::Err {
                    error: "invalid heartbeat signature".into(),
                };
            }
            entry.last_seen_ms = now;
            if let Err(e) = state.persist() {
                return HubResp::Err {
                    error: format!("storage error: {e}"),
                };
            }
            HubResp::OkHeartbeat {
                hub_ts: now,
                sig_b64: state.ack_sig("heartbeat", now),
            }
        }
        HubReq::List => {
            state.prune(now);
            if rate_limited(&mut state.list_rate, peer_ip, 60) {
                return HubResp::Err {
                    error: "rate limited".into(),
                };
            }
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
                let at = if a.descriptor.node_type == "hub" {
                    0
                } else {
                    1
                };
                let bt = if b.descriptor.node_type == "hub" {
                    0
                } else {
                    1
                };
                at.cmp(&bt)
                    .then_with(|| a.descriptor.addrs.first().cmp(&b.descriptor.addrs.first()))
            });
            let sig = xsro_rs::b64u_encode(&sign_with(
                &state.identity_seed,
                &crate::proto::hub_list_signing_bytes(now, &records),
            ));
            HubResp::OkList {
                hub_ts: now,
                records,
                sig_b64: sig,
            }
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
        let frame = match tokio::time::timeout(Duration::from_secs(60), read_frame(&mut rd)).await {
            Ok(Ok(Some(v))) => v,
            _ => return,
        };
        let resp = {
            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
            match serde_json::from_value::<HubReq>(frame) {
                Ok(req) => handle_hub_req(req, &peer_ip, &mut st),
                Err(e) => HubResp::Err {
                    error: format!("bad frame: {e}"),
                },
            }
        };
        if write_frame(&mut wr, &serde_json::to_value(&resp).unwrap())
            .await
            .is_err()
        {
            return;
        }
    }
}

pub async fn serve_hub_listener(
    listener: TcpListener,
    data_dir: PathBuf,
    identity_seed: [u8; 32],
) -> std::io::Result<()> {
    let _ = create_private_dir_all(&data_dir);
    let mut entries = HubState::load(&data_dir);
    let load_now = now_ms();
    entries.retain(|_, e| e.record.descriptor.expires_ms > load_now);
    let state = std::sync::Arc::new(std::sync::Mutex::new(HubState {
        dir: data_dir,
        identity_seed,
        entries,
        register_rate: HashMap::new(),
        list_rate: HashMap::new(),
    }));
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_CONNS));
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

pub async fn serve_hub(bind: &str, data_dir: &str) -> std::io::Result<()> {
    let dir = PathBuf::from(data_dir);
    let _ = create_private_dir_all(&dir);
    let seed = load_or_create_key_file(&dir.join("hub.key")).expect("hub identity key");
    let hub_id = ed25519_pubkey_b64(&seed);
    let listener = TcpListener::bind(bind).await?;
    eprintln!("roat-hub listening on {bind} data={data_dir} hub_id={hub_id}");
    serve_hub_listener(listener, dir, seed).await
}

// ---- client side ----

async fn hub_send(addr: &str, req: &HubReq) -> Result<HubResp, String> {
    use tokio::io::AsyncWriteExt;
    let mut stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr))
        .await
        .map_err(|_| format!("connect {addr} timed out"))?
        .map_err(|e| format!("connect {addr}: {e}"))?;
    let v = serde_json::to_value(req).map_err(|e| e.to_string())?;
    tokio::time::timeout(Duration::from_secs(30), write_frame(&mut stream, &v))
        .await
        .map_err(|_| format!("write {addr} timed out"))?
        .map_err(|e| e.to_string())?;
    let _ = stream.flush().await;
    let resp_v = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut stream))
        .await
        .map_err(|_| "hub response timed out".to_string())?
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "hub closed connection".to_string())?;
    serde_json::from_value(resp_v).map_err(|e| e.to_string())
}

fn verify_ack(hub: &HubConfig, kind: &str, hub_ts: u64, sig_b64: &str) -> Result<(), String> {
    let Some(fp) = hub.fingerprint.as_deref() else {
        return fingerprint_required_error(&hub.addr);
    };
    let msg = crate::proto::hub_ack_signing_bytes(kind, hub_ts);
    if verify_with_pubkey(fp, &msg, sig_b64) {
        Ok(())
    } else {
        Err("hub fingerprint mismatch".into())
    }
}

pub async fn register_node(hub: &HubConfig, record: &DescriptorRecord) -> Result<(), String> {
    match hub_send(
        &hub.addr,
        &HubReq::Register {
            record: record.clone(),
        },
    )
    .await?
    {
        HubResp::OkRegister { hub_ts, sig_b64 } => verify_ack(hub, "register", hub_ts, &sig_b64),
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
        HubResp::OkHeartbeat { hub_ts, sig_b64 } => verify_ack(hub, "heartbeat", hub_ts, &sig_b64),
        HubResp::Err { error } => Err(error),
        _ => Err("unexpected hub response".into()),
    }
}

pub async fn fetch_directory(hub: &HubConfig) -> Result<Vec<DescriptorRecord>, String> {
    match hub_send(&hub.addr, &HubReq::List).await? {
        HubResp::OkList {
            hub_ts,
            records,
            sig_b64,
        } => {
            match &hub.fingerprint {
                Some(fp) => {
                    let msg = crate::proto::hub_list_signing_bytes(hub_ts, &records);
                    if !verify_with_pubkey(fp, &msg, &sig_b64) {
                        return Err("hub fingerprint mismatch".into());
                    }
                }
                None => fingerprint_required_error(&hub.addr)?,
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
