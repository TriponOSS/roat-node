use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use xsro_rs::EnvelopeV3;

pub const MAX_FRAME: usize = 2 * 1024 * 1024;
pub const MAX_ENVELOPE_JSON: usize = 1024 * 1024;

#[derive(Clone, Serialize, Deserialize)]
pub struct RelayNode {
    pub id: String,
    pub addr: String, // host:port
}

pub fn parse_nodes_env(s: &str) -> Vec<RelayNode> {
    s.split(',')
        .map(|a| a.trim())
        .filter(|a| !a.is_empty())
        .enumerate()
        .map(|(i, a)| RelayNode { id: format!("node-{i}"), addr: a.to_string() })
        .collect()
}

pub fn load_nodes_file(path: &str) -> Vec<RelayNode> {
    let Ok(raw) = std::fs::read(path) else { return Vec::new() };
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&raw) else { return Vec::new() };
    let Some(arr) = v.as_array() else { return Vec::new() };
    arr.iter()
        .filter_map(|e| {
            if let Some(s) = e.as_str() {
                Some(RelayNode { id: s.to_string(), addr: s.to_string() })
            } else if let Some(o) = e.as_object() {
                let addr = o.get("addr")?.as_str()?.to_string();
                let id = o.get("id").and_then(|x| x.as_str()).unwrap_or(&addr).to_string();
                Some(RelayNode { id, addr })
            } else {
                None
            }
        })
        .collect()
}

pub fn load_nodes(config_dir: &str) -> Vec<RelayNode> {
    if let Ok(env) = std::env::var("ROAT_NODES") {
        let nodes = parse_nodes_env(&env);
        if !nodes.is_empty() {
            return nodes;
        }
    }
    let manual = load_nodes_file(&format!("{config_dir}/nodes.json"));
    if !manual.is_empty() {
        return manual;
    }
    load_nodes_file(&format!("{config_dir}/resolved-nodes.json"))
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClientReq {
    Register {
        token: String,
        signer_ed_b64: String,
        ts: u64,
        sig_b64: String,
    },
    Deposit {
        token: String,
        recipient_signer_ed_b64: String,
        envelope: EnvelopeV3,
    },
    Poll {
        token: String,
        ts: u64,
        sig_b64: String,
    },
    Delete {
        token: String,
        ids: Vec<String>,
        ts: u64,
        sig_b64: String,
    },
}

#[derive(Clone, Serialize, Deserialize)]
pub struct StoredMsg {
    pub id: String,
    pub envelope: EnvelopeV3,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RelayResp {
    OkRegister,
    OkDeposit { id: String },
    OkPoll { messages: Vec<StoredMsg> },
    OkDelete { deleted: usize },
    Err { error: String },
}

pub async fn write_frame<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    value: &serde_json::Value,
) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(value).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    if bytes.len() > MAX_FRAME {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "frame too large"));
    }
    w.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    w.write_all(&bytes).await?;
    w.flush().await
}

pub async fn read_frame<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
) -> std::io::Result<Option<serde_json::Value>> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "frame too large"));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok(Some(serde_json::from_slice(&buf).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?))
}

pub type BoxResult<T> = Result<T, String>;

pub async fn send_req(node_addr: &str, req: &ClientReq) -> BoxResult<RelayResp> {
    let mut stream = TcpStream::connect(node_addr)
        .await
        .map_err(|e| format!("connect {node_addr}: {e}"))?;
    let v = serde_json::to_value(req).map_err(|e| e.to_string())?;
    write_frame(&mut stream, &v).await.map_err(|e| e.to_string())?;
    let resp_v = read_frame(&mut stream)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "relay closed connection".to_string())?;
    serde_json::from_value(resp_v).map_err(|e| e.to_string())
}

pub fn register_sig_msg(token: &str, ts: u64) -> String {
    format!("roat/v1/register/{token}/{ts}")
}
pub fn poll_sig_msg(token: &str, ts: u64) -> String {
    format!("roat/v1/poll/{token}/{ts}")
}
pub fn delete_sig_msg(token: &str, ids: &[String], ts: u64) -> String {
    format!("roat/v1/delete/{token}/{}/{}", ids.join(","), ts)
}

// ---- Hub directory protocol (Network v2) ----

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeDescriptor {
    pub node_id: String,
    pub signer_pub_b64: String,
    pub addrs: Vec<String>,
    pub node_type: String, // "node" | "hub"
    pub capacity: u64,
    pub region: String,
    pub protocol: u32,
    pub expires_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DescriptorRecord {
    pub descriptor: NodeDescriptor,
    pub sig_b64: String,
    pub ts: u64,
}

pub fn descriptor_signing_bytes(d: &NodeDescriptor, ts: u64) -> Vec<u8> {
    format!(
        "roat/hub/register/v1|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        d.node_id,
        d.signer_pub_b64,
        d.addrs.join(","),
        d.node_type,
        d.capacity,
        d.region,
        d.protocol,
        d.expires_ms,
        ts
    )
    .into_bytes()
}

pub fn heartbeat_signing_bytes(node_id: &str, ts: u64) -> Vec<u8> {
    format!("roat/hub/heartbeat/v1|{node_id}|{ts}").into_bytes()
}

pub fn hub_ack_signing_bytes(kind: &str, hub_ts: u64) -> Vec<u8> {
    format!("roat/hub/ack/v1|{kind}|{hub_ts}").into_bytes()
}

pub fn hub_list_signing_bytes(hub_ts: u64, records: &[DescriptorRecord]) -> Vec<u8> {
    let mut v = format!("roat/hub/list/v1|{hub_ts}|").into_bytes();
    v.extend_from_slice(&serde_json::to_vec(records).unwrap_or_default());
    v
}

pub fn verify_descriptor_record(rec: &DescriptorRecord) -> bool {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let Ok(pub_raw) = xsro_rs::b64u_decode_strict(&rec.descriptor.signer_pub_b64) else { return false };
    if pub_raw.len() != 32 {
        return false;
    }
    if xsro_rs::b64u_encode(&pub_raw) != rec.descriptor.node_id {
        return false;
    }
    let Ok(sig_raw) = xsro_rs::b64u_decode_strict(&rec.sig_b64) else { return false };
    if sig_raw.len() != 64 {
        return false;
    }
    let Ok(pk) = VerifyingKey::from_bytes(pub_raw.as_slice().try_into().unwrap()) else { return false };
    let sig_arr: [u8; 64] = sig_raw.as_slice().try_into().unwrap();
    pk.verify(
        &descriptor_signing_bytes(&rec.descriptor, rec.ts),
        &Signature::from_bytes(&sig_arr),
    )
    .is_ok()
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HubReq {
    Register { record: DescriptorRecord },
    Heartbeat { node_id: String, ts: u64, sig_b64: String },
    List,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HubResp {
    OkRegister { hub_ts: u64, sig_b64: String },
    OkHeartbeat { hub_ts: u64, sig_b64: String },
    OkList { hub_ts: u64, records: Vec<DescriptorRecord>, sig_b64: String },
    Err { error: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HubConfig {
    pub addr: String,
    pub fingerprint: Option<String>,
}

pub fn parse_hubs_csv(s: &str) -> Vec<HubConfig> {
    s.split(',')
        .map(|part| part.trim())
        .filter(|part| !part.is_empty())
        .map(|part| match part.split_once('@') {
            Some((addr, fp)) if !fp.trim().is_empty() => HubConfig {
                addr: addr.trim().to_string(),
                fingerprint: Some(fp.trim().to_string()),
            },
            Some((addr, _)) => HubConfig {
                addr: addr.trim().to_string(),
                fingerprint: None,
            },
            None => HubConfig {
                addr: part.to_string(),
                fingerprint: None,
            },
        })
        .collect()
}

pub fn load_hubs_file(path: &str) -> Vec<HubConfig> {
    let Ok(raw) = std::fs::read(path) else { return Vec::new() };
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&raw) else { return Vec::new() };
    let Some(arr) = v.as_array() else { return Vec::new() };
    arr.iter()
        .filter_map(|e| {
            if let Some(s) = e.as_str() {
                let mut c = parse_hubs_csv(s);
                c.into_iter().next()
            } else if let Some(o) = e.as_object() {
                Some(HubConfig {
                    addr: o.get("addr")?.as_str()?.to_string(),
                    fingerprint: o.get("fingerprint").and_then(|x| x.as_str()).map(|x| x.to_string()),
                })
            } else {
                None
            }
        })
        .collect()
}

pub fn save_hubs_file(path: &str, hubs: &[HubConfig]) -> Result<(), String> {
    if let Some(parent) = std::path::Path::new(path).parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let v: Vec<serde_json::Value> = hubs
        .iter()
        .map(|h| match &h.fingerprint {
            Some(fp) => serde_json::json!({"addr": h.addr, "fingerprint": fp}),
            None => serde_json::json!({"addr": h.addr}),
        })
        .collect();
    std::fs::write(path, serde_json::to_vec(&v).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    Ok(())
}
