use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Write as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use xsro_rs::EnvelopeV3;

pub const MAX_FRAME: usize = 2 * 1024 * 1024;
pub const MAX_ENVELOPE_JSON: usize = 1536 * 1024;
/// ML-DSA-87 public key length (bytes), as carried in `signer_pq_b64`.
pub const PQ_PUBKEY_LEN: usize = 2592;

/// Length-prefixed signing encoding shared with the CF relay: every part is
/// framed as `u32 BE len || part bytes` and concatenated. Ambiguous
/// concatenations (e.g. token/ts boundaries) can no longer collide.
pub fn lp_signing_bytes(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in parts {
        out.extend_from_slice(&(p.len() as u32).to_be_bytes());
        out.extend_from_slice(p);
    }
    out
}

pub fn ts_fresh(ts: u64) -> bool {
    crate::identity::now_ms().abs_diff(ts) < 10 * 60 * 1000
}

/// Atomically replace `path` with `bytes`: write a same-directory temp file
/// (0600), sync it, then rename over the destination.
pub fn write_atomic(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_name = format!(
        ".tmp-{}-{}-{}",
        path.file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "file".into()),
        std::process::id(),
        n
    );
    let tmp = path.with_file_name(tmp_name);
    let write = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    if write.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write
}

/// Create a directory (and parents) and tighten it to 0700 on Unix.
pub fn create_private_dir_all(path: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Decode base64 accepting both standard (`+/`, padded) and base64url
/// (no-pad) alphabets and optional whitespace / data-URL prefix. Used for
/// file payloads that originate in the webview (FileReader produces
/// standard base64), where the strict protocol decoder would reject `+`,
/// `/` and `=` padding.
pub fn b64_decode_any(s: &str) -> Result<Vec<u8>, String> {
    let mut t = s.trim();
    if let Some(rest) = t.strip_prefix("data:") {
        if let Some(idx) = rest.find(',') {
            t = &rest[idx + 1..];
        }
    }
    let cleaned: String = t
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'=')
        .map(|b| match b {
            b'+' => '-',
            b'/' => '_',
            other => other as char,
        })
        .collect();
    xsro_rs::b64u_decode_strict(&cleaned).map_err(|e| e.to_string())
}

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
        .map(|(i, a)| RelayNode {
            id: format!("node-{i}"),
            addr: a.to_string(),
        })
        .collect()
}

pub fn load_nodes_file(path: &str) -> Vec<RelayNode> {
    let Ok(raw) = std::fs::read(path) else {
        return Vec::new();
    };
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&raw) else {
        return Vec::new();
    };
    let Some(arr) = v.as_array() else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|e| {
            if let Some(s) = e.as_str() {
                Some(RelayNode {
                    id: s.to_string(),
                    addr: s.to_string(),
                })
            } else if let Some(o) = e.as_object() {
                let addr = o.get("addr")?.as_str()?.to_string();
                let id = o
                    .get("id")
                    .and_then(|x| x.as_str())
                    .unwrap_or(&addr)
                    .to_string();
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
        /// Signer-derived userid (see identity::derive_userid_from_signer):
        /// binds the mailbox token to the signer keys, anti-squatting.
        userid: String,
        signer_ed_b64: String,
        signer_pq_b64: String,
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
    OkDeposit {
        id: String,
    },
    OkPoll {
        messages: Vec<StoredMsg>,
        /// True when the mailbox holds more messages than this page; the
        /// client deletes processed ids, so the next poll advances.
        #[serde(default)]
        has_more: bool,
    },
    OkDelete {
        deleted: usize,
    },
    Err {
        error: String,
    },
}

pub async fn write_frame_bytes<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    bytes: &[u8],
) -> std::io::Result<()> {
    if bytes.len() > MAX_FRAME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    // One write for length+payload instead of two (avoids extra syscalls and
    // Nagle-delayed second segments on the small poll/register frames).
    let mut buf = Vec::with_capacity(4 + bytes.len());
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
    w.write_all(&buf).await?;
    w.flush().await
}

pub async fn write_frame<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    value: &serde_json::Value,
) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(value)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    write_frame_bytes(w, &bytes).await
}

pub async fn read_frame_bytes<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok(Some(buf))
}

pub async fn read_frame<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
) -> std::io::Result<Option<serde_json::Value>> {
    match read_frame_bytes(r).await? {
        Some(buf) => {
            Ok(Some(serde_json::from_slice(&buf).map_err(|e| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, e)
            })?))
        }
        None => Ok(None),
    }
}

pub type BoxResult<T> = Result<T, String>;

/// Relay endpoint URL for an http(s) node address: a bare origin
/// (`https://host.workers.dev`) gets the `/relay` path appended; an address
/// that already carries a path is used as-is.
pub fn http_relay_url(node_addr: &str) -> String {
    let trimmed = node_addr.trim_end_matches('/');
    let after_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    if after_scheme.contains('/') {
        trimmed.to_string()
    } else {
        format!("{trimmed}/relay")
    }
}

fn http_client() -> &'static reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            // Cloudflare edge answers some library-default UAs with error 1010
            // before the request reaches the Worker (seen with python-urllib).
            .user_agent(concat!("roat/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("reqwest client")
    })
}

/// Latest GitHub release of the public roat repo (for Settings > Updates).
#[derive(Clone, Debug)]
pub struct LatestRelease {
    pub tag: String,
    pub url: String,
    pub name: String,
    pub assets: Vec<ReleaseAsset>,
}

#[derive(Clone, Debug)]
pub struct ReleaseAsset {
    pub name: String,
    pub url: String,
    pub size: u64,
    /// `sha256:<hex>` digest from the GitHub API, if advertised.
    pub digest: Option<String>,
}

pub async fn fetch_latest_release() -> BoxResult<LatestRelease> {
    // List releases and pick the highest published version ourselves instead
    // of trusting GitHub's /releases/latest pointer: that endpoint ignores
    // drafts (and prereleases), so a freshly tagged release still sitting as
    // a draft — or a newer release published after an older one — made the
    // updater compare against a stale version and report "latest" wrongly.
    let resp = http_client()
        .get("https://api.github.com/repos/TriponOSS/roat/releases?per_page=20")
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| format!("connect github.com: {e}"))?;
    let status = resp.status();
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("connect github.com: {e}"))?;
    if !status.is_success() {
        return Err(format!("github releases: HTTP {status}"));
    }
    let v: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    select_latest_release(&v).ok_or_else(|| "no published release found".into())
}

fn cmp_release_tag(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let parse = |s: &str| {
        let s = s.trim().trim_start_matches('v');
        let (core, pre) = match s.split_once('-') {
            Some((c, p)) => (c, !p.is_empty()),
            None => (s.split('+').next().unwrap_or(s), false),
        };
        let parts: Vec<u64> = core
            .split('.')
            .map(|x| {
                x.chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect::<String>()
                    .parse()
                    .unwrap_or(0)
            })
            .collect();
        (parts, pre)
    };
    let (pa, pre_a) = parse(a);
    let (pb, pre_b) = parse(b);
    for i in 0..pa.len().max(pb.len()) {
        let ord = pa
            .get(i)
            .copied()
            .unwrap_or(0)
            .cmp(&pb.get(i).copied().unwrap_or(0));
        if ord != Ordering::Equal {
            return ord;
        }
    }
    match (pre_a, pre_b) {
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        _ => Ordering::Equal,
    }
}

fn release_from_json(v: &serde_json::Value) -> Option<LatestRelease> {
    let tag = v.get("tag_name")?.as_str()?.to_string();
    Some(LatestRelease {
        url: v
            .get("html_url")
            .and_then(|x| x.as_str())
            .unwrap_or_default()
            .to_string(),
        name: v
            .get("name")
            .and_then(|x| x.as_str())
            .unwrap_or(&tag)
            .to_string(),
        assets: v
            .get("assets")
            .and_then(|a| a.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|a| {
                        Some(ReleaseAsset {
                            name: a.get("name")?.as_str()?.to_string(),
                            url: a.get("browser_download_url")?.as_str()?.to_string(),
                            size: a.get("size").and_then(|s| s.as_u64()).unwrap_or(0),
                            digest: a
                                .get("digest")
                                .and_then(|d| d.as_str())
                                .map(|s| s.to_string()),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default(),
        tag,
    })
}

fn select_latest_release(list: &serde_json::Value) -> Option<LatestRelease> {
    let arr = list.as_array()?;
    let mut best: Option<LatestRelease> = None;
    for item in arr {
        if item.get("draft").and_then(|d| d.as_bool()).unwrap_or(false) {
            continue;
        }
        if item
            .get("prerelease")
            .and_then(|d| d.as_bool())
            .unwrap_or(false)
        {
            continue;
        }
        let Some(rel) = release_from_json(item) else {
            continue;
        };
        let replace = match &best {
            None => true,
            Some(b) => cmp_release_tag(&rel.tag, &b.tag) == std::cmp::Ordering::Greater,
        };
        if replace {
            best = Some(rel);
        }
    }
    best
}

/// Separate client for release-asset downloads: the shared 30s total
/// timeout would abort an ~90 MB download on a slow link mid-body
/// ("error decoding response body"). Downloads get 10 minutes instead.
fn download_client() -> &'static reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(15))
            .timeout(std::time::Duration::from_secs(600))
            .user_agent(concat!("roat/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("reqwest download client")
    })
}

fn download_host_allowed(url: &reqwest::Url) -> bool {
    if url.scheme() != "https" {
        return false;
    }
    match url.host_str() {
        Some(h) => {
            h == "github.com"
                || h == "githubusercontent.com"
                || h.ends_with(".githubusercontent.com")
        }
        None => false,
    }
}

/// Stream a release asset to `dest` (used by the in-app updater), retrying
/// a few times on transient mid-body failures. Fails closed: https-only,
/// final URL must be on an allowlisted GitHub host, byte count capped at
/// the advertised size (when known), and the streamed SHA-256 must match
/// `expected_sha256_hex` before success is returned. Returns bytes written.
pub async fn download_to_file(
    url: &str,
    dest: &std::path::Path,
    expected_size: u64,
    expected_sha256_hex: &str,
) -> BoxResult<u64> {
    use tokio::io::AsyncWriteExt;
    if !url.starts_with("https://") {
        return Err("refusing non-https download URL".into());
    }
    let expected = expected_sha256_hex.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("missing or invalid expected sha256 digest".into());
    }
    let mut last_err = String::new();
    for _attempt in 0..3 {
        let attempt = async {
            let mut resp = download_client()
                .get(url)
                .send()
                .await
                .map_err(|e| format!("connect {url}: {e}"))?;
            if !download_host_allowed(resp.url()) {
                return Err(format!(
                    "download redirect to disallowed host: {}",
                    resp.url()
                ));
            }
            if !resp.status().is_success() {
                return Err(format!("download failed: HTTP {}", resp.status()));
            }
            let mut file = tokio::fs::File::create(dest)
                .await
                .map_err(|e| format!("create {}: {e}", dest.display()))?;
            let mut hasher = Sha256::new();
            let mut total: u64 = 0;
            while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
                total += chunk.len() as u64;
                if expected_size > 0 && total > expected_size {
                    drop(file);
                    let _ = tokio::fs::remove_file(dest).await;
                    return Err("download exceeded advertised size".into());
                }
                hasher.update(&chunk);
                file.write_all(&chunk).await.map_err(|e| e.to_string())?;
            }
            file.flush().await.map_err(|e| e.to_string())?;
            drop(file);
            let actual: String = hasher
                .finalize()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            if actual != expected {
                let _ = tokio::fs::remove_file(dest).await;
                return Err("download sha256 mismatch".into());
            }
            Ok::<u64, String>(total)
        };
        match attempt.await {
            Ok(n) => return Ok(n),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Same ClientReq/RelayResp JSON as the TCP path, over HTTP(S). The Worker
/// answers relay errors as `{"kind":"err",...}` JSON (HTTP 200), so the body
/// is parsed as a RelayResp regardless of status; the 2 MiB frame cap is
/// enforced on the response bytes, mirroring read_frame.
pub async fn send_req_http(node_addr: &str, req: &ClientReq) -> BoxResult<RelayResp> {
    let url = http_relay_url(node_addr);
    let resp = http_client()
        .post(&url)
        .json(req)
        .send()
        .await
        .map_err(|e| format!("connect {node_addr}: {e}"))?;
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("connect {node_addr}: {e}"))?;
    if bytes.len() > MAX_FRAME {
        return Err("frame too large".to_string());
    }
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}

pub async fn send_req(node_addr: &str, req: &ClientReq) -> BoxResult<RelayResp> {
    // Worker nodes (Cloudflare et al.) cannot accept raw TCP — they are
    // addressed by URL and speak the same JSON over HTTP(S) instead.
    if node_addr.starts_with("http://") || node_addr.starts_with("https://") {
        return send_req_http(node_addr, req).await;
    }
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        TcpStream::connect(node_addr),
    )
    .await
    .map_err(|_| format!("connect {node_addr}: timed out"))?
    .map_err(|e| format!("connect {node_addr}: {e}"))?;
    let _ = stream.set_nodelay(true);
    // Serialize the request once and parse the response directly (no
    // intermediate serde_json::Value round-trips on either side).
    let bytes = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        write_frame_bytes(&mut stream, &bytes),
    )
    .await
    .map_err(|_| format!("write {node_addr}: timed out"))?
    .map_err(|e| e.to_string())?;
    let resp_bytes = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        read_frame_bytes(&mut stream),
    )
    .await
    .map_err(|_| format!("read {node_addr}: timed out"))?
    .map_err(|e| e.to_string())?
    .ok_or_else(|| "relay closed connection".to_string())?;
    serde_json::from_slice(&resp_bytes).map_err(|e| e.to_string())
}

// Length-prefixed signed messages (relay + CF Worker must agree byte-for-byte):
// register = LP["roat/v1/register", token, ts-decimal]
// poll     = LP["roat/v1/poll", token, ts-decimal]
// delete   = LP["roat/v1/delete", token, ts-decimal, id, id, ...]
pub fn register_sig_msg(token: &str, ts: u64) -> Vec<u8> {
    lp_signing_bytes(&[
        b"roat/v1/register",
        token.as_bytes(),
        ts.to_string().as_bytes(),
    ])
}
pub fn poll_sig_msg(token: &str, ts: u64) -> Vec<u8> {
    lp_signing_bytes(&[b"roat/v1/poll", token.as_bytes(), ts.to_string().as_bytes()])
}
pub fn delete_sig_msg(token: &str, ids: &[String], ts: u64) -> Vec<u8> {
    let ts_str = ts.to_string();
    let mut parts: Vec<&[u8]> = vec![b"roat/v1/delete", token.as_bytes(), ts_str.as_bytes()];
    parts.extend(ids.iter().map(|i| i.as_bytes()));
    lp_signing_bytes(&parts)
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
    // Length-prefixed: domain, each scalar field, and each addr as its own part.
    let capacity = d.capacity.to_string();
    let protocol = d.protocol.to_string();
    let expires = d.expires_ms.to_string();
    let ts_str = ts.to_string();
    let mut parts: Vec<&[u8]> = vec![
        b"roat/hub/register/v1",
        d.node_id.as_bytes(),
        d.signer_pub_b64.as_bytes(),
    ];
    parts.extend(d.addrs.iter().map(|a| a.as_bytes()));
    parts.push(d.node_type.as_bytes());
    parts.push(capacity.as_bytes());
    parts.push(d.region.as_bytes());
    parts.push(protocol.as_bytes());
    parts.push(expires.as_bytes());
    parts.push(ts_str.as_bytes());
    lp_signing_bytes(&parts)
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
    let Ok(pub_raw) = xsro_rs::b64u_decode_strict(&rec.descriptor.signer_pub_b64) else {
        return false;
    };
    if pub_raw.len() != 32 {
        return false;
    }
    if xsro_rs::b64u_encode(&pub_raw) != rec.descriptor.node_id {
        return false;
    }
    let Ok(sig_raw) = xsro_rs::b64u_decode_strict(&rec.sig_b64) else {
        return false;
    };
    if sig_raw.len() != 64 {
        return false;
    }
    let Ok(pk) = VerifyingKey::from_bytes(pub_raw.as_slice().try_into().unwrap()) else {
        return false;
    };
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
    Register {
        record: DescriptorRecord,
    },
    Heartbeat {
        node_id: String,
        ts: u64,
        sig_b64: String,
    },
    List,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HubResp {
    OkRegister {
        hub_ts: u64,
        sig_b64: String,
    },
    OkHeartbeat {
        hub_ts: u64,
        sig_b64: String,
    },
    OkList {
        hub_ts: u64,
        records: Vec<DescriptorRecord>,
        sig_b64: String,
    },
    Err {
        error: String,
    },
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
    let Ok(raw) = std::fs::read(path) else {
        return Vec::new();
    };
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&raw) else {
        return Vec::new();
    };
    let Some(arr) = v.as_array() else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|e| {
            if let Some(s) = e.as_str() {
                let c = parse_hubs_csv(s);
                c.into_iter().next()
            } else if let Some(o) = e.as_object() {
                Some(HubConfig {
                    addr: o.get("addr")?.as_str()?.to_string(),
                    fingerprint: o
                        .get("fingerprint")
                        .and_then(|x| x.as_str())
                        .map(|x| x.to_string()),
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
    write_atomic(
        std::path::Path::new(path),
        &serde_json::to_vec(&v).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{cmp_release_tag, http_relay_url, select_latest_release};
    use std::cmp::Ordering;

    fn rel(tag: &str, draft: bool, prerelease: bool) -> serde_json::Value {
        serde_json::json!({
            "tag_name": tag,
            "draft": draft,
            "prerelease": prerelease,
            "html_url": format!("https://github.com/TriponOSS/roat/releases/tag/{tag}"),
            "name": format!("roat {tag}"),
            "assets": [{
                "name": "roat_0.6.5_amd64.AppImage",
                "browser_download_url": "https://github.com/TriponOSS/roat/releases/download/v0.6.5/roat_0.6.5_amd64.AppImage",
                "size": 42,
                "digest": "sha256:9155bcfa4e4791ea21d54fb410b88297f9bcf6cde884ad230839a72c6bfaea80"
            }]
        })
    }

    #[test]
    fn select_latest_picks_highest_published_and_skips_drafts() {
        // The pre-fix bug: v0.6.x releases sat as drafts, GitHub's /latest
        // ignored them, and the updater compared against v0.5.2.
        let list = serde_json::json!([
            rel("v0.5.2", false, false),
            rel("v0.6.5", true, false),
            rel("v0.6.4", false, false),
            rel("v0.9.9", false, true),
        ]);
        let picked = select_latest_release(&list).expect("a published release exists");
        assert_eq!(picked.tag, "v0.6.4");
        assert_eq!(picked.assets.len(), 1);
        assert_eq!(picked.assets[0].size, 42);
    }

    #[test]
    fn select_latest_orders_by_version_not_list_position() {
        let list = serde_json::json!([
            rel("v0.6.0", false, false),
            rel("v0.6.5", false, false),
            rel("v0.6.4", false, false),
        ]);
        assert_eq!(select_latest_release(&list).expect("picked").tag, "v0.6.5");
        assert!(select_latest_release(&serde_json::json!([])).is_none());
        assert!(select_latest_release(&serde_json::json!([rel("v1.0.0", true, false)])).is_none());
    }

    #[test]
    fn release_tag_compare_handles_v_prefix_and_prerelease() {
        assert_eq!(cmp_release_tag("v0.6.5", "0.6.4"), Ordering::Greater);
        assert_eq!(cmp_release_tag("0.6.5", "v0.6.5"), Ordering::Equal);
        assert_eq!(cmp_release_tag("v0.6.5-beta1", "v0.6.5"), Ordering::Less);
        assert_eq!(cmp_release_tag("v0.10.0", "v0.9.9"), Ordering::Greater);
    }

    #[test]
    fn http_relay_url_appends_relay_to_bare_origin() {
        assert_eq!(
            http_relay_url("https://roat-cf.example.workers.dev"),
            "https://roat-cf.example.workers.dev/relay"
        );
        assert_eq!(
            http_relay_url("https://roat-cf.example.workers.dev/"),
            "https://roat-cf.example.workers.dev/relay"
        );
        assert_eq!(
            http_relay_url("http://127.0.0.1:8787"),
            "http://127.0.0.1:8787/relay"
        );
    }

    #[test]
    fn http_relay_url_keeps_explicit_path() {
        assert_eq!(
            http_relay_url("https://roat-cf.example.workers.dev/relay"),
            "https://roat-cf.example.workers.dev/relay"
        );
        assert_eq!(
            http_relay_url("https://example.com/custom"),
            "https://example.com/custom"
        );
    }
}
