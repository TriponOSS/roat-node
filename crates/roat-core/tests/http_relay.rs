use roat_core::identity::{now_ms, Identity};
use roat_core::proto::{poll_sig_msg, send_req, ClientReq, RelayResp};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn b64u(bytes: &[u8]) -> String {
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk.len();
        let buf = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        out.push(ALPHA[(buf[0] >> 2) as usize] as char);
        out.push(ALPHA[(((buf[0] & 0x3) << 4) | (buf[1] >> 4)) as usize] as char);
        if n > 1 {
            out.push(ALPHA[(((buf[1] & 0xf) << 2) | (buf[2] >> 6)) as usize] as char);
        }
        if n > 2 {
            out.push(ALPHA[(buf[2] & 0x3f) as usize] as char);
        }
    }
    out
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> String {
    let mut raw = Vec::new();
    let mut buf = [0u8; 2048];
    loop {
        let n = tokio::time::timeout(std::time::Duration::from_secs(10), stream.read(&mut buf))
            .await
            .expect("read request")
            .unwrap();
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&raw).to_string();
        if let Some(hdr_end) = text.find("\r\n\r\n") {
            let len: usize = text[..hdr_end]
                .lines()
                .find_map(|l| {
                    let l = l.to_ascii_lowercase();
                    l.strip_prefix("content-length:")
                        .and_then(|v| v.trim().parse().ok())
                })
                .unwrap_or(0);
            if text.len() >= hdr_end + 4 + len {
                return text;
            }
        }
    }
    String::from_utf8_lossy(&raw).to_string()
}

#[tokio::test]
async fn http_poll_roundtrip_against_loopback_worker() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let req = read_http_request(&mut stream).await;
        let body = r#"{"kind":"ok_poll","messages":[]}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(resp.as_bytes()).await.unwrap();
        req
    });

    let id = Identity::from_entropy(&[3u8; 32]).unwrap();
    let token = "loopback-token";
    let ts = now_ms();
    let sig_b64 = b64u(&id.ed_sign(&poll_sig_msg(token, ts)));
    let resp = send_req(
        &format!("http://{addr}"),
        &ClientReq::Poll {
            token: token.into(),
            ts,
            sig_b64,
        },
    )
    .await
    .expect("http poll roundtrip");
    assert!(
        matches!(resp, RelayResp::OkPoll { messages, has_more } if messages.is_empty() && !has_more)
    );

    let req = server.await.unwrap();
    assert!(
        req.starts_with("POST /relay "),
        "request line: {}",
        req.lines().next().unwrap_or("")
    );
    assert!(req.contains(r#""kind":"poll""#), "request body: {req}");
}

/// Live check against a deployed Worker (e.g. ../roat-cf): a poll for an
/// unregistered token must come back as RelayResp::Err without creating any
/// mailbox state. Run with:
/// ROAT_LIVE_HTTPS_NODE=https://roat-cf.example.workers.dev cargo test -p roat-core --test http_relay -- --ignored
#[tokio::test]
#[ignore = "live Worker check; set ROAT_LIVE_HTTPS_NODE"]
async fn live_https_worker_poll_unregistered() {
    let node = std::env::var("ROAT_LIVE_HTTPS_NODE").expect("ROAT_LIVE_HTTPS_NODE not set");
    let id = Identity::from_entropy(&[9u8; 32]).unwrap();
    let token = "live-https-test-token";
    let ts = now_ms();
    let sig_b64 = b64u(&id.ed_sign(&poll_sig_msg(token, ts)));
    let resp = send_req(
        &node,
        &ClientReq::Poll {
            token: token.into(),
            ts,
            sig_b64,
        },
    )
    .await
    .expect("live https poll");
    let resp_json = serde_json::to_string(&resp).unwrap_or_default();
    assert!(
        matches!(&resp, RelayResp::Err { error } if error == "unauthorized"),
        "unexpected live resp: {resp_json}"
    );
}
