use roat_core::engine::Core;
use roat_core::identity::{derive_userid_from_signer, mailbox_token, now_ms, Identity};
use roat_core::proto::{
    delete_sig_msg, poll_sig_msg, register_sig_msg, send_req, ClientReq, RelayResp,
};
use roat_core::relay::{serve_listener, RelayConfig};
use roat_core::state::AppState;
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

fn signer_userid(id: &Identity) -> String {
    derive_userid_from_signer(&id.signer.public.ed25519, &id.signer.public.mldsa87)
}

fn register_req(id: &Identity, ts: u64) -> ClientReq {
    let token = id.mailbox_token.clone();
    let sig = id.ed_sign(&register_sig_msg(&token, ts));
    ClientReq::Register {
        token,
        userid: signer_userid(id),
        signer_ed_b64: id.ed_public_b64(),
        signer_pq_b64: id.pq_public_b64(),
        ts,
        sig_b64: b64u(&sig),
    }
}

fn poll_req(id: &Identity, token: &str, ts: u64) -> ClientReq {
    let sig = id.ed_sign(&poll_sig_msg(token, ts));
    ClientReq::Poll {
        token: token.into(),
        ts,
        sig_b64: b64u(&sig),
    }
}

fn err_string(resp: RelayResp) -> String {
    match resp {
        RelayResp::Err { error } => error,
        _ => panic!("expected Err response"),
    }
}

fn xsro_env(i: u8, ciphertext_len: usize) -> xsro_rs::EnvelopeV3 {
    xsro_rs::EnvelopeV3 {
        version: 3,
        suite: xsro_rs::ENVELOPE_SUITE_V3.into(),
        recipient_key_id: b64u(&[1u8; 32]),
        sender_key_id: b64u(&[2u8; 32]),
        message_id: b64u(&[i; 16]),
        encapsulation: b64u(&[3u8; 64]),
        ciphertext: b64u(&vec![7u8; ciphertext_len]),
        signature: b64u(&[4u8; 64]),
        signature_pq: b64u(&[5u8; 128]),
    }
}

#[tokio::test]
async fn hostile_relay_paths() {
    let dir = std::env::temp_dir().join(format!("roat-hostile-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(serve_listener(
        listener,
        RelayConfig {
            data_dir: dir.clone(),
        },
    ));

    let id = Identity::from_entropy(&[11u8; 32]).unwrap();
    let token = id.mailbox_token.clone();

    // 1) Token format rejection: traversal / non-hex / wrong length.
    for bad in ["../etc/passwd", "xyz", &"A".repeat(64), &"a".repeat(63)] {
        let resp = send_req(&addr, &poll_req(&id, bad, now_ms()))
            .await
            .unwrap();
        assert_eq!(err_string(resp), "unauthorized", "bad token {bad}");
    }

    // 2) Register binding: wrong pq length.
    let ts = now_ms();
    let sig = id.ed_sign(&register_sig_msg(&token, ts));
    let req = ClientReq::Register {
        token: token.clone(),
        userid: signer_userid(&id),
        signer_ed_b64: id.ed_public_b64(),
        signer_pq_b64: b64u(&[0u8; 32]),
        ts,
        sig_b64: b64u(&sig),
    };
    assert_eq!(
        err_string(send_req(&addr, &req).await.unwrap()),
        "unauthorized"
    );

    // 3) Register binding: contact userid instead of signer-derived userid
    //    (token computed from that wrong userid) — squat attempt.
    let ts = now_ms();
    let wrong_token = mailbox_token(&id.userid);
    let sig = id.ed_sign(&register_sig_msg(&wrong_token, ts));
    let req = ClientReq::Register {
        token: wrong_token,
        userid: id.userid.clone(),
        signer_ed_b64: id.ed_public_b64(),
        signer_pq_b64: id.pq_public_b64(),
        ts,
        sig_b64: b64u(&sig),
    };
    assert_eq!(
        err_string(send_req(&addr, &req).await.unwrap()),
        "unauthorized"
    );

    // 4) Valid register, then exact replay of the same request.
    let req = register_req(&id, now_ms());
    let replay = req.clone();
    match send_req(&addr, &req).await.unwrap() {
        RelayResp::OkRegister => {}
        _ => panic!("register failed"),
    }
    assert_eq!(
        err_string(send_req(&addr, &replay).await.unwrap()),
        "unauthorized",
        "replay"
    );

    // 5) Poll pagination: deposit 10 large envelopes directly (relay does
    //    not decrypt), poll returns a prefix with has_more, delete the page,
    //    next poll returns the remainder without has_more.
    let recipient_ed = b64u(&id.signer.public.ed25519);
    for i in 0..10u8 {
        let resp = send_req(
            &addr,
            &ClientReq::Deposit {
                token: token.clone(),
                recipient_signer_ed_b64: recipient_ed.clone(),
                envelope: xsro_env(i, 200_000),
            },
        )
        .await
        .unwrap();
        assert!(
            matches!(resp, RelayResp::OkDeposit { .. }),
            "deposit {i} failed"
        );
    }
    let resp = send_req(&addr, &poll_req(&id, &token, now_ms()))
        .await
        .unwrap();
    let (page, has_more) = match resp {
        RelayResp::OkPoll { messages, has_more } => (messages, has_more),
        _ => panic!("poll failed"),
    };
    assert!(has_more, "first page must report has_more");
    let page_len = page.len();
    assert!(
        !page.is_empty() && page_len < 10,
        "prefix page, got {page_len}"
    );
    let page_ids: Vec<String> = page.iter().map(|m| m.id.clone()).collect();
    let ts = now_ms();
    let sig = id.ed_sign(&delete_sig_msg(&token, &page_ids, ts));
    let resp = send_req(
        &addr,
        &ClientReq::Delete {
            token: token.clone(),
            ids: page_ids,
            ts,
            sig_b64: b64u(&sig),
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(resp, RelayResp::OkDelete { .. }),
        "delete page failed"
    );

    let resp = send_req(&addr, &poll_req(&id, &token, now_ms() + 1))
        .await
        .unwrap();
    let (rest, has_more2) = match resp {
        RelayResp::OkPoll { messages, has_more } => (messages, has_more),
        _ => panic!("poll2 failed"),
    };
    assert!(!has_more2, "remainder fits in one page");
    assert_eq!(rest.len(), 10 - page_len);

    // 6) End-to-end still works through Core (new register/sig/token scheme).
    let nodes = vec![roat_core::proto::RelayNode {
        id: "t".into(),
        addr: addr.clone(),
    }];
    let mut a = Core::new(
        Identity::from_entropy(&[21u8; 32]).unwrap(),
        AppState::default(),
        nodes.clone(),
    );
    let mut b = Core::new(
        Identity::from_entropy(&[22u8; 32]).unwrap(),
        AppState::default(),
        nodes,
    );
    a.add_contact(&b.my_card_json(), "bob").unwrap();
    b.add_contact(&a.my_card_json(), "alice").unwrap();
    assert_eq!(a.poll_all().await.unwrap(), 0);
    assert_eq!(b.poll_all().await.unwrap(), 0);
    let bob = b.identity.userid.clone();
    a.send_dm(&bob, "still works").await.unwrap();
    assert_eq!(b.poll_all().await.unwrap(), 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn corrupt_nonce_load_errors() {
    let path = std::env::temp_dir()
        .join(format!("roat-corrupt-nonce-{}.sealed", std::process::id()))
        .to_string_lossy()
        .to_string();
    let state = AppState::default();
    roat_core::state::save_sealed_mode(&path, "pw", &state, "passphrase").unwrap();
    // Tamper nonce_b64 down to a single byte; load must Err, not panic.
    let raw = std::fs::read_to_string(&path).unwrap();
    let mut v: serde_json::Value = serde_json::from_str(&raw).unwrap();
    v["nonce_b64"] = serde_json::json!("AA");
    let tampered = serde_json::to_string(&v).unwrap();
    std::fs::write(&path, &tampered).unwrap();
    assert!(roat_core::state::load_sealed_with_mode(&path, "pw").is_err());
    assert!(roat_core::state::validate_sealed_json(&tampered).is_err());
    let _ = std::fs::remove_file(&path);
}
