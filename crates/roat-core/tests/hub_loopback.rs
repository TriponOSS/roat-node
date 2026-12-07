use roat_core::hub::{
    ed25519_pubkey_b64, fetch_directory, heartbeat_node, make_descriptor, register_node,
    serve_hub_listener,
};
use roat_core::proto::{verify_descriptor_record, HubConfig};
use tokio::net::TcpListener;

#[tokio::test]
async fn hub_register_heartbeat_list_and_tamper_rejection() {
    let dir = std::env::temp_dir().join(format!("roat-hub-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let hub_seed = [5u8; 32];
    tokio::spawn(serve_hub_listener(listener, dir.clone(), hub_seed));
    let hub = HubConfig {
        addr: addr.clone(),
        fingerprint: Some(ed25519_pubkey_b64(&hub_seed)),
    };

    let node_seed = [7u8; 32];
    let rec = make_descriptor(
        &node_seed,
        vec!["127.0.0.1:4001".to_string()],
        "node",
        100,
        "test",
        3_600_000,
    );
    assert!(verify_descriptor_record(&rec));

    // tampered descriptor must fail verification and registration
    let mut bad = rec.clone();
    bad.descriptor.addrs[0] = "127.0.0.1:9999".into();
    assert!(!verify_descriptor_record(&bad));
    assert!(register_node(&hub, &bad).await.is_err());

    // empty before register
    assert!(fetch_directory(&hub).await.unwrap().is_empty());

    register_node(&hub, &rec).await.unwrap();
    let list = fetch_directory(&hub).await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].descriptor.addrs[0], "127.0.0.1:4001");
    assert_eq!(list[0].descriptor.node_type, "node");

    // heartbeat: wrong seed rejected, right seed accepted
    assert!(heartbeat_node(&hub, &rec.descriptor.node_id, &[8u8; 32])
        .await
        .is_err());
    heartbeat_node(&hub, &rec.descriptor.node_id, &node_seed)
        .await
        .unwrap();

    // wrong hub fingerprint rejected
    let wrong_hub = HubConfig {
        addr: addr.clone(),
        fingerprint: Some(ed25519_pubkey_b64(&[9u8; 32])),
    };
    assert!(fetch_directory(&wrong_hub).await.is_err());

    let _ = std::fs::remove_dir_all(dir);
}
