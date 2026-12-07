// roat-node: relay node (--node) and hub directory (--hub) binary.
// GUI users: get the full app (including these modes) from TriponOSS/roat.

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--hub") {
        let bind = std::env::var("ROAT_BIND").unwrap_or_else(|_| "0.0.0.0:4002".into());
        let dir = std::env::var("ROAT_HUB_DIR").unwrap_or_else(|_| "roat-hub-data".into());
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        rt.block_on(async move {
            roat_core::hub::serve_hub(&bind, &dir)
                .await
                .expect("hub serve");
        });
    } else if args.iter().any(|a| a == "--node") {
        let bind = std::env::var("ROAT_BIND").unwrap_or_else(|_| "0.0.0.0:4001".into());
        let dir = std::env::var("ROAT_NODE_DIR").unwrap_or_else(|_| "roat-node-data".into());
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        rt.block_on(async move {
            if let Ok(hubs_csv) = std::env::var("ROAT_HUBS") {
                let hubs = roat_core::proto::parse_hubs_csv(&hubs_csv);
                if !hubs.is_empty() {
                    let dir2 = dir.clone();
                    let bind2 = bind.clone();
                    tokio::spawn(async move {
                        let dirp = std::path::PathBuf::from(&dir2);
                        let seed =
                            match roat_core::hub::load_or_create_key_file(&dirp.join("node.key")) {
                                Ok(s) => s,
                                Err(e) => {
                                    eprintln!("[hub] node identity: {e}");
                                    return;
                                }
                            };
                        let advertised = std::env::var("ROAT_NODE_ADDR").unwrap_or_else(|_| {
                            if bind2.starts_with("0.0.0.0") {
                                "127.0.0.1:4001".to_string()
                            } else {
                                bind2.clone()
                            }
                        });
                        let capacity: u64 = std::env::var("ROAT_NODE_CAPACITY")
                            .ok()
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(1000);
                        let region = std::env::var("ROAT_REGION").unwrap_or_default();
                        // Register once per hub, then heartbeat every 30s
                        // (re-registering that often collides with the hub's
                        // per-IP register rate limit). A failed heartbeat
                        // falls back to re-register on the next tick.
                        let mut registered = vec![false; hubs.len()];
                        loop {
                            for (i, hub) in hubs.iter().enumerate() {
                                if registered[i] {
                                    match roat_core::hub::heartbeat_node(
                                        hub,
                                        &roat_core::hub::ed25519_pubkey_b64(&seed),
                                        &seed,
                                    )
                                    .await
                                    {
                                        Ok(()) => {}
                                        Err(e) => {
                                            eprintln!("[hub] heartbeat {} failed: {}", hub.addr, e);
                                            registered[i] = false;
                                        }
                                    }
                                } else {
                                    let rec = roat_core::hub::make_descriptor(
                                        &seed,
                                        vec![advertised.clone()],
                                        "node",
                                        capacity,
                                        &region,
                                        24 * 3600 * 1000,
                                    );
                                    match roat_core::hub::register_node(hub, &rec).await {
                                        Ok(()) => registered[i] = true,
                                        Err(e) => {
                                            eprintln!("[hub] register {} failed: {}", hub.addr, e);
                                        }
                                    }
                                }
                            }
                            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                        }
                    });
                }
            }
            roat_core::relay::serve(&bind, &dir)
                .await
                .expect("relay serve");
        });
    } else {
        eprintln!("Usage: roat --node | roat --hub");
        eprintln!("See README.md / HOSTING.md for configuration.");
        std::process::exit(2);
    }
}
