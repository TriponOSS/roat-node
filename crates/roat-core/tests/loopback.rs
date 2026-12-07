use roat_core::engine::Core;
use roat_core::identity::Identity;
use roat_core::proto::RelayNode;
use roat_core::relay::{serve_listener, RelayConfig};
use roat_core::state::AppState;
use tokio::net::TcpListener;

#[tokio::test]
async fn dm_and_group_over_relay() {
    let dir = std::env::temp_dir().join(format!("roat-test-{}", std::process::id()));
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

    let nodes = vec![RelayNode {
        id: "test".into(),
        addr: addr.clone(),
    }];
    let alice_id = Identity::from_entropy(&[1u8; 32]).unwrap();
    let bob_id = Identity::from_entropy(&[2u8; 32]).unwrap();
    let mut alice = Core::new(alice_id.clone(), AppState::default(), nodes.clone());
    let mut bob = Core::new(bob_id.clone(), AppState::default(), nodes.clone());

    // cross cards
    let alice_card = alice.my_card_json();
    let bob_card = bob.my_card_json();
    alice.add_contact(&bob_card, "bob").unwrap();
    bob.add_contact(&alice_card, "alice").unwrap();

    // both register mailboxes by polling empty (app does this on unlock)
    assert_eq!(alice.poll_all().await.unwrap(), 0);
    assert_eq!(bob.poll_all().await.unwrap(), 0);

    let msgid = alice
        .send_dm(&bob.identity.userid.clone(), "hello bob")
        .await
        .unwrap();
    assert!(alice.state.outbox.is_empty(), "dm should deposit");

    let got = bob.poll_all().await.unwrap();
    assert_eq!(got, 1);
    let hist = bob.state.history.get(&alice.identity.userid).expect("conv");
    assert!(hist.iter().any(|m| m.body == "hello bob" && m.dir == "in"));

    // ack back to alice
    alice.poll_all().await.unwrap();
    let ahist = alice
        .state
        .history
        .get(&bob.identity.userid)
        .expect("alice conv");
    let m = ahist.iter().find(|m| m.id == msgid).expect("out msg");
    assert!(m.delivered, "ack should mark delivered");

    // group: alice creates with bob, bob accepts
    let gid = alice
        .create_group("test group", &[bob.identity.userid.clone()])
        .await
        .unwrap();
    bob.poll_all().await.unwrap();
    assert!(
        bob.state
            .groups
            .get(&gid)
            .map(|g| !g.accepted)
            .unwrap_or(false),
        "invite pending"
    );
    bob.accept_group(&gid).unwrap();
    alice.send_group(&gid, "hi group").await.unwrap();
    bob.poll_all().await.unwrap();
    let ghist = bob
        .state
        .history
        .get(&format!("group:{gid}"))
        .expect("group conv");
    assert!(ghist.iter().any(|x| x.body == "hi group"));

    // --- feature pass: edit / react / reply / file / typing / delete ---
    let bob_id_str = bob.identity.userid.clone();
    alice
        .send_edit(&bob_id_str, &msgid, "hello bob (edited)", vec![])
        .await
        .unwrap();
    bob.poll_all().await.unwrap();
    let m = bob
        .state
        .history
        .get(&alice.identity.userid)
        .unwrap()
        .iter()
        .find(|m| m.id == msgid)
        .unwrap()
        .clone();
    assert_eq!(m.body, "hello bob (edited)");
    assert!(m.edited);

    alice
        .send_reaction(&bob_id_str, &msgid, "👍")
        .await
        .unwrap();
    bob.poll_all().await.unwrap();
    let m = bob
        .state
        .history
        .get(&alice.identity.userid)
        .unwrap()
        .iter()
        .find(|m| m.id == msgid)
        .unwrap()
        .clone();
    assert_eq!(
        m.reactions.get(&alice.identity.userid).map(|s| s.as_str()),
        Some("👍")
    );

    let reply_id = alice
        .send_dm_rich(
            &bob_id_str,
            "replying to that",
            Some(&msgid),
            None,
            None,
            vec![],
        )
        .await
        .unwrap();
    bob.poll_all().await.unwrap();
    let rm = bob
        .state
        .history
        .get(&alice.identity.userid)
        .unwrap()
        .iter()
        .find(|m| m.id == reply_id)
        .unwrap()
        .clone();
    assert_eq!(rm.reply_to.as_deref(), Some(msgid.as_str()));

    let file_id = alice
        .send_dm_rich(
            &bob_id_str,
            "see attached",
            None,
            Some(roat_core::state::FileData {
                name: "hello.txt".into(),
                mime: "text/plain".into(),
                size: 13,
                data_b64: "ZmlsZS1jb250ZW50IQ".into(),
            }),
            None,
            vec![],
        )
        .await
        .unwrap();
    bob.poll_all().await.unwrap();
    let fm = bob
        .state
        .history
        .get(&alice.identity.userid)
        .unwrap()
        .iter()
        .find(|m| m.id == file_id)
        .unwrap()
        .clone();
    assert_eq!(fm.file.as_ref().map(|f| f.name.as_str()), Some("hello.txt"));

    alice.send_typing(&bob_id_str).await.unwrap();
    bob.poll_all().await.unwrap();
    assert!(
        bob.typing.contains_key(&alice.identity.userid),
        "typing indicator recorded"
    );

    alice.send_delete(&bob_id_str, &reply_id).await.unwrap();
    bob.poll_all().await.unwrap();
    let dm = bob
        .state
        .history
        .get(&alice.identity.userid)
        .unwrap()
        .iter()
        .find(|m| m.id == reply_id)
        .unwrap()
        .clone();
    assert!(dm.deleted);

    // --- group management: add + remove member ---
    let carol_id = Identity::from_entropy(&[3u8; 32]).unwrap();
    let mut carol = Core::new(carol_id.clone(), AppState::default(), nodes.clone());
    let carol_card = carol.my_card_json();
    alice.add_contact(&carol_card, "carol").unwrap();
    bob.add_contact(&carol_card, "carol").unwrap();
    carol.add_contact(&alice.my_card_json(), "alice").unwrap();
    carol.add_contact(&bob.my_card_json(), "bob").unwrap();
    carol.poll_all().await.unwrap(); // register mailbox

    let carol_userid = carol.identity.userid.clone();
    alice.add_member(&gid, &carol_userid).await.unwrap();
    carol.poll_all().await.unwrap();
    assert!(
        carol
            .state
            .groups
            .get(&gid)
            .map(|g| !g.accepted)
            .unwrap_or(false),
        "carol invite pending"
    );
    carol.accept_group(&gid).unwrap();
    alice.send_group(&gid, "carol welcome").await.unwrap();
    carol.poll_all().await.unwrap();
    let chist = carol
        .state
        .history
        .get(&format!("group:{gid}"))
        .cloned()
        .unwrap_or_default();
    assert!(chist.iter().any(|x| x.body == "carol welcome"));

    alice.remove_member(&gid, &carol_userid).await.unwrap();
    alice.send_group(&gid, "after removal").await.unwrap();
    carol.poll_all().await.unwrap();
    let chist = carol
        .state
        .history
        .get(&format!("group:{gid}"))
        .cloned()
        .unwrap_or_default();
    assert!(
        !chist.iter().any(|x| x.body == "after removal"),
        "removed member gets no new group mail"
    );
    bob.poll_all().await.unwrap();
    let bhist = bob
        .state
        .history
        .get(&format!("group:{gid}"))
        .cloned()
        .unwrap_or_default();
    assert!(bhist.iter().any(|x| x.body == "after removal"));

    let _ = std::fs::remove_dir_all(dir);
}
