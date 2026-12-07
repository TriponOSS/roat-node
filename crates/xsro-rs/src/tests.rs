use super::*;
use serde_json::Value;

#[test]
fn ts_fixture_decrypts_and_key_ids_match() {
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/ts_vector.json"
    ))
    .expect("fixture");
    let v: Value = serde_json::from_str(&raw).unwrap();

    let recip_pub = RecipientPublic::from_raw(
        b64u_decode_strict(v["recipient_pub"]["x25519"].as_str().unwrap()).unwrap(),
        b64u_decode_strict(v["recipient_pub"]["mlkem_ek"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(recip_pub.key_id(), v["recipient_key_id"].as_str().unwrap());

    let sender_pub = SignerPublic::from_raw(
        b64u_decode_strict(v["sender_pub"]["ed25519"].as_str().unwrap()).unwrap(),
        b64u_decode_strict(v["sender_pub"]["mldsa87"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(sender_pub.key_id(), v["sender_key_id"].as_str().unwrap());

    let recip_secret = RecipientSecret {
        x25519_seed: b64u_decode_strict(v["recipient_priv"]["x25519_seed"].as_str().unwrap())
            .unwrap(),
        mlkem_seed: b64u_decode_strict(v["recipient_priv"]["mlkem_seed"].as_str().unwrap())
            .unwrap(),
        ..Default::default()
    };
    // seed expansion must reproduce the TS public keys exactly
    let expanded =
        recipient_from_seeds(&recip_secret.x25519_seed, &recip_secret.mlkem_seed).unwrap();
    assert_eq!(expanded.public, recip_pub);

    let envelope: EnvelopeV3 = serde_json::from_value(v["envelope"].clone()).unwrap();
    let mut replay = MemoryReplayStore::new();
    let pt = decrypt(&envelope, &recip_secret, &sender_pub, &mut replay).unwrap();
    assert_eq!(
        pt,
        b64u_decode_strict(v["plaintext_b64u"].as_str().unwrap()).unwrap()
    );
    // replay second time must fail
    assert!(decrypt(&envelope, &recip_secret, &sender_pub, &mut replay).is_err());
}

#[test]
fn roundtrip_and_wrong_signer_rejected() {
    let recip = generate_recipient();
    let signer = generate_signer();
    let other = generate_signer();
    let env = encrypt(&recip.public, b"hello rust", &signer.secret).unwrap();
    let mut replay = MemoryReplayStore::new();
    assert!(decrypt(&env, &recip.secret, &other.public, &mut replay).is_err());
    let pt = decrypt(&env, &recip.secret, &signer.public, &mut replay).unwrap();
    assert_eq!(pt, b"hello rust");
    // deterministic seed expansion stability
    let again =
        signer_from_seeds(&signer.secret.ed25519_seed, &signer.secret.mldsa87_seed).unwrap();
    assert_eq!(again.public, signer.public);
}
