use roat_core::state::{
    derive_seal_key, load_sealed_with_key, load_sealed_with_mode, peek_seal_mode, peek_seal_salt,
    save_sealed_mode, save_sealed_with_key, AppState,
};

#[test]
fn sealed_modes_roundtrip() {
    let path = std::env::temp_dir()
        .join(format!("roat-sealed-test-{}.sealed", std::process::id()))
        .to_string_lossy()
        .to_string();
    let state = AppState {
        display_name: "Speedy".into(),
        ..AppState::default()
    };

    // passphrase mode roundtrip + wrong password rejected
    save_sealed_mode(&path, "correct horse", &state, "passphrase").unwrap();
    assert_eq!(peek_seal_mode(&path), "passphrase");
    let (loaded, mode) = load_sealed_with_mode(&path, "correct horse").unwrap();
    assert_eq!(mode, "passphrase");
    assert_eq!(loaded.display_name, "Speedy");
    assert!(load_sealed_with_mode(&path, "wrong").is_err());

    // cached-key path: derive once, save/load with raw key and reused salt
    let salt = peek_seal_salt(&path).expect("salt peek");
    let key = derive_seal_key("correct horse", &salt).unwrap();
    let (loaded2, mode2, _salt2) = load_sealed_with_key(&path, &key).unwrap();
    assert_eq!(mode2, "passphrase");
    assert_eq!(loaded2.display_name, "Speedy");
    save_sealed_with_key(&path, &key, &salt, &loaded2, "passphrase").unwrap();
    assert!(load_sealed_with_key(&path, &[0u8; 32]).is_err());

    // auto mode
    save_sealed_mode(&path, "device-key-material", &state, "auto").unwrap();
    assert_eq!(peek_seal_mode(&path), "auto");
    let (loaded3, mode3) = load_sealed_with_mode(&path, "device-key-material").unwrap();
    assert_eq!(mode3, "auto");
    assert_eq!(loaded3.display_name, "Speedy");

    // seed mode: seal key derives from entropy alone (no passphrase)
    let entropy = [42u8; 32];
    let seed_salt = [9u8; 16];
    let seed_key = roat_core::state::derive_seal_key_from_entropy(&entropy, &seed_salt).unwrap();
    save_sealed_with_key(&path, &seed_key, &seed_salt, &state, "seed").unwrap();
    assert_eq!(peek_seal_mode(&path), "seed");
    let (loaded4, mode4, _s4) = load_sealed_with_key(&path, &seed_key).unwrap();
    assert_eq!(mode4, "seed");
    assert_eq!(loaded4.display_name, "Speedy");
    let wrong_key =
        roat_core::state::derive_seal_key_from_entropy(&[43u8; 32], &seed_salt).unwrap();
    assert!(load_sealed_with_key(&path, &wrong_key).is_err());

    // v2: state key wrapped by seed entropy and by device key (auto-unlock)
    let entropy2 = [7u8; 32];
    let device_key = [9u8; 32];
    let state_key = roat_core::state::create_random_state_key();
    roat_core::state::save_sealed_v2(&path, &state_key, &entropy2, &device_key, &state).unwrap();
    assert_eq!(peek_seal_mode(&path), "seed+device");
    assert_eq!(roat_core::state::peek_seal_version(&path), 2);
    let (by_seed, sk1) = roat_core::state::load_sealed_v2_seed(&path, &entropy2).unwrap();
    assert_eq!(by_seed.display_name, "Speedy");
    assert_eq!(sk1, state_key);
    let (by_device, sk2) = roat_core::state::load_sealed_v2_device(&path, &device_key).unwrap();
    assert_eq!(by_device.display_name, "Speedy");
    assert_eq!(sk2, state_key);
    assert!(roat_core::state::load_sealed_v2_seed(&path, &[8u8; 32]).is_err());
    assert!(roat_core::state::load_sealed_v2_device(&path, &[10u8; 32]).is_err());

    let _ = std::fs::remove_file(&path);
}
