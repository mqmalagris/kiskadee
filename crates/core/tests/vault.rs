//! The vault's keys: Wrapped copies of the Master key, the verifier, and
//! the keys derived from it. Design: `docs/intent/0005-credential-unlock.md`.

use kiskadee_core::vault::{
    Argon2Params, Error, MasterKey, MethodKind, Vault, WrapKey, hex, presence_nonce,
};

const PASSPHRASE: &str = "correct horse battery";

fn passphrase_vault(master: &MasterKey) -> Vault {
    let kind = MethodKind::new_passphrase(Argon2Params::TEST).unwrap();
    let wrap = kind.passphrase_key(PASSPHRASE).unwrap().unwrap();
    let mut vault = Vault::new(master);
    vault.add(master, kind, &wrap).unwrap();
    vault
}

fn unlock(vault: &Vault, passphrase: &str) -> Result<MasterKey, Error> {
    let method = vault.method("passphrase").unwrap();
    let wrap = method.kind.passphrase_key(passphrase).unwrap()?;
    vault.unwrap(method, &wrap)
}

#[test]
fn the_right_passphrase_unwraps_the_master_key_and_derives_the_same_keys() {
    let master = MasterKey::generate().unwrap();
    let vault = passphrase_vault(&master);
    let unwrapped = unlock(&vault, PASSPHRASE).unwrap();
    assert_eq!(*unwrapped.to_hex(), *master.to_hex());
    let sealed = master
        .credential_key()
        .seal("work", b"app-password-123")
        .unwrap();
    let opened = unwrapped.credential_key().open("work", &sealed).unwrap();
    assert_eq!(opened.as_slice(), b"app-password-123");
}

#[test]
fn a_wrong_passphrase_is_a_bad_key() {
    let vault = passphrase_vault(&MasterKey::generate().unwrap());
    assert!(matches!(
        unlock(&vault, "wrong horse battery"),
        Err(Error::BadKey)
    ));
}

#[test]
fn the_verifier_accepts_only_this_vaults_master_key() {
    let master = MasterKey::generate().unwrap();
    let vault = passphrase_vault(&master);
    assert!(vault.accepts(&master));
    assert!(!vault.accepts(&MasterKey::generate().unwrap()));
    assert!(!vault.accepts(&MasterKey::from_bytes([0; 32])));
}

#[test]
fn a_method_cannot_be_added_with_another_vaults_key() {
    let master = MasterKey::generate().unwrap();
    let mut vault = passphrase_vault(&master);
    let other = MasterKey::generate().unwrap();
    let added = vault.add(
        &other,
        MethodKind::Hello {
            key_name: "k".into(),
        },
        &WrapKey::from_bytes([1; 32]),
    );
    assert!(matches!(added, Err(Error::BadKey)));
    assert_eq!(vault.methods().len(), 1);
}

#[test]
fn a_second_method_unwraps_the_same_master_key() {
    let master = MasterKey::generate().unwrap();
    let mut vault = passphrase_vault(&master);
    let hello_key = WrapKey::from_bytes([9; 32]);
    vault
        .add(
            &master,
            MethodKind::Hello {
                key_name: "kiskadee-test".into(),
            },
            &hello_key,
        )
        .unwrap();
    let hello = vault.method("hello").unwrap();
    assert_eq!(
        *vault.unwrap(hello, &hello_key).unwrap().to_hex(),
        *master.to_hex()
    );
    // One method's key doesn't open the other's copy.
    assert!(matches!(
        vault.unwrap(hello, &WrapKey::from_bytes([8; 32])),
        Err(Error::BadKey)
    ));
}

#[test]
fn the_master_key_round_trips_through_hex_and_rejects_anything_else() {
    let master = MasterKey::generate().unwrap();
    let back = MasterKey::from_hex(&master.to_hex()).unwrap();
    assert_eq!(*back.to_hex(), *master.to_hex());
    for bad in [
        "",
        "00",
        &"zz".repeat(32),
        &"00".repeat(31),
        &"00".repeat(33),
    ] {
        assert!(MasterKey::from_hex(bad).is_none(), "{bad:?}");
    }
}

#[test]
fn the_token_key_and_credential_key_are_distinct_and_stable() {
    let master = MasterKey::from_bytes([3; 32]);
    // A secret sealed under the credential key doesn't open under a key
    // derived from a different Master key.
    let sealed = master.credential_key().seal("work", b"s").unwrap();
    assert!(matches!(
        MasterKey::from_bytes([4; 32])
            .credential_key()
            .open("work", &sealed),
        Err(Error::BadKey)
    ));
    assert_eq!(format!("{:?}", master.token_key()), "TokenKey(<redacted>)");
    assert_eq!(format!("{master:?}"), "MasterKey(<redacted>)");
}

/// AC-8, core half: a sealed Account secret doesn't contain the plaintext,
/// doesn't open under another key, and opens only for the Account it was
/// sealed for.
#[test]
fn ac_8_a_sealed_secret_is_ciphertext_bound_to_its_account() {
    let key = MasterKey::generate().unwrap().credential_key();
    let sealed = key.seal("work", b"app-password-123").unwrap();
    assert!(!sealed.windows(16).any(|w| w == b"app-password-123"));
    assert!(matches!(
        MasterKey::generate()
            .unwrap()
            .credential_key()
            .open("work", &sealed),
        Err(Error::BadKey)
    ));
    assert!(matches!(key.open("home", &sealed), Err(Error::BadKey)));
    assert_eq!(
        key.open("work", &sealed).unwrap().as_slice(),
        b"app-password-123"
    );
}

#[test]
fn a_saved_vault_loads_back_and_no_file_is_no_vault() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.json");
    assert!(Vault::load(&path).unwrap().is_none());
    let master = MasterKey::generate().unwrap();
    let vault = passphrase_vault(&master);
    vault.save(&path).unwrap();
    let loaded = Vault::load(&path).unwrap().unwrap();
    assert_eq!(loaded, vault);
    assert!(!dir.path().join("vault.json.tmp").exists());
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(
        !text.contains(master.to_hex().as_str()),
        "the Master key is never stored"
    );
}

#[test]
fn an_unreadable_or_newer_vault_is_refused_not_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.json");
    std::fs::write(&path, b"{\"v\":1,\"meth").unwrap();
    assert!(matches!(Vault::load(&path), Err(Error::Corrupt(_))));
    std::fs::write(&path, br#"{"v":1,"methods":[],"verifier":"00"}"#).unwrap();
    assert!(matches!(Vault::load(&path), Err(Error::Corrupt(_))));
    std::fs::write(&path, br#"{"v":2,"methods":[],"verifier":"00"}"#).unwrap();
    assert!(matches!(Vault::load(&path), Err(Error::NewerVersion(2))));
}

#[cfg(unix)]
#[test]
fn a_saved_vault_is_readable_by_its_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.json");
    passphrase_vault(&MasterKey::generate().unwrap())
        .save(&path)
        .unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn a_tampered_wrapped_copy_is_a_bad_key_not_a_panic() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.json");
    passphrase_vault(&MasterKey::generate().unwrap())
        .save(&path)
        .unwrap();
    let mut json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let wrapped = json["methods"][0]["wrapped"].as_str().unwrap().to_string();
    let flipped = if wrapped.starts_with('0') { "1" } else { "0" };
    json["methods"][0]["wrapped"] = format!("{flipped}{}", &wrapped[1..]).into();
    std::fs::write(&path, serde_json::to_vec(&json).unwrap()).unwrap();
    let vault = Vault::load(&path).unwrap().unwrap();
    assert!(matches!(unlock(&vault, PASSPHRASE), Err(Error::BadKey)));
}

#[test]
fn sealing_the_same_secret_twice_gives_different_bytes() {
    let key = MasterKey::generate().unwrap().credential_key();
    let one = key.seal("work", b"same").unwrap();
    let two = key.seal("work", b"same").unwrap();
    assert_ne!(one, two, "a fresh nonce per seal");
    assert_eq!(key.open("work", &two).unwrap().as_slice(), b"same");
}

#[test]
fn a_truncated_or_foreign_sealed_secret_is_corrupt_and_a_flipped_byte_is_a_bad_key() {
    let key = MasterKey::generate().unwrap().credential_key();
    assert!(matches!(key.open("work", b""), Err(Error::Corrupt(_))));
    assert!(matches!(
        key.open("work", &[1, 2, 3]),
        Err(Error::Corrupt(_))
    ));
    assert!(matches!(key.open("work", &[9; 40]), Err(Error::Corrupt(_))));
    let mut sealed = key.seal("work", b"app-password-123").unwrap();
    let last = sealed.len() - 1;
    sealed[last] ^= 1;
    assert!(matches!(key.open("work", &sealed), Err(Error::BadKey)));
}

#[test]
fn a_new_passphrase_needs_twelve_characters() {
    use kiskadee_core::vault::check_new_passphrase;
    assert!(matches!(
        check_new_passphrase("eleven char"),
        Err(Error::TooShort)
    ));
    assert!(check_new_passphrase("twelve chars").is_ok());
    // Characters, not bytes: 11 two-byte characters are still too short.
    assert!(matches!(
        check_new_passphrase("ééééééééééé"),
        Err(Error::TooShort)
    ));
}

// Presence challenge answers (intent 0006).

const ACTION: &str = "mint a token for profile `readonly`";

/// A Master key, a fresh nonce, and its answer for `ACTION`.
fn answered() -> (MasterKey, [u8; 32], String) {
    let master = MasterKey::generate().unwrap();
    let nonce = presence_nonce().unwrap();
    let answer = master.presence_key().answer(&hex(&nonce), ACTION).unwrap();
    (master, nonce, answer)
}

#[test]
fn a_presence_answer_verifies_for_its_own_challenge() {
    let (master, nonce, answer) = answered();
    assert!(master.presence_key().verify(&nonce, ACTION, &answer));
}

#[test]
fn a_presence_answer_fails_for_another_nonce() {
    let (master, _, answer) = answered();
    let other = presence_nonce().unwrap();
    assert!(!master.presence_key().verify(&other, ACTION, &answer));
}

#[test]
fn a_presence_answer_fails_for_another_action() {
    let (master, nonce, answer) = answered();
    let widened = "mint a token for profile `triage`";
    assert!(!master.presence_key().verify(&nonce, widened, &answer));
}

#[test]
fn a_presence_answer_fails_under_another_vaults_key() {
    let (_, nonce, answer) = answered();
    let stranger = MasterKey::generate().unwrap().presence_key();
    assert!(!stranger.verify(&nonce, ACTION, &answer));
}

#[test]
fn a_malformed_presence_answer_or_nonce_is_refused() {
    let (master, nonce, _) = answered();
    let key = master.presence_key();
    assert!(!key.verify(&nonce, ACTION, "not hex"));
    assert!(!key.verify(&nonce, ACTION, ""));
    assert_eq!(key.answer("abcd", ACTION), None);
}
