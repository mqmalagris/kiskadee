//! Account secrets at rest: the OS keychain (or, on Linux with no Secret
//! Service, the file store) holds only what the vault sealed. Design:
//! `docs/intent/0005-credential-unlock.md`.

use kiskadee_core::vault::{Error, MasterKey};
use kiskadee_platform::keychain::SecretStore;

fn account(prefix: &str) -> String {
    format!("{prefix}-{}", rand::random::<u64>())
}

fn assert_ciphertext_bound_to_its_account(store: &SecretStore) {
    let key = MasterKey::generate().unwrap().credential_key();
    let work = account("work");
    let home = account("home");
    store
        .put(&work, &key.seal(&work, b"app-password-123").unwrap())
        .unwrap();

    // What any same-user process reading the store gets back.
    let raw = store.get(&work).unwrap().expect("stored");
    assert!(!raw.windows(16).any(|w| w == b"app-password-123"));
    assert!(matches!(
        MasterKey::generate()
            .unwrap()
            .credential_key()
            .open(&work, &raw),
        Err(Error::BadKey)
    ));
    assert_eq!(
        key.open(&work, &raw).unwrap().as_slice(),
        b"app-password-123"
    );

    // Moved under another Account, it no longer opens.
    store.put(&home, &raw).unwrap();
    let moved = store.get(&home).unwrap().unwrap();
    assert!(matches!(key.open(&home, &moved), Err(Error::BadKey)));

    store.wipe().unwrap();
    assert_eq!(store.get(&work).unwrap(), None);
    assert_eq!(store.get(&home).unwrap(), None);
    assert!(store.is_empty().unwrap());
}

/// AC-8: an Account secret read raw from the store this OS picks (the
/// keychain, or the Linux file fallback) is ciphertext bound to its
/// Account id.
#[test]
fn ac_8_the_raw_stored_secret_is_ciphertext_bound_to_its_account() {
    let dir = tempfile::tempdir().unwrap();
    let store = SecretStore::open(dir.path()).unwrap();
    eprintln!("store: {}", store.describe());
    assert_ciphertext_bound_to_its_account(&store);
}

/// Once a data directory keeps secrets in the file store, it stays there,
/// even where a keychain is available: a switch would hide them.
#[test]
fn a_data_directory_with_file_store_secrets_keeps_using_the_file_store() {
    let dir = tempfile::tempdir().unwrap();
    SecretStore::files(dir.path())
        .put("work", b"sealed")
        .unwrap();
    let store = SecretStore::open(dir.path()).unwrap();
    assert!(matches!(store, SecretStore::Files { .. }));
    assert_eq!(store.get("work").unwrap().as_deref(), Some(&b"sealed"[..]));
    store.wipe().unwrap();
}

#[test]
fn the_file_store_keeps_the_same_ciphertext_and_wipes_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let store = SecretStore::files(dir.path());
    assert!(store.is_empty().unwrap());
    assert_ciphertext_bound_to_its_account(&store);
    assert!(!dir.path().join("secrets").exists());
}

#[cfg(unix)]
#[test]
fn file_store_secrets_are_readable_by_their_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let store = SecretStore::files(dir.path());
    store.put("work", b"sealed").unwrap();
    let file = std::fs::read_dir(dir.path().join("secrets"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
}

#[test]
fn deleting_a_missing_secret_succeeds_and_any_account_id_is_safe() {
    let dir = tempfile::tempdir().unwrap();
    let store = SecretStore::open(dir.path()).unwrap();
    let odd = account("../a b/:c");
    store.delete(&odd).unwrap();
    store.put(&odd, b"x").unwrap();
    assert_eq!(store.get(&odd).unwrap().as_deref(), Some(&b"x"[..]));
    store.delete(&odd).unwrap();
    assert_eq!(store.get(&odd).unwrap(), None);
    store.wipe().unwrap();
}

#[test]
fn two_data_directories_never_see_each_others_secrets() {
    let one = tempfile::tempdir().unwrap();
    let two = tempfile::tempdir().unwrap();
    let first = SecretStore::open(one.path()).unwrap();
    let second = SecretStore::open(two.path()).unwrap();
    let id = account("work");
    first.put(&id, b"one").unwrap();
    assert_eq!(second.get(&id).unwrap(), None);
    second.wipe().unwrap();
    assert_eq!(first.get(&id).unwrap().as_deref(), Some(&b"one"[..]));
    first.wipe().unwrap();
}
