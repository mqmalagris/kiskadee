//! Where Account secrets live: the OS keychain, through keyring-core and
//! one native store per OS (Credential Manager, Keychain, Secret Service).
//!
//! keyring v4 asks applications to depend on keyring-core plus the specific
//! store crates rather than on `keyring` itself, which pulls in every store.
//!
//! The store holds whatever bytes it's given; the Broker gives it only
//! ciphertext sealed under the vault's CredentialKey (ADR 0004 point 4), so
//! a same-user process reading the keychain gets nothing usable. Linux with
//! no Secret Service running (headless, SSH) falls back to one file per
//! Account in the data directory, holding the same ciphertext.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Once;

use keyring_core::{Entry, Error};

/// The file listing which Accounts have a secret in the keychain, so a
/// reset can find them: keychains can't be listed by service everywhere.
const INDEX: &str = "secrets.index";

/// Installs the native credential store for this OS. Safe to call more
/// than once; only the first call does anything.
pub fn init() -> Result<(), Error> {
    static INIT: Once = Once::new();
    let mut result = Ok(());
    INIT.call_once(|| result = install());
    result
}

fn install() -> Result<(), Error> {
    #[cfg(windows)]
    keyring_core::set_default_store(windows_native_keyring_store::Store::new()?);
    #[cfg(target_os = "macos")]
    keyring_core::set_default_store(apple_native_keyring_store::keychain::Store::new()?);
    #[cfg(target_os = "linux")]
    keyring_core::set_default_store(zbus_secret_service_keyring_store::Store::new()?);
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    return Err(Error::NoDefaultStore);
    #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
    Ok(())
}

/// The service the Phase 0 spikes store under.
const SPIKE_SERVICE: &str = "kiskadee";

/// Stores `secret` under `key` as given, in plain text. For the Phase 0
/// spikes only: Account secrets go through [`SecretStore`], sealed.
pub fn put(key: &str, secret: &[u8]) -> Result<(), Error> {
    Entry::new(SPIKE_SERVICE, key)?.set_secret(secret)
}

/// Reads what [`put`] stored under `key`. `Ok(None)` when there is none.
pub fn get(key: &str) -> Result<Option<Vec<u8>>, Error> {
    match Entry::new(SPIKE_SERVICE, key)?.get_secret() {
        Ok(secret) => Ok(Some(secret)),
        Err(Error::NoEntry) => Ok(None),
        Err(other) => Err(other),
    }
}

/// Deletes what [`put`] stored under `key`. Deleting a missing one succeeds.
pub fn delete(key: &str) -> Result<(), Error> {
    match Entry::new(SPIKE_SERVICE, key)?.delete_credential() {
        Ok(()) | Err(Error::NoEntry) => Ok(()),
        Err(other) => Err(other),
    }
}

/// Where this data directory's Account secrets are kept.
#[derive(Debug, Clone)]
pub enum SecretStore {
    /// The OS keychain, under a service name unique to the data directory,
    /// so two kiskadee homes (or tests) never share entries.
    Keychain { service: String, index: PathBuf },
    /// `<data_dir>/secrets/`, one 0600 file per Account. Linux only, when
    /// no Secret Service answers.
    Files { dir: PathBuf },
}

impl SecretStore {
    /// The keychain if it works, else, on Linux only, the file store.
    ///
    /// Once secrets are stored the choice sticks: a keychain that's briefly
    /// unavailable is an error, never a silent switch that would hide what's
    /// stored.
    pub fn open(data_dir: &Path) -> io::Result<SecretStore> {
        let files = SecretStore::files(data_dir);
        if !files.is_empty()? {
            return Ok(files);
        }
        let keychain = SecretStore::Keychain {
            service: service_name(data_dir),
            index: data_dir.join(INDEX),
        };
        let in_use = !keychain.is_empty()?;
        match keychain.probe() {
            Ok(()) => Ok(keychain),
            Err(_) if cfg!(target_os = "linux") && !in_use => Ok(files),
            Err(e) => Err(io::Error::other(format!(
                "the OS keychain is unavailable: {e}"
            ))),
        }
    }

    /// The file store in `data_dir`, whatever the OS. [`SecretStore::open`]
    /// picks it only on Linux with no Secret Service; tests use it anywhere.
    pub fn files(data_dir: &Path) -> SecretStore {
        SecretStore::Files {
            dir: data_dir.join("secrets"),
        }
    }

    /// Says where secrets go, for `unlock` and `doctor`.
    pub fn describe(&self) -> &'static str {
        match self {
            SecretStore::Keychain { .. } => "OS keychain",
            SecretStore::Files { .. } => "file store (no Secret Service)",
        }
    }

    fn probe(&self) -> Result<(), Error> {
        let SecretStore::Keychain { service, .. } = self else {
            return Ok(());
        };
        init()?;
        match one_at_a_time(|| Entry::new(service, "kiskadee-probe")?.get_secret()) {
            Ok(_) | Err(Error::NoEntry) => Ok(()),
            Err(other) => Err(other),
        }
    }

    /// Stores `sealed` for `account`, replacing any previous value.
    pub fn put(&self, account: &str, sealed: &[u8]) -> io::Result<()> {
        match self {
            SecretStore::Keychain { service, index } => {
                one_at_a_time(|| {
                    Entry::new(service, &entry_name(account))
                        .and_then(|entry| entry.set_secret(sealed))
                })
                .map_err(keychain_error)?;
                let mut accounts = read_index(index)?;
                if !accounts.iter().any(|known| known == account) {
                    accounts.push(account.to_string());
                    write_index(index, &accounts)?;
                }
                Ok(())
            }
            SecretStore::Files { dir } => {
                fs::create_dir_all(dir)?;
                write_owner_only(&dir.join(entry_name(account)), sealed)
            }
        }
    }

    /// The bytes stored for `account`, or `None` if there are none.
    pub fn get(&self, account: &str) -> io::Result<Option<Vec<u8>>> {
        match self {
            SecretStore::Keychain { service, .. } => {
                match one_at_a_time(|| {
                    Entry::new(service, &entry_name(account)).and_then(|entry| entry.get_secret())
                }) {
                    Ok(secret) => Ok(Some(secret)),
                    Err(Error::NoEntry) => Ok(None),
                    Err(other) => Err(keychain_error(other)),
                }
            }
            SecretStore::Files { dir } => match fs::read(dir.join(entry_name(account))) {
                Ok(bytes) => Ok(Some(bytes)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            },
        }
    }

    /// Deletes `account`'s secret. Deleting a missing one succeeds.
    pub fn delete(&self, account: &str) -> io::Result<()> {
        match self {
            SecretStore::Keychain { service, index } => {
                match one_at_a_time(|| {
                    Entry::new(service, &entry_name(account))
                        .and_then(|entry| entry.delete_credential())
                }) {
                    Ok(()) | Err(Error::NoEntry) => {}
                    Err(other) => return Err(keychain_error(other)),
                }
                let mut accounts = read_index(index)?;
                accounts.retain(|known| known != account);
                write_index(index, &accounts)
            }
            SecretStore::Files { dir } => match fs::remove_file(dir.join(entry_name(account))) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            },
        }
    }

    /// Whether any Account secret is stored.
    pub fn is_empty(&self) -> io::Result<bool> {
        match self {
            SecretStore::Keychain { index, .. } => Ok(read_index(index)?.is_empty()),
            SecretStore::Files { dir } => match fs::read_dir(dir) {
                Ok(mut entries) => Ok(entries.next().is_none()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(true),
                Err(e) => Err(e),
            },
        }
    }

    /// Deletes every Account secret, for a vault reset.
    pub fn wipe(&self) -> io::Result<()> {
        match self {
            SecretStore::Keychain { index, .. } => {
                for account in read_index(index)? {
                    self.delete(&account)?;
                }
                match fs::remove_file(index) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                    _ => Ok(()),
                }
            }
            SecretStore::Files { dir } => match fs::remove_dir_all(dir) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            },
        }
    }
}

/// Runs one keychain call while no other thread of this process is in one.
/// Credential Manager doesn't reliably order calls made from several
/// threads at once (windows-native-keyring-store's own warning): a secret
/// set on one thread can read as missing on another.
fn one_at_a_time<T>(call: impl FnOnce() -> T) -> T {
    static KEYCHAIN: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _turn = KEYCHAIN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    call()
}

/// `kiskadee/<16 hex digits>`: the data directory, hashed.
fn service_name(data_dir: &Path) -> String {
    format!("kiskadee/{}", crate::paths::home_tag(data_dir))
}

/// An Account id as a file or keychain entry name: hex, so any id is safe
/// in any store (Credential Manager mangles some characters).
fn entry_name(account: &str) -> String {
    account.bytes().map(|b| format!("{b:02x}")).collect()
}

fn keychain_error(e: Error) -> io::Error {
    io::Error::other(format!("keychain: {e}"))
}

fn read_index(index: &Path) -> io::Result<Vec<String>> {
    match fs::read_to_string(index) {
        Ok(text) => Ok(text
            .lines()
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

fn write_index(index: &Path, accounts: &[String]) -> io::Result<()> {
    let mut text = accounts.join("\n");
    text.push('\n');
    write_owner_only(index, text.as_bytes())
}

fn write_owner_only(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    io::Write::write_all(&mut options.open(path)?, bytes)
}
