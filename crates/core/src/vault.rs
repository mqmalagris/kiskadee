//! The credential vault's keys (ADR 0004 point 4, amendment 2026-12-06).
//!
//! One random [`MasterKey`] is the root. It's never stored in the clear:
//! `vault.json` holds one Wrapped copy per unlock method, each encrypted
//! under that method's [`WrapKey`] (a Windows Hello signature, or a
//! passphrase through argon2id), plus a verifier the Broker checks a key
//! against. From the Master key, HKDF derives the [`TokenKey`] that seals
//! `tokens.db` rows and the [`CredentialKey`] that seals Account secrets.
//!
//! Changing a passphrase or adding a recovery method rewraps 32 bytes;
//! nothing sealed under the derived keys changes.

use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::Path;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::tokens::TokenKey;

/// The `vault.json` format this build reads and writes.
pub const VAULT_VERSION: u32 = 1;

/// Shortest passphrase setup accepts.
pub const MIN_PASSPHRASE_CHARS: usize = 12;

/// The unlock methods, by the name the wire and the Ledger use.
pub const HELLO: &str = "hello";
pub const PASSPHRASE: &str = "passphrase";
pub const METHODS: [&str; 2] = [HELLO, PASSPHRASE];

/// Whether `passphrase` is long enough to protect a new vault.
pub fn check_new_passphrase(passphrase: &str) -> Result<()> {
    if passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
        return Err(Error::TooShort);
    }
    Ok(())
}

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const SALT_LEN: usize = 16;

const VERIFY_LABEL: &[u8] = b"kiskadee/vault/verify";
const TOKEN_KEY_LABEL: &[u8] = b"kiskadee/vault/token-key";
const CREDENTIAL_KEY_LABEL: &[u8] = b"kiskadee/vault/credential-key";
const PRESENCE_KEY_LABEL: &[u8] = b"kiskadee/vault/presence-key";
const WRAP_AAD: &str = "kiskadee/vault/v1/wrap/";
const SECRET_AAD: &str = "kiskadee/vault/v1/secret/";

/// The leading byte of a sealed Account secret, so the format can change.
const SECRET_FORMAT: u8 = 1;

#[derive(Debug)]
pub enum Error {
    /// The key doesn't open this: a wrong passphrase, another vault's key,
    /// or bytes that were tampered with.
    BadKey,
    /// `vault.json` (or a sealed secret) isn't something this build wrote.
    Corrupt(String),
    /// `vault.json` was written by a newer kiskadee.
    NewerVersion(u32),
    Io(io::Error),
    /// The OS random source failed.
    Random,
    /// A new passphrase shorter than [`MIN_PASSPHRASE_CHARS`].
    TooShort,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::BadKey => f.write_str("the key doesn't open the vault"),
            Error::Corrupt(why) => write!(
                f,
                "the vault is unreadable ({why}); `kiskadee vault reset` starts over"
            ),
            Error::NewerVersion(v) => write!(
                f,
                "the vault is format v{v}, newer than this kiskadee reads (v{VAULT_VERSION}); upgrade kiskadee"
            ),
            Error::Io(e) => write!(f, "{e}"),
            Error::Random => f.write_str("the OS random source failed"),
            Error::TooShort => write!(
                f,
                "the passphrase needs at least {MIN_PASSPHRASE_CHARS} characters"
            ),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::Random)?;
    Ok(bytes)
}

/// The vault's root key. Wiped from memory when dropped.
pub struct MasterKey(Zeroizing<[u8; KEY_LEN]>);

impl MasterKey {
    pub fn generate() -> Result<Self> {
        Ok(MasterKey(Zeroizing::new(random::<KEY_LEN>()?)))
    }

    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        MasterKey(Zeroizing::new(bytes))
    }

    /// The key as hex, for the one `unlock` request that carries it.
    pub fn to_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex(&*self.0))
    }

    /// Reads [`MasterKey::to_hex`] back; `None` unless it's 32 bytes of hex.
    pub fn from_hex(text: &str) -> Option<Self> {
        let bytes = Zeroizing::new(unhex(text)?);
        let array: [u8; KEY_LEN] = bytes.as_slice().try_into().ok()?;
        Some(MasterKey::from_bytes(array))
    }

    /// The HMAC whose output `vault.json` stores as the verifier.
    fn verifier_mac(&self) -> Hmac<Sha256> {
        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(&*self.0).expect("HMAC takes any key length");
        mac.update(VERIFY_LABEL);
        mac
    }

    fn derive(&self, label: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
        let mut out = Zeroizing::new([0u8; KEY_LEN]);
        Hkdf::<Sha256>::new(None, &*self.0)
            .expand(label, &mut *out)
            .expect("32 bytes is a valid HKDF-SHA256 length");
        out
    }

    /// The key that seals `tokens.db` rows (ADR 0004 amendment).
    pub fn token_key(&self) -> TokenKey {
        TokenKey::from_bytes(*self.derive(TOKEN_KEY_LABEL))
    }

    /// The key that seals Account secrets.
    pub fn credential_key(&self) -> CredentialKey {
        CredentialKey(self.derive(CREDENTIAL_KEY_LABEL))
    }

    /// The key a Presence challenge is answered with (intent 0006).
    pub fn presence_key(&self) -> PresenceKey {
        PresenceKey(self.derive(PRESENCE_KEY_LABEL))
    }
}

/// Bytes in a Presence challenge's nonce.
pub const PRESENCE_NONCE_LEN: usize = 32;

/// A fresh nonce for one Presence challenge.
pub fn presence_nonce() -> Result<[u8; PRESENCE_NONCE_LEN]> {
    random()
}

/// Answers and checks Presence challenges. Only someone who just unwrapped
/// the Master key can answer one: the Broker sends a nonce and the Action
/// text, the CLI answers with this key's HMAC over both.
pub struct PresenceKey(Zeroizing<[u8; KEY_LEN]>);

impl PresenceKey {
    fn mac(&self, nonce: &[u8], action: &str) -> Hmac<Sha256> {
        use sha2::Digest;
        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(&*self.0).expect("HMAC takes any key length");
        // Fixed-length parts, so no two (nonce, action) pairs collide.
        mac.update(&Sha256::digest(nonce));
        mac.update(&Sha256::digest(action.as_bytes()));
        mac
    }

    /// The answer, as hex, to the challenge `nonce_hex` for `action`;
    /// `None` if `nonce_hex` isn't a nonce.
    pub fn answer(&self, nonce_hex: &str, action: &str) -> Option<String> {
        let nonce = unhex(nonce_hex).filter(|n| n.len() == PRESENCE_NONCE_LEN)?;
        Some(hex(&self.mac(&nonce, action).finalize().into_bytes()))
    }

    /// Whether `answer_hex` answers `nonce` for `action`. Constant time.
    pub fn verify(&self, nonce: &[u8], action: &str, answer_hex: &str) -> bool {
        unhex(answer_hex)
            .is_some_and(|answer| self.mac(nonce, action).verify_slice(&answer).is_ok())
    }
}

impl fmt::Debug for PresenceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PresenceKey(<redacted>)")
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey(<redacted>)")
    }
}

/// One unlock method's key: what a Wrapped copy of the Master key is
/// encrypted under.
pub struct WrapKey(Zeroizing<[u8; KEY_LEN]>);

impl WrapKey {
    /// A key the OS produced, such as the digest of a Windows Hello
    /// signature.
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        WrapKey(Zeroizing::new(bytes))
    }
}

impl fmt::Debug for WrapKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WrapKey(<redacted>)")
    }
}

/// argon2id settings for a passphrase, stored with it so they can change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Argon2Params {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Argon2Params {
    /// For real vaults: 64 MiB, three passes, one lane.
    pub const STANDARD: Argon2Params = Argon2Params {
        m_kib: 64 * 1024,
        t: 3,
        p: 1,
    };

    /// The cheapest argon2 allows. For tests only: it protects nothing.
    pub const TEST: Argon2Params = Argon2Params {
        m_kib: 8,
        t: 1,
        p: 1,
    };
}

/// How a Wrapped copy is unlocked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "lowercase")]
pub enum MethodKind {
    /// A Windows Hello key, opened by name; its signature over a fixed
    /// challenge is hashed into the [`WrapKey`].
    Hello { key_name: String },
    /// A passphrase stretched with argon2id.
    Passphrase {
        salt: String,
        #[serde(flatten)]
        params: Argon2Params,
    },
}

impl MethodKind {
    /// A passphrase method with a fresh salt.
    pub fn new_passphrase(params: Argon2Params) -> Result<Self> {
        Ok(MethodKind::Passphrase {
            salt: hex(&random::<SALT_LEN>()?),
            params,
        })
    }

    /// `hello` or `passphrase`: what the Ledger records.
    pub fn name(&self) -> &'static str {
        match self {
            MethodKind::Hello { .. } => HELLO,
            MethodKind::Passphrase { .. } => PASSPHRASE,
        }
    }

    /// The [`WrapKey`] for `passphrase`, or `None` if this isn't a
    /// passphrase method. Slow on purpose.
    pub fn passphrase_key(&self, passphrase: &str) -> Option<Result<WrapKey>> {
        let MethodKind::Passphrase { salt, params } = self else {
            return None;
        };
        Some(stretch(passphrase, salt, params))
    }
}

fn stretch(passphrase: &str, salt: &str, params: &Argon2Params) -> Result<WrapKey> {
    let salt = unhex(salt).ok_or_else(|| Error::Corrupt("passphrase salt isn't hex".into()))?;
    let settings = argon2::Params::new(params.m_kib, params.t, params.p, Some(KEY_LEN))
        .map_err(|e| Error::Corrupt(format!("argon2 settings: {e}")))?;
    let argon = argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        settings,
    );
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(passphrase.as_bytes(), &salt, &mut *out)
        .map_err(|e| Error::Corrupt(format!("argon2: {e}")))?;
    Ok(WrapKey(out))
}

/// One Wrapped copy of the Master key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Method {
    #[serde(flatten)]
    pub kind: MethodKind,
    nonce: String,
    wrapped: String,
}

impl Method {
    fn aad(kind: &MethodKind) -> Vec<u8> {
        format!("{WRAP_AAD}{}", kind.name()).into_bytes()
    }
}

/// `vault.json`: the Wrapped copies and the verifier. Holds no key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vault {
    v: u32,
    methods: Vec<Method>,
    verifier: String,
}

impl Vault {
    /// A vault for `master` with no unlock method yet.
    pub fn new(master: &MasterKey) -> Self {
        Vault {
            v: VAULT_VERSION,
            methods: Vec::new(),
            verifier: hex(&master.verifier_mac().finalize().into_bytes()),
        }
    }

    pub fn methods(&self) -> &[Method] {
        &self.methods
    }

    /// The first method of this kind, by [`MethodKind::name`].
    pub fn method(&self, name: &str) -> Option<&Method> {
        self.methods
            .iter()
            .find(|method| method.kind.name() == name)
    }

    /// Adds a Wrapped copy of `master` under `wrap`. Replaces an existing
    /// method of the same kind.
    pub fn add(&mut self, master: &MasterKey, kind: MethodKind, wrap: &WrapKey) -> Result<()> {
        if !self.accepts(master) {
            return Err(Error::BadKey);
        }
        let nonce = random::<NONCE_LEN>()?;
        let wrapped = ChaCha20Poly1305::new(Key::from_slice(&*wrap.0))
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &*master.0,
                    aad: &Method::aad(&kind),
                },
            )
            .map_err(|_| Error::Corrupt("encryption failed".into()))?;
        self.methods
            .retain(|method| method.kind.name() != kind.name());
        self.methods.push(Method {
            kind,
            nonce: hex(&nonce),
            wrapped: hex(&wrapped),
        });
        Ok(())
    }

    /// The Master key from `method`'s Wrapped copy, or [`Error::BadKey`].
    pub fn unwrap(&self, method: &Method, wrap: &WrapKey) -> Result<MasterKey> {
        let nonce = unhex(&method.nonce).filter(|nonce| nonce.len() == NONCE_LEN);
        let (Some(nonce), Some(wrapped)) = (nonce, unhex(&method.wrapped)) else {
            return Err(Error::Corrupt("a wrapped key isn't hex".into()));
        };
        let plain = Zeroizing::new(
            ChaCha20Poly1305::new(Key::from_slice(&*wrap.0))
                .decrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: &wrapped,
                        aad: &Method::aad(&method.kind),
                    },
                )
                .map_err(|_| Error::BadKey)?,
        );
        let array: [u8; KEY_LEN] = plain.as_slice().try_into().map_err(|_| Error::BadKey)?;
        let master = MasterKey::from_bytes(array);
        if !self.accepts(&master) {
            return Err(Error::BadKey);
        }
        Ok(master)
    }

    /// Whether `key` is this vault's Master key. Constant time.
    pub fn accepts(&self, key: &MasterKey) -> bool {
        let Some(expected) = unhex(&self.verifier) else {
            return false;
        };
        key.verifier_mac().verify_slice(&expected).is_ok()
    }

    /// Reads `path`; `Ok(None)` if there's no vault yet.
    pub fn load(path: &Path) -> Result<Option<Vault>> {
        let text = match fs::read(path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        #[derive(Deserialize)]
        struct Version {
            v: u32,
        }
        let version: Version =
            serde_json::from_slice(&text).map_err(|e| Error::Corrupt(e.to_string()))?;
        if version.v > VAULT_VERSION {
            return Err(Error::NewerVersion(version.v));
        }
        let vault: Vault =
            serde_json::from_slice(&text).map_err(|e| Error::Corrupt(e.to_string()))?;
        if vault.methods.is_empty() {
            return Err(Error::Corrupt("no unlock method".into()));
        }
        Ok(Some(vault))
    }

    /// Writes `path` whole or not at all: a temporary file beside it,
    /// flushed to disk, then renamed over it. Readable by this user only on
    /// Unix; on Windows the data directory's own access list applies.
    pub fn save(&self, path: &Path) -> Result<()> {
        let text = serde_json::to_vec_pretty(self).map_err(|e| Error::Corrupt(e.to_string()))?;
        let temp = path.with_extension("json.tmp");
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&temp)?;
        file.write_all(&text)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, path)?;
        Ok(())
    }
}

/// The key that seals Account secrets, each bound to its Account id. Wiped
/// from memory when dropped.
pub struct CredentialKey(Zeroizing<[u8; KEY_LEN]>);

impl CredentialKey {
    /// `secret` sealed for Account `account`: format byte, nonce, then the
    /// ciphertext with its tag.
    pub fn seal(&self, account: &str, secret: &[u8]) -> Result<Vec<u8>> {
        let nonce = random::<NONCE_LEN>()?;
        let sealed = ChaCha20Poly1305::new(Key::from_slice(&*self.0))
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: secret,
                    aad: &secret_aad(account),
                },
            )
            .map_err(|_| Error::Corrupt("encryption failed".into()))?;
        let mut out = Vec::with_capacity(1 + NONCE_LEN + sealed.len());
        out.push(SECRET_FORMAT);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// The secret [`CredentialKey::seal`] sealed for `account`, or
    /// [`Error::BadKey`] if it was sealed under another key or for another
    /// Account, or altered.
    pub fn open(&self, account: &str, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let Some((&SECRET_FORMAT, rest)) = sealed.split_first() else {
            return Err(Error::Corrupt("not a sealed kiskadee secret".into()));
        };
        if rest.len() < NONCE_LEN {
            return Err(Error::Corrupt("sealed secret is truncated".into()));
        }
        let (nonce, ciphertext) = rest.split_at(NONCE_LEN);
        ChaCha20Poly1305::new(Key::from_slice(&*self.0))
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: &secret_aad(account),
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| Error::BadKey)
    }
}

impl fmt::Debug for CredentialKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CredentialKey(<redacted>)")
    }
}

fn secret_aad(account: &str) -> Vec<u8> {
    format!("{SECRET_AAD}{account}").into_bytes()
}

/// Lowercase hex: how keys, nonces and answers travel as text.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}
