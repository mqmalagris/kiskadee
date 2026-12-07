//! Windows Hello as an unlock method (ADR 0004 point 4).
//!
//! A Hello key signs a fixed challenge; RSA PKCS#1 v1.5 signatures are
//! deterministic, so the SHA-256 of the signature is the same 32-byte key
//! every time, and only after the user passes the Hello prompt. The Phase 0
//! spike found that a key handle fresh from creation signs silently, while
//! any key opened by name prompts, even in the creating process. So an
//! unlock always opens the key by name, and only setup signs with the
//! creation handle, right after the user approved creating it.

use sha2::{Digest, Sha256};
use windows::Security::Credentials::{
    KeyCredential, KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus,
};
use windows::Security::Cryptography::CryptographicBuffer;
use windows::core::{Array, HSTRING};

/// What the Hello key signs. Changing it changes every derived key.
const CHALLENGE: &[u8] = b"kiskadee/credential-key/v1";

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// Hello isn't set up on this machine (no PIN, face or fingerprint).
    Unavailable,
    /// The user cancelled the prompt.
    Canceled,
    /// The named key doesn't exist: Hello was reset, or the TPM cleared.
    NotFound,
    Failed(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Unavailable => f.write_str("Windows Hello isn't set up on this machine"),
            Error::Canceled => f.write_str("the Windows Hello prompt was cancelled"),
            Error::NotFound => f.write_str(
                "kiskadee's Windows Hello key is gone (Hello was reset?); unlock with the recovery passphrase, or run `kiskadee vault reset`",
            ),
            Error::Failed(why) => write!(f, "Windows Hello failed: {why}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<windows::core::Error> for Error {
    fn from(e: windows::core::Error) -> Self {
        Error::Failed(e.message())
    }
}

fn status(status: KeyCredentialStatus) -> Result<(), Error> {
    match status {
        KeyCredentialStatus::Success => Ok(()),
        KeyCredentialStatus::UserCanceled => Err(Error::Canceled),
        KeyCredentialStatus::NotFound => Err(Error::NotFound),
        other => Err(Error::Failed(format!("status {}", other.0))),
    }
}

/// Whether Hello is set up for this user.
pub fn is_available() -> bool {
    KeyCredentialManager::IsSupportedAsync()
        .and_then(|operation| operation.join())
        .unwrap_or(false)
}

/// Creates the Hello key `name`, replacing any left from an earlier vault,
/// and returns its derived key. Prompts once.
pub fn create(name: &str) -> Result<[u8; 32], Error> {
    if !is_available() {
        return Err(Error::Unavailable);
    }
    let created = KeyCredentialManager::RequestCreateAsync(
        &HSTRING::from(name),
        KeyCredentialCreationOption::ReplaceExisting,
    )?
    .join()?;
    status(created.Status()?)?;
    sign(&created.Credential()?)
}

/// Opens the Hello key `name` and returns its derived key. Prompts.
pub fn derive(name: &str) -> Result<[u8; 32], Error> {
    if !is_available() {
        return Err(Error::Unavailable);
    }
    let opened = KeyCredentialManager::OpenAsync(&HSTRING::from(name))?.join()?;
    status(opened.Status()?)?;
    sign(&opened.Credential()?)
}

/// Deletes the Hello key `name`. Deleting a missing key succeeds; any other
/// failure is reported.
pub fn delete(name: &str) -> Result<(), Error> {
    match KeyCredentialManager::DeleteAsync(&HSTRING::from(name)).and_then(|action| action.join()) {
        Ok(()) => Ok(()),
        Err(e) if is_missing_key(&e) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// The errors Windows gives for a key that isn't there.
fn is_missing_key(e: &windows::core::Error) -> bool {
    // NTE_BAD_KEYSET, and HRESULT_FROM_WIN32(ERROR_NOT_FOUND).
    const NTE_BAD_KEYSET: i32 = 0x8009_0016_u32 as i32;
    const NOT_FOUND: i32 = 0x8007_0490_u32 as i32;
    matches!(e.code().0, NTE_BAD_KEYSET | NOT_FOUND)
}

fn sign(credential: &KeyCredential) -> Result<[u8; 32], Error> {
    let signed = credential
        .RequestSignAsync(&CryptographicBuffer::CreateFromByteArray(CHALLENGE)?)?
        .join()?;
    status(signed.Status()?)?;
    let mut signature = Array::<u8>::new();
    CryptographicBuffer::CopyToByteArray(&signed.Result()?, &mut signature)?;
    Ok(Sha256::digest(&signature[..]).into())
}

/// The Hello key name for a data directory.
pub fn key_name(data_dir: &std::path::Path) -> String {
    format!("kiskadee-{}", crate::paths::home_tag(data_dir))
}
