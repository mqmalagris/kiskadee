//! Where kiskadee keeps its files.

use std::path::{Path, PathBuf};

/// The data directory: `KISKADEE_HOME` if set, else the OS local data dir
/// (`%LOCALAPPDATA%\kiskadee`, `~/Library/Application Support/kiskadee`,
/// `$XDG_DATA_HOME/kiskadee`).
pub fn data_dir() -> Option<PathBuf> {
    match std::env::var_os("KISKADEE_HOME") {
        Some(home) if !home.is_empty() => Some(PathBuf::from(home)),
        _ => dirs::data_local_dir().map(|dir| dir.join("kiskadee")),
    }
}

/// `ledger.db`, kept apart from the rebuildable cache (ADR 0003).
pub fn ledger_db() -> Option<PathBuf> {
    data_dir().map(|dir| dir.join("ledger.db"))
}

/// `tokens.db`, the Capability token store (ADR 0004).
pub fn tokens_db() -> Option<PathBuf> {
    data_dir().map(|dir| dir.join("tokens.db"))
}

/// The Profiles tokens are minted from; missing means the built-in ones.
pub fn profiles_toml() -> Option<PathBuf> {
    data_dir().map(|dir| dir.join("profiles.toml"))
}

/// Where an auto-started Broker writes its output.
pub fn broker_log() -> Option<PathBuf> {
    data_dir().map(|dir| dir.join("broker.log"))
}

/// The vault's file name in the data directory.
pub const VAULT_FILE: &str = "vault.json";

/// `vault.json`: the Wrapped copies of the Master key (ADR 0004 point 4).
pub fn vault_json() -> Option<PathBuf> {
    data_dir().map(|dir| dir.join(VAULT_FILE))
}

/// The lock held while `vault` is created, rewritten or deleted, so setup,
/// adding a method and a reset never interleave.
pub fn vault_lock(vault: &Path) -> PathBuf {
    vault.with_extension("json.lock")
}

/// 16 hex digits naming `data_dir` in machine-wide namespaces (the Windows
/// pipe, keychain services, Windows Hello keys), so two kiskadee homes never
/// collide and two spellings of one home never split.
pub fn home_tag(data_dir: &Path) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(normalized(data_dir).as_bytes());
    digest[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// One spelling per directory: absolute, without trailing separators, and
/// on Windows with `\` separators and lowercased, since its file system
/// ignores case. (8.3 short names and junctions aren't resolved; set
/// `KISKADEE_HOME` to one spelling.)
fn normalized(dir: &Path) -> String {
    let absolute = std::path::absolute(dir).unwrap_or_else(|_| dir.to_path_buf());
    let text = absolute.to_string_lossy();
    if cfg!(windows) {
        text.replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase()
    } else {
        let trimmed = text.trim_end_matches('/');
        if trimmed.is_empty() { "/" } else { trimmed }.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spellings_of_one_directory_share_a_tag() {
        let base = std::env::temp_dir().join("kiskadee-home-tag");
        let trailing = PathBuf::from(format!("{}{}", base.display(), std::path::MAIN_SEPARATOR));
        assert_eq!(home_tag(&base), home_tag(&trailing));
        #[cfg(windows)]
        {
            let upper = PathBuf::from(base.to_string_lossy().to_uppercase());
            let slashes = PathBuf::from(base.to_string_lossy().replace('\\', "/"));
            assert_eq!(home_tag(&base), home_tag(&upper));
            assert_eq!(home_tag(&base), home_tag(&slashes));
        }
        assert_ne!(home_tag(&base), home_tag(&base.join("other")));
    }
}
