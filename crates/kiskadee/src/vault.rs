//! `kiskadee unlock`, `kiskadee lock` and `kiskadee vault ...`: the human's
//! side of the vault (ADR 0004 point 4, amendment 2026-12-06).
//!
//! Every prompt happens here, in the user's terminal, never in the Broker:
//! an agent's call can't raise one. Without a terminal these commands
//! refuse before prompting or sending anything. Debug builds (the test
//! suite) can take the passphrase from `KISKADEE_TEST_PASSPHRASE` instead;
//! release builds don't read it.
//!
//! Creating or rewriting `vault.json` happens here too, under the vault
//! lock the Broker's reset also takes, and is logged straight to the
//! Ledger: setup as `vault.setup`, a new method as `vault.add_method`.

use std::error::Error;
use std::fs;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use kiskadee::broker::client::Client;
use kiskadee::broker::protocol::{Request, Unlock, VaultState};
use kiskadee::broker::vault::{ADD_METHOD, Log, SETUP};
use kiskadee::broker::{self as broker_mod};
use kiskadee_core::ledger::{Ledger, Status};
#[cfg(windows)]
use kiskadee_core::vault::WrapKey;
use kiskadee_core::vault::{self, Argon2Params, MasterKey, MethodKind, Vault};
use kiskadee_platform::ipc::Endpoint;
use kiskadee_platform::ipc::peer::Peer;
use kiskadee_platform::keychain::SecretStore;
use kiskadee_platform::lock::FileLock;
use kiskadee_platform::paths;
use zeroize::Zeroizing;

use crate::run::NO_DATA_DIR;

pub(crate) type Result<T> = std::result::Result<T, Box<dyn Error>>;

const NEEDS_TERMINAL: &str = "needs a terminal; run it yourself, not from an agent";

#[derive(clap::Args)]
pub struct UnlockArgs {
    /// Use the passphrase even where Windows Hello is set up (recovery).
    #[arg(long)]
    passphrase: bool,
}

#[derive(clap::Subcommand)]
pub enum VaultCommand {
    /// Wipe the vault, every stored Account secret and every token, keeping
    /// the Ledger. For when the unlock method is lost.
    Reset,
    /// Add a recovery passphrase alongside Windows Hello.
    AddPassphrase,
}

/// The passphrase the test suite supplies. Compiled out of release builds.
fn test_passphrase() -> Option<Zeroizing<String>> {
    #[cfg(debug_assertions)]
    if let Some(passphrase) = std::env::var_os("KISKADEE_TEST_PASSPHRASE") {
        return Some(Zeroizing::new(passphrase.to_string_lossy().into_owned()));
    }
    None
}

/// Refuses without a terminal, unless the test suite drives the command.
pub(crate) fn need_terminal(command: &str) -> Option<ExitCode> {
    if test_passphrase().is_none() && !io::stdin().is_terminal() {
        eprintln!("kiskadee: {command} {NEEDS_TERMINAL}");
        return Some(ExitCode::FAILURE);
    }
    None
}

pub(crate) struct Home {
    dir: PathBuf,
    pub(crate) vault: PathBuf,
    endpoint: Endpoint,
    log: PathBuf,
}

impl Home {
    pub(crate) fn resolve() -> Result<Home> {
        let dir = paths::data_dir().ok_or(NO_DATA_DIR)?;
        fs::create_dir_all(&dir)?;
        Ok(Home {
            vault: paths::vault_json().ok_or(NO_DATA_DIR)?,
            log: paths::broker_log().ok_or(NO_DATA_DIR)?,
            endpoint: Endpoint::resolve()?,
            dir,
        })
    }

    pub(crate) fn connect_or_start(&self) -> Result<Client> {
        let log = self.log.clone();
        Ok(Client::connect_or_start(
            &self.endpoint,
            &self.log,
            &move || broker_mod::spawn_detached(&log),
        )?)
    }

    /// Held while `vault.json` is created, rewritten or deleted.
    fn lock_vault(&self) -> Result<FileLock> {
        Ok(FileLock::exclusive(&paths::vault_lock(&self.vault))?)
    }

    /// Writes one `vault.*` row pair from this process.
    fn record(&self, verb: &str, detail: &str) -> Result<()> {
        let mut ledger = Ledger::open(&paths::ledger_db().ok_or(NO_DATA_DIR)?)?;
        let logged = Log {
            ledger: &mut ledger,
            peer: Peer {
                pid: Some(std::process::id()),
            },
        }
        .record(verb, Status::Ok, Some(detail));
        if !logged {
            return Err(format!("couldn't log {verb} to the Ledger").into());
        }
        Ok(())
    }
}

/// Sends a vault request and reads the state it answers with.
fn vault_request(client: &mut Client, request: &Request) -> Result<VaultState> {
    let value = client
        .request(request)?
        .outcome
        .into_ok()
        .map_err(|problem| format!("{} ({})", problem.message, problem.code))?;
    Ok(serde_json::from_value(value)?)
}

fn method_detail(method: &str) -> String {
    format!("method={method}")
}

pub fn unlock(args: UnlockArgs) -> Result<ExitCode> {
    if let Some(refused) = need_terminal("unlock") {
        return Ok(refused);
    }
    let home = Home::resolve()?;
    let mut client = home.connect_or_start()?;
    if !client.ping()?.locked {
        println!("kiskadee is already unlocked");
        return Ok(ExitCode::SUCCESS);
    }
    let (master, method) = match Vault::load(&home.vault)? {
        None => match set_up(&home)? {
            Some(opened) => opened,
            None => {
                eprintln!(
                    "kiskadee: another `kiskadee unlock` just set up the vault; run unlock again"
                );
                return Ok(ExitCode::FAILURE);
            }
        },
        Some(vault) => match unwrap(&vault, args.passphrase)? {
            Ok(opened) => opened,
            Err(refusal) => {
                if matches!(refusal, Refusal::WrongPassphrase) {
                    // Logged by the Broker; no key is sent.
                    let _ = client.request(&Request::Unlock(Unlock {
                        method: vault::PASSPHRASE.into(),
                        key: None,
                    }));
                }
                return Ok(refusal.report());
            }
        },
    };
    vault_request(
        &mut client,
        &Request::Unlock(Unlock {
            method: method.into(),
            key: Some(master.to_hex()),
        }),
    )?;
    println!("unlocked");
    let store = SecretStore::open(&home.dir)?;
    if matches!(store, SecretStore::Files { .. }) {
        println!("Account secrets are kept in the {}", store.describe());
    }
    Ok(ExitCode::SUCCESS)
}

/// Why the Master key couldn't be unwrapped.
pub(crate) enum Refusal {
    WrongPassphrase,
    Other(String),
}

impl Refusal {
    /// Tells the user, and gives the exit code.
    pub(crate) fn report(self) -> ExitCode {
        match self {
            Refusal::WrongPassphrase => eprintln!("kiskadee: wrong passphrase"),
            Refusal::Other(why) => eprintln!("kiskadee: {why}"),
        }
        ExitCode::FAILURE
    }
}

pub(crate) type Opened = (MasterKey, &'static str);

/// The Master key from `vault`, by Hello where it's set up (unless the
/// user asked for the passphrase), else by passphrase.
#[cfg_attr(
    not(windows),
    allow(unused_variables, reason = "Hello is Windows only")
)]
pub(crate) fn unwrap(
    vault: &Vault,
    want_passphrase: bool,
) -> Result<std::result::Result<Opened, Refusal>> {
    let test = test_passphrase();
    #[cfg(windows)]
    if !want_passphrase
        && test.is_none()
        && let Some(method) = vault.method(vault::HELLO)
    {
        let MethodKind::Hello { key_name } = &method.kind else {
            unreachable!("method(HELLO) is a Hello method")
        };
        return Ok(match kiskadee_platform::hello::derive(key_name) {
            Ok(key) => vault
                .unwrap(method, &WrapKey::from_bytes(key))
                .map(|master| (master, vault::HELLO))
                .map_err(|e| Refusal::Other(e.to_string())),
            Err(e) => Err(Refusal::Other(e.to_string())),
        });
    }
    let Some(method) = vault.method(vault::PASSPHRASE) else {
        return Ok(Err(Refusal::Other(
            "this vault has no passphrase; unlock with Windows Hello".into(),
        )));
    };
    let passphrase = match test {
        Some(passphrase) => passphrase,
        None => Zeroizing::new(rpassword::prompt_password("kiskadee passphrase: ")?),
    };
    let wrap = method
        .kind
        .passphrase_key(&passphrase)
        .unwrap_or_else(|| unreachable!("a passphrase method has a passphrase key"))?;
    Ok(match vault.unwrap(method, &wrap) {
        Ok(master) => Ok((master, vault::PASSPHRASE)),
        Err(vault::Error::BadKey) => Err(Refusal::WrongPassphrase),
        Err(e) => Err(Refusal::Other(e.to_string())),
    })
}

/// First run: a new Master key, wrapped under this machine's method, saved
/// and logged as `vault.setup`. `None` if another unlock set up a vault
/// while this one was prompting.
fn set_up(home: &Home) -> Result<Option<Opened>> {
    println!("Setting up kiskadee's vault: your mail credentials will be encrypted under it.");
    let store = SecretStore::open(&home.dir)?;
    if !store.is_empty()? {
        println!(
            "Note: Account secrets from an earlier vault won't open under the new one; add those Accounts again."
        );
    }
    let master = MasterKey::generate()?;
    let mut vault = Vault::new(&master);
    let method = add_first_method(&home.dir, &master, &mut vault)?;
    let _vault_lock = home.lock_vault()?;
    if Vault::load(&home.vault)?.is_some() {
        return Ok(None);
    }
    vault.save(&home.vault)?;
    home.record(SETUP, &method_detail(method))?;
    Ok(Some((master, method)))
}

#[cfg_attr(
    not(windows),
    allow(unused_variables, reason = "Hello is Windows only")
)]
fn add_first_method(
    data_dir: &Path,
    master: &MasterKey,
    vault: &mut Vault,
) -> Result<&'static str> {
    #[cfg(windows)]
    if test_passphrase().is_none() && kiskadee_platform::hello::is_available() {
        use kiskadee_platform::hello;
        let key_name = hello::key_name(data_dir);
        println!("Confirm with Windows Hello to create kiskadee's key.");
        let key = hello::create(&key_name)?;
        vault.add(
            master,
            MethodKind::Hello { key_name },
            &WrapKey::from_bytes(key),
        )?;
        if confirm("Add a recovery passphrase, in case Windows Hello is reset? [y/N] ")? {
            add_passphrase_method(master, vault)?;
        }
        return Ok(vault::HELLO);
    }
    add_passphrase_method(master, vault)?;
    Ok(vault::PASSPHRASE)
}

/// Asks for a new passphrase (the test passphrase, in the test suite) and
/// adds it as a method. The length rule holds either way.
fn add_passphrase_method(master: &MasterKey, vault: &mut Vault) -> Result<()> {
    let (passphrase, params) = match test_passphrase() {
        Some(passphrase) => (passphrase, Argon2Params::TEST),
        None => (new_passphrase()?, Argon2Params::STANDARD),
    };
    vault::check_new_passphrase(&passphrase)?;
    let kind = MethodKind::new_passphrase(params)?;
    let wrap = kind
        .passphrase_key(&passphrase)
        .unwrap_or_else(|| unreachable!("a new passphrase method has a passphrase key"))?;
    vault.add(master, kind, &wrap)?;
    Ok(())
}

/// Asks for a new passphrase twice.
fn new_passphrase() -> Result<Zeroizing<String>> {
    loop {
        let first = Zeroizing::new(rpassword::prompt_password(format!(
            "New passphrase (at least {} characters): ",
            vault::MIN_PASSPHRASE_CHARS
        ))?);
        if let Err(e) = vault::check_new_passphrase(&first) {
            eprintln!("{e}.");
            continue;
        }
        let second = Zeroizing::new(rpassword::prompt_password("Again: ")?);
        if *first == *second {
            return Ok(first);
        }
        eprintln!("They don't match.");
    }
}

#[cfg(windows)]
fn confirm(question: &str) -> Result<bool> {
    print!("{question}");
    io::stdout().flush()?;
    Ok(read_line()?.eq_ignore_ascii_case("y"))
}

fn read_line() -> Result<String> {
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

pub fn lock() -> Result<ExitCode> {
    let home = Home::resolve()?;
    let mut client = match Client::connect(&home.endpoint) {
        Ok(client) => client,
        Err(e) if e.no_broker() => {
            println!("kiskadee is locked (no Broker running)");
            return Ok(ExitCode::SUCCESS);
        }
        Err(e) => return Err(e.into()),
    };
    let state = vault_request(&mut client, &Request::Lock {})?;
    println!(
        "{}",
        if state.already {
            "kiskadee was already locked"
        } else {
            "locked"
        }
    );
    Ok(ExitCode::SUCCESS)
}

pub fn vault(command: VaultCommand) -> Result<ExitCode> {
    match command {
        VaultCommand::Reset => reset(),
        VaultCommand::AddPassphrase => add_passphrase(),
    }
}

fn reset() -> Result<ExitCode> {
    if let Some(refused) = need_terminal("vault reset") {
        return Ok(refused);
    }
    let home = Home::resolve()?;
    println!("This deletes, for good:");
    println!("  - the vault (vault.json) and kiskadee's Windows Hello key, if any");
    println!("  - every stored Account secret (you'll add those Accounts again)");
    println!("  - every Capability token (agents will need new ones)");
    println!("The Ledger is kept.");
    print!("Type `reset` to continue: ");
    io::stdout().flush()?;
    if read_line()? != "reset" {
        println!("Nothing changed.");
        return Ok(ExitCode::FAILURE);
    }
    // Read before the Broker deletes it: the Hello key is named inside.
    let hello_key = match Vault::load(&home.vault) {
        Ok(Some(vault)) => vault
            .methods()
            .iter()
            .find_map(|method| match &method.kind {
                MethodKind::Hello { key_name } => Some(key_name.clone()),
                MethodKind::Passphrase { .. } => None,
            }),
        _ => None,
    };
    let mut client = home.connect_or_start()?;
    vault_request(&mut client, &Request::Reset {})?;
    #[cfg(windows)]
    if let Some(key_name) = hello_key
        && let Err(e) = kiskadee_platform::hello::delete(&key_name)
    {
        eprintln!("kiskadee: couldn't delete the Windows Hello key {key_name}: {e}");
    }
    #[cfg(not(windows))]
    let _ = hello_key;
    println!("Reset. Run `kiskadee unlock` to set up a new vault.");
    Ok(ExitCode::SUCCESS)
}

fn add_passphrase() -> Result<ExitCode> {
    if let Some(refused) = need_terminal("vault add-passphrase") {
        return Ok(refused);
    }
    let home = Home::resolve()?;
    let Some(vault) = Vault::load(&home.vault)? else {
        eprintln!("kiskadee: no vault yet; run `kiskadee unlock` to set one up");
        return Ok(ExitCode::FAILURE);
    };
    let master = match unwrap(&vault, false)? {
        Ok((master, _)) => master,
        Err(refusal) => return Ok(refusal.report()),
    };
    let mut updated = vault;
    add_passphrase_method(&master, &mut updated)?;
    // Prompts are over; rewrite only the vault that was unwrapped.
    let _vault_lock = home.lock_vault()?;
    match Vault::load(&home.vault)? {
        Some(current) if current.accepts(&master) => {}
        _ => {
            eprintln!("kiskadee: the vault changed (reset?) while you were typing; nothing added");
            return Ok(ExitCode::FAILURE);
        }
    }
    updated.save(&home.vault)?;
    home.record(ADD_METHOD, &method_detail(vault::PASSPHRASE))?;
    println!("Passphrase added: `kiskadee unlock --passphrase` uses it.");
    Ok(ExitCode::SUCCESS)
}
