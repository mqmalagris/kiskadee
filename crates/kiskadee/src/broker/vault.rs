//! The Broker's side of the vault (ADR 0004 point 4, amendment
//! 2026-12-06): `unlock` switches it from Locked to Unlocked, `lock` and
//! `reset` back. The Broker never prompts; `kiskadee unlock` prompts in the
//! user's terminal and sends the Master key, which the Broker accepts only
//! if it matches the vault's verifier.
//!
//! Each request writes a `vault.*` begin/outcome pair to the Ledger with
//! the caller's pid and no token. The Broker can't tell a terminal from any
//! other same-user process, so the actor is the CLI, not a verified human.
//! Nothing secret goes in: no key, no passphrase, only the method's name.
//!
//! What the Broker can't stop: any same-user process can send `lock` or
//! `reset` over the pipe, skipping the CLI's terminal check and typed
//! confirmation. That is no more than it can do already by killing the
//! Broker or deleting the vault, and every request is logged and shares the
//! unidentified callers' rate limit (plan Edge Cases, `won't`).

use std::fs;
use std::io;
use std::sync::atomic::Ordering;

use kiskadee_core::dispatch::{Locked, RATE_LIMITED, Verdict};
use kiskadee_core::ledger::{self, Actor, Ledger, Status};
use kiskadee_core::tokens::TokenStore;
use kiskadee_core::vault::{self, MasterKey, Vault};
use kiskadee_platform::ipc::peer::Peer;
use kiskadee_platform::lock::FileLock;
use kiskadee_platform::paths;

use super::protocol::{self, Problem, Response, Unlock, VaultState};
use super::{Engine, Shared, internal};

pub const SETUP: &str = "vault.setup";
pub const UNLOCK: &str = "vault.unlock";
pub const LOCK: &str = "vault.lock";
pub const RESET: &str = "vault.reset";
pub const ADD_METHOD: &str = "vault.add_method";

/// Who the Ledger says made a vault request.
pub const ACTOR: &str = "cli";

/// Ledger details beyond the refusal codes.
const DETAIL_ALREADY: &str = "already";
const DETAIL_TOKENS_FAILED: &str = "tokens";
const DETAIL_IO_FAILED: &str = "io";

pub(super) fn unlock(shared: &Shared, peer: Peer, request: &Unlock) -> Response {
    if !vault::METHODS.contains(&request.method.as_str()) {
        return Response::denied(Problem::new(
            protocol::REQUEST_INVALID,
            format!("unknown unlock method {:?}", request.method),
        ));
    }
    let mut slot = shared.engine();
    let mut locked = match slot.take() {
        Some(Engine::Locked(locked)) => locked,
        Some(open @ Engine::Open { .. }) => {
            *slot = Some(open);
            return Response::ok(VaultState {
                locked: false,
                already: true,
            });
        }
        None => return internal(),
    };
    match open(shared, peer, request, &mut locked) {
        Ok((master, tokens)) => {
            *slot = Some(Engine::unlocked(tokens, &master, locked.into_ledger()));
            shared.locked.store(false, Ordering::SeqCst);
            Response::ok(VaultState {
                locked: false,
                already: false,
            })
        }
        Err(response) => {
            *slot = Some(Engine::Locked(locked));
            response
        }
    }
}

/// Checks the key, opens the token store under it, and logs the attempt.
/// `Err` is the answer to give, with the engine left Locked.
fn open(
    shared: &Shared,
    peer: Peer,
    request: &Unlock,
    locked: &mut Locked,
) -> Result<(MasterKey, TokenStore), Response> {
    let verdict = locked.rate();
    rate_limited(verdict, UNLOCK, peer, locked.ledger_mut())?;
    let mut log = Log {
        ledger: locked.ledger_mut(),
        peer,
    };
    let seq = log.begin(UNLOCK).map_err(|_| internal())?;
    let master = match check(shared, request) {
        Ok(master) => master,
        Err(problem) => {
            log.finish(seq, Status::Denied, Some(&problem.code));
            return Err(Response::denied(problem));
        }
    };
    let tokens = match TokenStore::open(&shared.files.tokens, master.token_key()) {
        Ok(tokens) => tokens,
        Err(e) => {
            eprintln!("kiskadee broker: the token store won't open: {e}");
            log.finish(seq, Status::Error, Some(DETAIL_TOKENS_FAILED));
            return Err(internal());
        }
    };
    let detail = format!("method={}", request.method);
    if !log.finish(seq, Status::Ok, Some(&detail)) {
        return Err(internal());
    }
    Ok((master, tokens))
}

/// `Err` with the answer to give when the unidentified callers' bucket is
/// full; the first refusal of each window is logged as `verb`.
pub(super) fn rate_limited(
    verdict: Result<Verdict, kiskadee_core::dispatch::Error>,
    verb: &str,
    peer: Peer,
    ledger: &mut Ledger,
) -> Result<(), Response> {
    match verdict {
        Ok(Verdict::Allowed) => Ok(()),
        Ok(Verdict::Limited { retry_after_s, log }) => {
            if log {
                Log { ledger, peer }.record(verb, Status::Denied, Some(RATE_LIMITED));
            }
            let mut problem = Problem::new(RATE_LIMITED, "too many requests; wait and retry");
            problem.retry_after_s = Some(retry_after_s);
            Err(Response::denied(problem))
        }
        Err(e) => {
            eprintln!("kiskadee broker: {verb}: {e}");
            Err(internal())
        }
    }
}

/// The Master key `request` carries, if it opens the vault on disk.
fn check(shared: &Shared, request: &Unlock) -> Result<MasterKey, Problem> {
    let vault = match Vault::load(&shared.files.vault) {
        Ok(Some(vault)) => vault,
        Ok(None) => {
            return Err(Problem::new(
                protocol::VAULT_MISSING,
                "kiskadee has no vault yet; run `kiskadee unlock` in a terminal to set one up",
            ));
        }
        Err(e) => {
            eprintln!("kiskadee broker: {e}");
            return Err(Problem::new(protocol::VAULT_UNREADABLE, e.to_string()));
        }
    };
    request
        .key
        .as_deref()
        .and_then(|hex| MasterKey::from_hex(hex))
        .filter(|master| vault.accepts(master))
        .ok_or_else(|| Problem::new(protocol::VAULT_BAD_KEY, "that key doesn't open the vault"))
}

pub(super) fn lock(shared: &Shared, peer: Peer) -> Response {
    let mut slot = shared.engine();
    let Some(mut engine) = slot.take() else {
        return internal();
    };
    let verdict = engine.rate();
    if let Err(response) = rate_limited(verdict, LOCK, peer, engine.ledger_mut()) {
        *slot = Some(engine);
        return response;
    }
    let already = matches!(engine, Engine::Locked(_));
    let mut locked = into_locked(engine);
    shared.locked.store(true, Ordering::SeqCst);
    let logged = Log {
        ledger: locked.ledger_mut(),
        peer,
    }
    .record(LOCK, Status::Ok, already.then_some(DETAIL_ALREADY));
    *slot = Some(Engine::Locked(locked));
    if !logged {
        return internal();
    }
    Response::ok(VaultState {
        locked: true,
        already,
    })
}

pub(super) fn reset(shared: &Shared, peer: Peer) -> Response {
    let mut slot = shared.engine();
    let Some(mut engine) = slot.take() else {
        return internal();
    };
    let verdict = engine.rate();
    if let Err(response) = rate_limited(verdict, RESET, peer, engine.ledger_mut()) {
        *slot = Some(engine);
        return response;
    }
    shared.locked.store(true, Ordering::SeqCst);
    // Locked first, so the token store is closed before it's deleted. An
    // already-Locked engine is kept, and its rate limit with it.
    let mut locked = into_locked(engine);
    let mut log = Log {
        ledger: locked.ledger_mut(),
        peer,
    };
    let response = match log.begin(RESET) {
        Err(_) => internal(),
        Ok(seq) => match wipe(shared) {
            Ok(()) if log.finish(seq, Status::Ok, None) => Response::ok(VaultState {
                locked: true,
                already: false,
            }),
            Ok(()) => internal(),
            Err(e) => {
                eprintln!("kiskadee broker: {RESET}: {e}");
                log.finish(seq, Status::Error, Some(DETAIL_IO_FAILED));
                internal()
            }
        },
    };
    *slot = Some(Engine::Locked(locked));
    response
}

/// The engine, Locked. Dropping an Unlocked one's dispatcher closes the
/// token store, and dropping its credential key wipes it from memory.
fn into_locked(engine: Engine) -> Locked {
    match engine {
        Engine::Locked(locked) => locked,
        open => Locked::new(open.into_ledger()),
    }
}

/// Deletes everything sealed under the Master key: Account secrets, the
/// token store, and the vault itself, last, so an interrupted reset can be
/// run again. The Ledger stays. Holds the vault lock, so a setup or an
/// added method can't write the old vault back.
fn wipe(shared: &Shared) -> io::Result<()> {
    let _vault = FileLock::exclusive(&paths::vault_lock(&shared.files.vault))?;
    shared.files.secrets.wipe()?;
    let tokens = &shared.files.tokens;
    for path in [
        tokens.clone(),
        tokens.with_extension("db-wal"),
        tokens.with_extension("db-shm"),
        shared.files.vault.clone(),
    ] {
        match fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

/// Writes `vault.*` rows for one caller.
pub struct Log<'a> {
    pub ledger: &'a mut Ledger,
    pub peer: Peer,
}

impl Log<'_> {
    pub fn begin(&mut self, verb: &str) -> Result<i64, ledger::Error> {
        self.ledger
            .begin(ledger::Call {
                actor: Actor::Human(ACTOR.into()),
                account: None,
                verb: verb.into(),
                target: None,
                args_digest: ledger::digest(b""),
                peer_pid: self.peer.pid,
            })
            .inspect_err(|e| eprintln!("kiskadee: {verb}: {e}"))
    }

    /// Writes the outcome; `false` if the Ledger refused it.
    pub fn finish(&mut self, seq: i64, status: Status, detail: Option<&str>) -> bool {
        self.ledger
            .outcome(seq, status, detail)
            .inspect_err(|e| eprintln!("kiskadee: outcome: {e}"))
            .is_ok()
    }

    /// A begin and its outcome together; `false` if either wasn't written.
    pub fn record(&mut self, verb: &str, status: Status, detail: Option<&str>) -> bool {
        self.begin(verb)
            .is_ok_and(|seq| self.finish(seq, status, detail))
    }
}
