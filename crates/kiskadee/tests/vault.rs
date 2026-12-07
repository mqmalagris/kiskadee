//! Unlocking kiskadee: `kiskadee unlock`, `lock` and `vault reset` against
//! the real Broker. The passphrase method runs end to end; the suite feeds
//! it through `KISKADEE_TEST_PASSPHRASE`, which only debug builds read.
//!
//! Plan Phase 2, "Credential encryption + unlock". Design:
//! `docs/intent/0005-credential-unlock.md`.

mod common;

use std::thread;
use std::time::Duration;

use kiskadee::broker::protocol::{Call, Outcome, Request, Unlock};
use kiskadee_core::ledger::{Actor, Ledger, Status};
use kiskadee_core::profiles::Profiles;
use kiskadee_core::tokens::{MintRequest, TokenStore};
use kiskadee_core::vault::{Argon2Params, MasterKey, MethodKind, Vault};
use kiskadee_platform::keychain::SecretStore;

use common::{Home, calls, connect, verbs, wait};

const PASSPHRASE: &str = "correct horse battery";

/// A vault on disk with `PASSPHRASE` as its one method.
fn set_up(home: &Home) -> MasterKey {
    let master = MasterKey::generate().unwrap();
    let kind = MethodKind::new_passphrase(Argon2Params::TEST).unwrap();
    let wrap = kind.passphrase_key(PASSPHRASE).unwrap().unwrap();
    let mut vault = Vault::new(&master);
    vault.add(&master, kind, &wrap).unwrap();
    vault.save(&home.path().join("vault.json")).unwrap();
    master
}

/// A `readonly` token sealed under `master`'s TokenKey.
fn mint(home: &Home, master: &MasterKey) -> String {
    let mut tokens = TokenStore::open(&home.path().join("tokens.db"), master.token_key()).unwrap();
    let mut ledger = Ledger::open(&home.path().join("ledger.db")).unwrap();
    tokens
        .mint(
            &mut ledger,
            Actor::Human("test".into()),
            &Profiles::built_in(),
            &MintRequest::new("readonly"),
        )
        .unwrap()
        .secret
        .expose()
        .to_string()
}

/// An agent's `list`, as the Broker answers it.
fn list(home: &Home, token: &str) -> Outcome {
    connect(&home.endpoint())
        .request(&Request::Call(Call {
            token: token.into(),
            verb: "list".into(),
            ..Call::default()
        }))
        .unwrap()
        .outcome
}

fn denied_code(outcome: Outcome) -> String {
    match outcome {
        Outcome::Denied(problem) => problem.code,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The Ledger's calls, without the test's own mint.
fn logged(home: &Home) -> Vec<String> {
    verbs(&home.entries())
        .into_iter()
        .filter(|verb| verb != "token.mint")
        .collect()
}

/// AC-7a: a Locked Broker refuses the agent's `list`; the user unlocks
/// with the right passphrase; `ping` reports Unlocked and the agent's next
/// `list` is admitted. The Ledger has the denial, the unlock, then the
/// admitted call.
#[test]
fn ac_7a_the_right_passphrase_unlocks_and_the_agents_next_call_is_admitted() {
    let home = Home::new();
    let master = set_up(&home);
    let token = mint(&home, &master);
    assert!(home.ping().locked);
    assert_eq!(denied_code(list(&home, &token)), "broker.locked");

    let unlock = home.run(&["unlock"], Some(PASSPHRASE), "");
    assert!(unlock.status.success(), "{}", text(&unlock.stderr));
    assert!(text(&unlock.stdout).contains("unlocked"));

    assert!(!home.ping().locked);
    assert!(matches!(list(&home, &token), Outcome::Ok(_)));
    assert_eq!(logged(&home), ["list", "vault.unlock", "list"]);
    let entries = home.entries();
    assert_eq!(calls(&entries, "list")[0].1, Status::Denied);
    assert_eq!(calls(&entries, "list")[1].1, Status::Ok);
    let unlock = &calls(&entries, "vault.unlock")[0];
    assert_eq!(
        (unlock.1, unlock.2.as_deref()),
        (Status::Ok, Some("method=passphrase"))
    );
}

/// AC-7b: the wrong passphrase leaves the Broker Locked; `unlock` says so
/// and fails, and the attempt is logged as `vault.bad_key`.
#[test]
fn ac_7b_a_wrong_passphrase_leaves_the_broker_locked_and_is_logged() {
    let home = Home::new();
    let master = set_up(&home);
    let token = mint(&home, &master);
    home.ping();

    let unlock = home.run(&["unlock"], Some("wrong horse battery"), "");
    assert!(!unlock.status.success());
    assert!(text(&unlock.stderr).contains("wrong passphrase"));

    assert!(home.ping().locked);
    assert_eq!(denied_code(list(&home, &token)), "broker.locked");
    let unlocks = calls(&home.entries(), "vault.unlock");
    assert_eq!(unlocks.len(), 1);
    assert_eq!(
        (unlocks[0].1, unlocks[0].2.as_deref()),
        (Status::Denied, Some("vault.bad_key"))
    );
}

/// AC-7c: a same-user process sends a made-up key straight over the pipe.
/// It's refused, the Broker stays Locked, and the attempt is logged with
/// that process's pid; a valid token still gets `broker.locked`.
#[test]
fn ac_7c_a_forged_key_over_the_pipe_is_refused_and_logged_with_its_pid() {
    let home = Home::new();
    let master = set_up(&home);
    let token = mint(&home, &master);
    home.ping();

    let forged = MasterKey::generate().unwrap().to_hex();
    let response = connect(&home.endpoint())
        .request(&Request::Unlock(Unlock {
            method: "passphrase".into(),
            key: Some(forged),
        }))
        .unwrap();
    assert_eq!(denied_code(response.outcome), "vault.bad_key");

    assert!(home.ping().locked);
    let unlocks = calls(&home.entries(), "vault.unlock");
    assert_eq!(
        unlocks,
        [(
            Some(std::process::id()),
            Status::Denied,
            Some("vault.bad_key".into())
        )]
    );
    assert_eq!(denied_code(list(&home, &token)), "broker.locked");
}

/// AC-9: an Unlocked Broker outlives its idle timeout; `kiskadee lock`
/// relocks it, and then the idle timeout ends it.
#[test]
fn ac_9_an_unlock_lasts_until_lock_and_then_the_idle_exit_returns() {
    let home = Home::new();
    let master = set_up(&home);
    let token = mint(&home, &master);
    let mut broker = home.broker(1);
    connect(&home.endpoint());
    let unlock = home.run(&["unlock"], Some(PASSPHRASE), "");
    assert!(unlock.status.success(), "{}", text(&unlock.stderr));

    thread::sleep(Duration::from_secs(3));
    assert!(
        broker.try_wait().unwrap().is_none(),
        "an Unlocked Broker stays up"
    );
    assert!(!home.ping().locked);
    assert!(matches!(list(&home, &token), Outcome::Ok(_)));

    let lock = home.run(&["lock"], None, "");
    assert!(lock.status.success(), "{}", text(&lock.stderr));
    assert!(text(&lock.stdout).contains("locked"));
    assert!(home.ping().locked);
    assert_eq!(denied_code(list(&home, &token)), "broker.locked");
    let exit = wait(&mut broker, Duration::from_secs(10)).expect("a Locked Broker idles out");
    assert!(exit.success());
    let locks = calls(&home.entries(), "vault.lock");
    assert_eq!((locks.len(), locks[0].1), (1, Status::Ok));
}

/// AC-10: `vault reset`, confirmed by typing `reset`, deletes the vault,
/// the Account secrets and the tokens, keeps a Ledger that still verifies,
/// and the next `unlock` sets up a new vault. Anything else typed changes
/// nothing.
#[test]
fn ac_10_reset_wipes_secrets_and_tokens_and_keeps_the_ledger() {
    let home = Home::new();
    let master = set_up(&home);
    let token = mint(&home, &master);
    // macOS ties a keychain item to the binary that created it, so the
    // Broker (another binary) can't delete one this test process made.
    // There the test seeds the file store, which then sticks for the
    // Broker too; elsewhere it goes through the keychain.
    #[cfg(target_os = "macos")]
    let store = SecretStore::files(home.path());
    #[cfg(not(target_os = "macos"))]
    let store = SecretStore::open(home.path()).unwrap();
    let sealed = master
        .credential_key()
        .seal("work", b"app-password-123")
        .unwrap();
    store.put("work", &sealed).unwrap();
    home.ping();
    assert!(home.run(&["unlock"], Some(PASSPHRASE), "").status.success());

    // Counter-example: not confirmed, nothing changes.
    let declined = home.run(&["vault", "reset"], Some(PASSPHRASE), "nope\n");
    assert!(!declined.status.success());
    assert!(text(&declined.stdout).contains("Nothing changed"));
    assert!(home.path().join("vault.json").exists());
    assert!(store.get("work").unwrap().is_some());
    assert!(matches!(list(&home, &token), Outcome::Ok(_)));

    let reset = home.run(&["vault", "reset"], Some(PASSPHRASE), "reset\n");
    assert!(reset.status.success(), "{}", text(&reset.stderr));
    assert!(!home.path().join("vault.json").exists());
    assert!(!home.path().join("tokens.db").exists());
    assert_eq!(store.get("work").unwrap(), None);
    assert!(home.ping().locked);
    let resets = calls(&home.entries(), "vault.reset");
    assert_eq!((resets.len(), resets[0].1), (1, Status::Ok));
    let ledger = Ledger::open_read_only(&home.path().join("ledger.db")).unwrap();
    assert!(ledger.verify().unwrap().is_intact());

    // The next unlock sets up a new vault, and the old token is gone.
    let again = home.run(&["unlock"], Some(PASSPHRASE), "");
    assert!(again.status.success(), "{}", text(&again.stderr));
    assert!(text(&again.stdout).contains("Setting up"));
    assert!(denied_code(list(&home, &token)).starts_with("token."));
}

/// AC-11: `unlock` with no terminal, as from an agent's shell, refuses
/// before prompting or reaching the Broker.
#[test]
fn ac_11_unlock_without_a_terminal_is_refused_before_anything_happens() {
    let home = Home::new();
    set_up(&home);
    let unlock = home.run(&["unlock"], None, "correct horse battery\n");
    assert!(!unlock.status.success());
    assert!(text(&unlock.stderr).contains("needs a terminal"));
    assert!(home.broker_lock_is_free(), "no Broker was started");
    assert!(
        !home.path().join("ledger.db").exists(),
        "nothing was logged"
    );
}

#[test]
fn the_first_unlock_sets_up_the_vault_and_logs_setup_then_unlock() {
    let home = Home::new();
    let unlock = home.run(&["unlock"], Some(PASSPHRASE), "");
    assert!(unlock.status.success(), "{}", text(&unlock.stderr));
    assert!(text(&unlock.stdout).contains("Setting up"));
    let vault = Vault::load(&home.path().join("vault.json"))
        .unwrap()
        .unwrap();
    assert!(vault.method("passphrase").is_some());
    assert!(!home.ping().locked);
    assert_eq!(logged(&home), ["vault.setup", "vault.unlock"]);
    let entries = home.entries();
    assert_eq!(calls(&entries, "vault.setup")[0].1, Status::Ok);
    assert_eq!(calls(&entries, "vault.unlock")[0].1, Status::Ok);

    // Already Unlocked: says so, sends nothing.
    let again = home.run(&["unlock"], Some(PASSPHRASE), "");
    assert!(again.status.success());
    assert!(text(&again.stdout).contains("already unlocked"));
    assert_eq!(calls(&home.entries(), "vault.unlock").len(), 1);
}

#[test]
fn unlock_before_any_vault_exists_is_refused_by_the_broker_as_missing() {
    let home = Home::new();
    home.ping();
    let response = connect(&home.endpoint())
        .request(&Request::Unlock(Unlock {
            method: "passphrase".into(),
            key: Some(MasterKey::generate().unwrap().to_hex()),
        }))
        .unwrap();
    assert_eq!(denied_code(response.outcome), "vault.missing");
    assert!(home.ping().locked);
}

#[test]
fn an_unknown_unlock_method_is_refused_unlogged() {
    let home = Home::new();
    set_up(&home);
    home.ping();
    let response = connect(&home.endpoint())
        .request(&Request::Unlock(Unlock {
            method: "launch codes".into(),
            key: None,
        }))
        .unwrap();
    assert_eq!(denied_code(response.outcome), "request.invalid");
    assert!(calls(&home.entries(), "vault.unlock").is_empty());
}

#[test]
fn lock_with_no_broker_running_says_kiskadee_is_locked() {
    let home = Home::new();
    let lock = home.run(&["lock"], None, "");
    assert!(lock.status.success());
    assert!(text(&lock.stdout).contains("no Broker running"));
    assert!(home.broker_lock_is_free());
}

#[test]
fn reset_without_a_terminal_is_refused() {
    let home = Home::new();
    set_up(&home);
    let reset = home.run(&["vault", "reset"], None, "reset\n");
    assert!(!reset.status.success());
    assert!(text(&reset.stderr).contains("needs a terminal"));
    assert!(home.path().join("vault.json").exists());
}

/// Sends `request` on a fresh connection and returns the refusal code, or
/// `None` if it went through.
fn raw(home: &Home, request: &Request) -> Option<String> {
    match connect(&home.endpoint()).request(request).unwrap().outcome {
        Outcome::Ok(_) => None,
        Outcome::Denied(problem) | Outcome::Error(problem) => Some(problem.code),
    }
}

fn forged_unlock() -> Request {
    Request::Unlock(Unlock {
        method: "passphrase".into(),
        key: Some(MasterKey::generate().unwrap().to_hex()),
    })
}

/// The unidentified callers' rate limit: 60 requests a minute.
const RATE_LIMIT: usize = 60;

#[test]
fn unlock_attempts_past_the_rate_limit_are_refused_and_logged_once() {
    let home = Home::new();
    set_up(&home);
    home.ping();
    for _ in 0..RATE_LIMIT {
        assert_eq!(
            raw(&home, &forged_unlock()).as_deref(),
            Some("vault.bad_key")
        );
    }
    let response = connect(&home.endpoint()).request(&forged_unlock()).unwrap();
    let Outcome::Denied(problem) = response.outcome else {
        panic!("expected a refusal")
    };
    assert_eq!(problem.code, "rate.limited");
    assert!(problem.retry_after_s.is_some_and(|s| s >= 1));
    assert_eq!(
        raw(&home, &forged_unlock()).as_deref(),
        Some("rate.limited")
    );

    let unlocks = calls(&home.entries(), "vault.unlock");
    let limited = unlocks
        .iter()
        .filter(|call| call.2.as_deref() == Some("rate.limited"))
        .count();
    assert_eq!((unlocks.len(), limited), (RATE_LIMIT + 1, 1));
}

/// Plan Edge Cases, `won't`: any same-user process can send `lock` and
/// `reset` straight over the pipe, skipping the CLI's terminal check and
/// typed confirmation. Each is logged with its pid, and a flood is cut off
/// by the shared rate limit.
#[test]
fn lock_and_reset_over_the_pipe_go_through_logged_and_rate_limited() {
    let home = Home::new();
    let master = set_up(&home);
    mint(&home, &master);
    home.ping();

    assert_eq!(raw(&home, &Request::Reset {}), None);
    assert!(!home.path().join("vault.json").exists());
    let resets = calls(&home.entries(), "vault.reset");
    assert_eq!(resets, [(Some(std::process::id()), Status::Ok, None)]);

    for _ in 1..RATE_LIMIT {
        assert_eq!(raw(&home, &Request::Lock {}), None);
    }
    assert_eq!(
        raw(&home, &Request::Lock {}).as_deref(),
        Some("rate.limited")
    );
    assert_eq!(
        raw(&home, &Request::Reset {}).as_deref(),
        Some("rate.limited")
    );
}

#[test]
fn unlock_with_an_unreadable_vault_fails_points_at_reset_and_changes_nothing() {
    let home = Home::new();
    let path = home.path().join("vault.json");
    std::fs::write(&path, b"{\"v\":1,\"methods\":[").unwrap();
    let unlock = home.run(&["unlock"], Some(PASSPHRASE), "");
    assert!(!unlock.status.success());
    assert!(
        text(&unlock.stderr).contains("vault reset"),
        "{}",
        text(&unlock.stderr)
    );
    assert!(!text(&unlock.stdout).contains("Setting up"));
    assert_eq!(std::fs::read(&path).unwrap(), b"{\"v\":1,\"methods\":[");
    assert!(home.ping().locked);
}

#[test]
fn setup_warns_that_secrets_from_an_earlier_vault_wont_open() {
    let home = Home::new();
    SecretStore::open(home.path())
        .unwrap()
        .put("work", b"sealed under a vault that's gone")
        .unwrap();
    let unlock = home.run(&["unlock"], Some(PASSPHRASE), "");
    assert!(unlock.status.success(), "{}", text(&unlock.stderr));
    assert!(text(&unlock.stdout).contains("earlier vault"));
    SecretStore::open(home.path()).unwrap().wipe().unwrap();
}

#[test]
fn a_new_passphrase_shorter_than_twelve_characters_is_refused_at_setup() {
    let home = Home::new();
    let unlock = home.run(&["unlock"], Some("eleven char"), "");
    assert!(!unlock.status.success());
    assert!(
        text(&unlock.stderr).contains("at least 12"),
        "{}",
        text(&unlock.stderr)
    );
    assert!(!home.path().join("vault.json").exists());
}

#[test]
fn add_passphrase_rewrites_the_vault_logs_it_and_the_vault_still_unlocks() {
    let home = Home::new();
    set_up(&home);
    let added = home.run(&["vault", "add-passphrase"], Some(PASSPHRASE), "");
    assert!(added.status.success(), "{}", text(&added.stderr));
    let adds = calls(&home.entries(), "vault.add_method");
    assert_eq!(adds.len(), 1);
    assert_eq!(
        (adds[0].1, adds[0].2.as_deref()),
        (Status::Ok, Some("method=passphrase"))
    );
    let unlock = home.run(&["unlock"], Some(PASSPHRASE), "");
    assert!(unlock.status.success(), "{}", text(&unlock.stderr));
    assert!(!home.ping().locked);
}

#[test]
fn add_passphrase_needs_the_current_one_a_vault_and_a_terminal() {
    let home = Home::new();
    let none = home.run(&["vault", "add-passphrase"], Some(PASSPHRASE), "");
    assert!(!none.status.success());
    assert!(text(&none.stderr).contains("no vault"));

    set_up(&home);
    let before = std::fs::read(home.path().join("vault.json")).unwrap();
    let wrong = home.run(
        &["vault", "add-passphrase"],
        Some("wrong horse battery"),
        "",
    );
    assert!(!wrong.status.success());
    assert!(text(&wrong.stderr).contains("wrong passphrase"));
    let no_terminal = home.run(&["vault", "add-passphrase"], None, "");
    assert!(!no_terminal.status.success());
    assert!(text(&no_terminal.stderr).contains("needs a terminal"));
    assert_eq!(
        std::fs::read(home.path().join("vault.json")).unwrap(),
        before
    );
    assert!(calls(&home.entries_or_empty(), "vault.add_method").is_empty());
}

/// Two first runs at once: one sets up the vault, the other either finds it
/// set up or is told to run unlock again. Never two vaults.
#[test]
fn two_first_unlocks_at_once_set_up_one_vault() {
    let home = std::sync::Arc::new(Home::new());
    let runs: Vec<_> = (0..2)
        .map(|_| {
            let home = std::sync::Arc::clone(&home);
            thread::spawn(move || home.run(&["unlock"], Some(PASSPHRASE), ""))
        })
        .collect();
    for run in runs {
        run.join().unwrap();
    }
    assert_eq!(calls(&home.entries(), "vault.setup").len(), 1);
    assert!(!home.ping().locked);
    let lock = home.run(&["lock"], None, "");
    assert!(lock.status.success());
    let again = home.run(&["unlock"], Some(PASSPHRASE), "");
    assert!(again.status.success(), "{}", text(&again.stderr));
}
