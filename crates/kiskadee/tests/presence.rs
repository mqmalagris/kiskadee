//! Presence for admin Verbs: `kiskadee token mint | revoke | list` against
//! the real Broker. The Broker answers mint and revoke with a Presence
//! challenge and acts only on an answer made with the just-unwrapped Master
//! key. The passphrase path runs end to end, fed by
//! `KISKADEE_TEST_PASSPHRASE`.
//!
//! Plan Phase 2, "User presence for admin Verbs". Design:
//! `docs/intent/0006-admin-presence.md`.

mod common;

use std::thread;
use std::time::{Duration, Instant};

use kiskadee::broker::client::Client;
use kiskadee::broker::protocol::{
    Approve, Call, Challenge, Mint, Outcome, Request, Revoke, TokenRow,
};
use kiskadee_core::ledger::Status;
use kiskadee_core::vault::{Argon2Params, MasterKey, MethodKind, Vault};

use common::{Home, Logged, calls, completed_calls, connect};

const PASSPHRASE: &str = "correct horse battery";

/// A vault with `PASSPHRASE`, and a Broker unlocked with it.
fn unlocked(home: &Home) -> MasterKey {
    let master = MasterKey::generate().unwrap();
    let kind = MethodKind::new_passphrase(Argon2Params::TEST).unwrap();
    let wrap = kind.passphrase_key(PASSPHRASE).unwrap().unwrap();
    let mut vault = Vault::new(&master);
    vault.add(&master, kind, &wrap).unwrap();
    vault.save(&home.path().join("vault.json")).unwrap();
    home.ping();
    let unlock = home.run(&["unlock"], Some(PASSPHRASE), "");
    assert!(unlock.status.success(), "{}", text(&unlock.stderr));
    master
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// `kiskadee token <args>`, approving with `passphrase`.
fn token(home: &Home, args: &[&str], passphrase: &str) -> std::process::Output {
    let mut all = vec!["token"];
    all.extend_from_slice(args);
    home.run(&all, Some(passphrase), "")
}

/// Mints a `readonly` token through the CLI; its secret.
fn mint(home: &Home) -> String {
    let out = token(home, &["mint", "--profile", "readonly"], PASSPHRASE);
    assert!(out.status.success(), "{}", text(&out.stderr));
    text(&out.stdout).trim().to_string()
}

fn tokens(home: &Home) -> Vec<TokenRow> {
    let out = token(home, &["list"], PASSPHRASE);
    assert!(out.status.success(), "{}", text(&out.stderr));
    serde_json::from_slice(&out.stdout).unwrap()
}

/// An agent's `list` with `secret`.
fn list(home: &Home, secret: &str) -> Outcome {
    connect(&home.endpoint())
        .request(&Request::Call(Call {
            token: secret.into(),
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

/// Sends `request` and expects a Presence challenge back.
fn challenged(client: &mut Client, request: &Request) -> Challenge {
    match client.request(request).unwrap().outcome {
        Outcome::Ok(value) => serde_json::from_value(value).unwrap(),
        other => panic!("expected a challenge, got {other:?}"),
    }
}

fn approve(answer: Option<String>) -> Request {
    Request::Approve(Approve {
        method: "passphrase".into(),
        answer,
    })
}

/// The `verb` rows, waiting up to 5 s for `n` complete ones: a refusal for
/// an abandoned challenge is written after the connection closes, begin
/// first, then outcome.
fn wait_for_calls(home: &Home, verb: &str, n: usize) -> Vec<Logged> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match completed_calls(&home.entries(), verb) {
            Ok(found) if found.len() >= n => return found,
            _ if Instant::now() > deadline => return calls(&home.entries(), verb),
            _ => thread::sleep(Duration::from_millis(20)),
        }
    }
}

/// AC-12a: the user mints a `readonly` token and approves with the right
/// passphrase. The Action text shows the effective scope; the secret is
/// printed once; `token list` shows it; the Ledger logs `token.mint` ok
/// with `presence=passphrase` and the CLI's pid.
#[test]
fn ac_12a_an_approved_mint_prints_the_secret_once_and_is_logged() {
    let home = Home::new();
    unlocked(&home);

    let out = token(&home, &["mint", "--profile", "readonly"], PASSPHRASE);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains(
        "Approve: mint a token for profile `readonly`: list, read, search; Accounts: all; folders: all; 500 reads; expires in 8h"
    ), "{}", text(&out.stderr));
    let secret = text(&out.stdout).trim().to_string();
    assert!(secret.starts_with("ksk_"), "{secret}");

    let listed = tokens(&home);
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].profile, "readonly");
    assert!(!serde_json::to_string(&listed).unwrap().contains(&secret));
    assert!(matches!(list(&home, &secret), Outcome::Ok(_)));

    let mints = calls(&home.entries(), "token.mint");
    assert_eq!(mints.len(), 1);
    assert!(mints[0].0.is_some(), "the CLI's pid is logged");
    assert_eq!(
        (mints[0].1, mints[0].2.as_deref()),
        (Status::Ok, Some("presence=passphrase"))
    );
}

/// AC-12b: the wrong passphrase approves nothing. The CLI says so and
/// fails, no token exists, and the Ledger logs `presence.denied`.
#[test]
fn ac_12b_a_wrong_passphrase_mints_nothing_and_is_logged() {
    let home = Home::new();
    unlocked(&home);

    let out = token(
        &home,
        &["mint", "--profile", "readonly"],
        "wrong horse battery",
    );
    assert!(!out.status.success());
    assert!(
        text(&out.stderr).contains("not approved, nothing was minted"),
        "{}",
        text(&out.stderr)
    );
    assert!(tokens(&home).is_empty());
    let mints = calls(&home.entries(), "token.mint");
    assert_eq!(mints.len(), 1);
    assert_eq!(
        (mints[0].1, mints[0].2.as_deref()),
        (Status::Denied, Some("presence.denied"))
    );
}

/// AC-12c: a same-user process sends `mint` straight over the pipe. It
/// gets only a challenge; a made-up answer is refused, and so is walking
/// away. No token is created; the Ledger has each denial with its pid.
#[test]
fn ac_12c_a_mint_over_the_pipe_without_presence_changes_nothing() {
    let home = Home::new();
    unlocked(&home);
    let mint = Request::Mint(Mint {
        profile: "readonly".into(),
    });

    let mut client = connect(&home.endpoint());
    challenged(&mut client, &mint);
    let forged = client
        .request(&approve(Some("ab".repeat(32))))
        .unwrap()
        .outcome;
    assert_eq!(denied_code(forged), "presence.denied");

    // Asked, then gone without answering.
    let mut walker = connect(&home.endpoint());
    challenged(&mut walker, &mint);
    drop(walker);

    let mints = wait_for_calls(&home, "token.mint", 2);
    let codes: Vec<_> = mints.iter().map(|m| (m.1, m.2.clone())).collect();
    assert_eq!(
        codes,
        [
            (Status::Denied, Some("presence.denied".into())),
            (Status::Denied, Some("presence.timeout".into())),
        ]
    );
    assert!(mints.iter().all(|m| m.0 == Some(std::process::id())));
    assert!(tokens(&home).is_empty());
}

/// AC-13: revoke needs approval too. Approved, the agent's next call gets
/// `token.revoked`; refused, the token keeps working.
#[test]
fn ac_13_revoke_needs_approval_and_a_refused_one_changes_nothing() {
    let home = Home::new();
    unlocked(&home);
    let secret = mint(&home);
    let id = tokens(&home)[0].id.clone();

    let refused = token(&home, &["revoke", &id], "wrong horse battery");
    assert!(!refused.status.success());
    assert!(matches!(list(&home, &secret), Outcome::Ok(_)));

    let out = token(&home, &["revoke", &id], PASSPHRASE);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains(&format!(
            "Approve: revoke token `{id}` (profile `readonly`)"
        )),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(denied_code(list(&home, &secret)), "token.revoked");

    let revokes = calls(&home.entries(), "token.revoke");
    let codes: Vec<_> = revokes.iter().map(|r| (r.1, r.2.clone())).collect();
    assert_eq!(
        codes,
        [
            (Status::Denied, Some("presence.denied".into())),
            (Status::Ok, Some("presence=passphrase".into())),
        ]
    );
}

/// AC-14, second half: every admin request type, sent without presence,
/// changes nothing and is logged as denied.
#[test]
fn ac_14_every_admin_request_without_presence_changes_nothing() {
    let home = Home::new();
    unlocked(&home);
    mint(&home);
    let before = tokens(&home);
    let admin = [
        Request::Mint(Mint {
            profile: "readonly".into(),
        }),
        Request::Revoke(Revoke {
            id: before[0].id.clone(),
        }),
    ];

    for request in &admin {
        assert!(request.is_admin());
        let mut client = connect(&home.endpoint());
        challenged(&mut client, request);
        let refused = client.request(&approve(None)).unwrap().outcome;
        assert_eq!(denied_code(refused), "presence.denied");
    }

    assert_eq!(tokens(&home), before);
    for verb in ["token.mint", "token.revoke"] {
        let denied = calls(&home.entries(), verb)
            .into_iter()
            .filter(|c| c.1 == Status::Denied)
            .count();
        assert_eq!(denied, 1, "{verb}");
    }
}

/// A valid answer to one challenge doesn't approve another.
#[test]
fn an_answer_is_good_for_its_own_challenge_only() {
    let home = Home::new();
    let master = unlocked(&home);
    let mint = Request::Mint(Mint {
        profile: "readonly".into(),
    });
    let mut client = connect(&home.endpoint());
    let first = challenged(&mut client, &mint);
    let answer = master
        .presence_key()
        .answer(&first.nonce, &first.action)
        .unwrap();

    // A second request replaces the first challenge, unanswered.
    let second = challenged(&mut client, &mint);
    assert_ne!(first.nonce, second.nonce);
    let replayed = client.request(&approve(Some(answer))).unwrap().outcome;
    assert_eq!(denied_code(replayed), "presence.denied");
    // And nothing is left to approve after a refusal.
    let again = client.request(&approve(None)).unwrap().outcome;
    assert_eq!(denied_code(again), "request.invalid");
    assert!(tokens(&home).is_empty());
    // The replaced challenge was logged unanswered, the replay as denied.
    let codes: Vec<_> = calls(&home.entries(), "token.mint")
        .into_iter()
        .map(|c| c.2)
        .collect();
    assert_eq!(
        codes,
        [
            Some("presence.timeout".into()),
            Some("presence.denied".into())
        ]
    );
}

/// The valid answer used once can't approve a second time.
#[test]
fn an_approved_answer_cannot_be_used_again() {
    let home = Home::new();
    let master = unlocked(&home);
    let mut client = connect(&home.endpoint());
    let challenge = challenged(
        &mut client,
        &Request::Mint(Mint {
            profile: "readonly".into(),
        }),
    );
    let answer = master
        .presence_key()
        .answer(&challenge.nonce, &challenge.action);
    assert!(matches!(
        client.request(&approve(answer.clone())).unwrap().outcome,
        Outcome::Ok(_)
    ));
    let again = client.request(&approve(answer)).unwrap().outcome;
    assert_eq!(denied_code(again), "request.invalid");
    assert_eq!(tokens(&home).len(), 1);
}

/// A lock that lands while a challenge is open wins: the right answer
/// afterwards changes nothing.
#[test]
fn a_lock_while_a_challenge_is_open_changes_nothing() {
    let home = Home::new();
    let master = unlocked(&home);
    let mut client = connect(&home.endpoint());
    let challenge = challenged(
        &mut client,
        &Request::Mint(Mint {
            profile: "readonly".into(),
        }),
    );
    assert!(home.run(&["lock"], None, "").status.success());

    let answer = master
        .presence_key()
        .answer(&challenge.nonce, &challenge.action);
    let refused = client.request(&approve(answer)).unwrap().outcome;
    assert_eq!(denied_code(refused), "broker.locked");
    let mints = calls(&home.entries(), "token.mint");
    assert_eq!(
        (mints[0].1, mints[0].2.as_deref()),
        (Status::Denied, Some("broker.locked"))
    );
    assert!(home.run(&["unlock"], Some(PASSPHRASE), "").status.success());
    assert!(tokens(&home).is_empty());
}

/// Admin requests share the unidentified callers' rate limit: past it they
/// are refused before any challenge, and the refusal is logged.
#[test]
fn admin_requests_past_the_rate_limit_are_refused_and_logged() {
    let home = Home::new();
    unlocked(&home);
    let mint = Request::Mint(Mint {
        profile: "readonly".into(),
    });
    let mut client = connect(&home.endpoint());
    let limited = (0..100)
        .map(|_| client.request(&mint).unwrap().outcome)
        .find_map(|outcome| match outcome {
            Outcome::Denied(problem) => Some(problem),
            _ => None,
        })
        .expect("the rate limit must refuse some request");
    assert_eq!(limited.code, "rate.limited");
    assert!(limited.retry_after_s.is_some());
    assert!(
        calls(&home.entries(), "token.mint")
            .iter()
            .any(|c| c.2.as_deref() == Some("rate.limited"))
    );
}

/// A challenge not answered in time is logged as `presence.timeout`, and
/// a late answer is told so.
#[test]
fn a_challenge_not_answered_in_time_times_out() {
    let home = Home::new();
    let master = MasterKey::generate().unwrap();
    let kind = MethodKind::new_passphrase(Argon2Params::TEST).unwrap();
    let wrap = kind.passphrase_key(PASSPHRASE).unwrap().unwrap();
    let mut vault = Vault::new(&master);
    vault.add(&master, kind, &wrap).unwrap();
    vault.save(&home.path().join("vault.json")).unwrap();
    let mut broker = home
        .command(&["broker", "--idle-timeout", "600"])
        .env("KISKADEE_TEST_CHALLENGE_TTL_MS", "300")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    home.started.lock().unwrap().push(broker.id());
    connect(&home.endpoint());
    assert!(home.run(&["unlock"], Some(PASSPHRASE), "").status.success());

    let mut client = connect(&home.endpoint());
    let challenge = challenged(
        &mut client,
        &Request::Mint(Mint {
            profile: "readonly".into(),
        }),
    );
    let mints = wait_for_calls(&home, "token.mint", 1);
    assert_eq!(mints[0].2.as_deref(), Some("presence.timeout"));

    let answer = master
        .presence_key()
        .answer(&challenge.nonce, &challenge.action);
    let late = client.request(&approve(answer)).unwrap().outcome;
    assert_eq!(denied_code(late), "presence.timeout");
    assert_eq!(calls(&home.entries(), "token.mint").len(), 1);
    assert!(tokens(&home).is_empty());
    common::kill(broker.id());
    let _ = broker.wait();
}

/// A refused frame ends an open challenge: it's logged, and the right
/// answer afterwards finds nothing to approve.
#[test]
fn a_refused_frame_ends_an_open_challenge() {
    let home = Home::new();
    let master = unlocked(&home);
    let mut client = connect(&home.endpoint());
    let challenge = challenged(
        &mut client,
        &Request::Mint(Mint {
            profile: "readonly".into(),
        }),
    );
    let refused = client
        .request_frame(br#"{"v":1,"op":"mint","profile":"readonly","extra":1}"#)
        .unwrap()
        .outcome;
    assert_eq!(denied_code(refused), "request.invalid");

    let answer = master
        .presence_key()
        .answer(&challenge.nonce, &challenge.action);
    let after = client.request(&approve(answer)).unwrap().outcome;
    assert_eq!(denied_code(after), "request.invalid");
    let mints = calls(&home.entries(), "token.mint");
    assert_eq!(mints[0].2.as_deref(), Some("presence.timeout"));
    assert!(tokens(&home).is_empty());
}

/// A garbage frame closes the connection, and its open challenge is still
/// logged.
#[test]
fn a_garbage_frame_still_logs_the_open_challenge() {
    let home = Home::new();
    unlocked(&home);
    let mut client = connect(&home.endpoint());
    challenged(
        &mut client,
        &Request::Mint(Mint {
            profile: "readonly".into(),
        }),
    );
    assert!(client.request_frame(b"\xff\xfe").is_err());
    let mints = wait_for_calls(&home, "token.mint", 1);
    assert_eq!(mints[0].2.as_deref(), Some("presence.timeout"));
}

/// A scope that changed between the challenge and the answer isn't what
/// the human approved.
#[test]
fn a_profile_changed_after_the_challenge_is_not_approved() {
    let home = Home::new();
    let master = unlocked(&home);
    let mut client = connect(&home.endpoint());
    let challenge = challenged(
        &mut client,
        &Request::Mint(Mint {
            profile: "readonly".into(),
        }),
    );
    std::fs::write(
        home.path().join("profiles.toml"),
        "[readonly]\nverbs = [\"list\", \"read\", \"search\", \"send-request\"]\naccounts = \"*\"\nresources = \"*\"\nread_budget = 500\nmax_ttl = \"8h\"\n",
    )
    .unwrap();
    let answer = master
        .presence_key()
        .answer(&challenge.nonce, &challenge.action);
    let refused = client.request(&approve(answer)).unwrap().outcome;
    assert_eq!(denied_code(refused), "presence.denied");
    assert!(tokens(&home).is_empty());
}

/// A Locked Broker refuses an admin request before any challenge.
#[test]
fn a_locked_broker_refuses_an_admin_request_before_any_challenge() {
    let home = Home::new();
    unlocked(&home);
    assert!(home.run(&["lock"], None, "").status.success());
    let refused = connect(&home.endpoint())
        .request(&Request::Mint(Mint {
            profile: "readonly".into(),
        }))
        .unwrap()
        .outcome;
    assert_eq!(denied_code(refused), "broker.locked");
    let mints = calls(&home.entries(), "token.mint");
    assert_eq!(
        (mints[0].1, mints[0].2.as_deref()),
        (Status::Denied, Some("broker.locked"))
    );
}

/// Revoking an unknown or already revoked token is refused before any
/// challenge: no prompt for a no-op.
#[test]
fn revoking_an_unknown_or_revoked_token_asks_nothing() {
    let home = Home::new();
    unlocked(&home);
    mint(&home);
    let id = tokens(&home)[0].id.clone();
    assert!(token(&home, &["revoke", &id], PASSPHRASE).status.success());

    let mut client = connect(&home.endpoint());
    for (id, code) in [
        ("000000000000", "token.unknown"),
        (id.as_str(), "token.already-revoked"),
    ] {
        let outcome = client
            .request(&Request::Revoke(Revoke { id: id.into() }))
            .unwrap()
            .outcome;
        assert_eq!(denied_code(outcome), code, "{id}");
    }
}

/// Without a terminal, `token mint` refuses before asking the Broker.
#[test]
fn token_mint_without_a_terminal_is_refused() {
    let home = Home::new();
    unlocked(&home);
    let out = home.run(&["token", "mint", "--profile", "readonly"], None, "");
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("needs a terminal"));
    assert!(calls(&home.entries(), "token.mint").is_empty());
}
