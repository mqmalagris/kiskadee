//! Presence for admin Verbs (ADR 0004 point 3, amendment 2026-12-07;
//! intent 0006). The Broker never acts on an admin request straight away:
//! it answers with a Presence challenge, a fresh nonce plus the Action
//! text it wrote itself, and acts only when the same connection sends back
//! an `approve` holding the HMAC of both under the PresenceKey. Only
//! someone who just unwrapped the Master key, by passphrase or Windows
//! Hello, can compute it.
//!
//! Limit, stated plainly: this proves the vault was just unwrapped, not
//! that a person read the Action text. The text appears in a terminal, and
//! on Windows the Hello prompt that unwraps the key doesn't show it. A
//! Hello prompt the Broker raises itself is a later security pass.
//!
//! Every refusal writes a begin/outcome pair with the caller's pid, and so
//! does every challenge left unanswered; an approved action is logged by
//! the token store with `presence=<method>`.

use std::time::{Duration, Instant};

use kiskadee_core::ledger::{Actor, Status};
use kiskadee_core::profiles::{Profiles, Selector};
use kiskadee_core::tokens::{
    ALREADY_REVOKED, Caller, Denial, MINT_VERB, MintRequest, REVOKE_VERB, Resolved, TokenStore,
};
use kiskadee_core::vault;
use kiskadee_platform::ipc::peer::Peer;

use super::protocol::{
    self, Approve, BROKER_LOCKED, Challenge, MintedToken, PRESENCE_DENIED, PRESENCE_TIMEOUT,
    Problem, Request, Response, RevokedToken, TokenRow,
};
use super::vault::{ACTOR, Log, rate_limited};
use super::{Engine, Shared, internal};

/// How long a challenge waits for its answer, unless the Broker is told
/// otherwise (tests shorten it).
pub const DEFAULT_CHALLENGE_TTL: Duration = Duration::from_secs(60);

/// The verb a rate-limited `token list` is logged under.
const LIST_VERB: &str = "token.list";

/// What an admin request asks for.
pub(super) enum Action {
    Mint(MintRequest),
    Revoke(String),
}

impl Action {
    /// The admin action `request` asks for, or `None` for a request that
    /// isn't one. No wildcard: a new request type doesn't compile until
    /// it's placed here too, and one classified admin by
    /// [`Request::is_admin`] but missing here is refused, never run.
    pub(super) fn from_request(request: &Request) -> Option<Action> {
        match request {
            Request::Mint(mint) => Some(Action::Mint(MintRequest::new(&mint.profile))),
            Request::Revoke(revoke) => Some(Action::Revoke(revoke.id.clone())),
            Request::Ping {}
            | Request::Call(_)
            | Request::Unlock(_)
            | Request::Lock {}
            | Request::Reset {}
            | Request::Approve(_)
            | Request::Tokens {} => None,
        }
    }

    fn verb(&self) -> &'static str {
        match self {
            Action::Mint(_) => MINT_VERB,
            Action::Revoke(_) => REVOKE_VERB,
        }
    }
}

/// What the human is asked to approve: the Action text and, for a mint,
/// the exact grant it describes. Compared whole at approve, so a change
/// the text can't show still counts as a change.
#[derive(PartialEq, Eq)]
struct Described {
    text: String,
    grant: Option<Resolved>,
}

/// A challenge sent on a connection.
pub(super) enum Open {
    /// Waiting for its `approve`.
    Waiting(Box<Pending>),
    /// Its time ran out and that was logged; an `approve` now gets
    /// `presence.timeout`, not "nothing to approve".
    TimedOut,
}

impl Open {
    /// When the connection should stop waiting for an answer.
    pub(super) fn deadline(&self) -> Option<Instant> {
        match self {
            Open::Waiting(pending) => Some(pending.deadline),
            Open::TimedOut => None,
        }
    }
}

pub(super) struct Pending {
    action: Action,
    described: Described,
    nonce: [u8; vault::PRESENCE_NONCE_LEN],
    deadline: Instant,
}

/// Checks an admin request and answers with a challenge, or refuses it.
pub(super) fn challenge(shared: &Shared, peer: Peer, action: Action) -> (Response, Option<Open>) {
    let mut slot = shared.engine();
    let Some(engine) = slot.as_mut() else {
        return (internal(), None);
    };
    let verb = action.verb();
    if let Err(response) = rate_limited(engine.rate(), verb, peer, engine.ledger_mut()) {
        return (response, None);
    }
    let described = match profiles_for(shared, &action)
        .and_then(|profiles| describe(engine, &action, profiles.as_ref()))
    {
        Ok(described) => described,
        Err(problem) => return (refuse(engine, peer, verb, problem), None),
    };
    let nonce = match vault::presence_nonce() {
        Ok(nonce) => nonce,
        Err(e) => {
            eprintln!("kiskadee broker: {verb}: {e}");
            return (internal(), None);
        }
    };
    let response = Response::ok(Challenge {
        nonce: vault::hex(&nonce),
        action: described.text.clone(),
    });
    let pending = Pending {
        action,
        described,
        nonce,
        deadline: Instant::now() + shared.challenge_ttl,
    };
    (response, Some(Open::Waiting(Box::new(pending))))
}

/// Applies the connection's open challenge if `approve` answers it.
pub(super) fn approve(
    shared: &Shared,
    peer: Peer,
    open: Option<Open>,
    approve: &Approve,
) -> Response {
    let pending = match open {
        Some(Open::Waiting(pending)) => pending,
        // Logged when it timed out.
        Some(Open::TimedOut) => return Response::denied(timed_out(shared)),
        None => {
            return Response::denied(Problem::new(
                protocol::REQUEST_INVALID,
                "nothing to approve on this connection; send the admin request first",
            ));
        }
    };
    let mut slot = shared.engine();
    let Some(engine) = slot.as_mut() else {
        return internal();
    };
    let verb = pending.action.verb();
    match verify(shared, engine, &pending, approve) {
        Ok(profiles) => {
            let caller = Caller::approved(Actor::Human(ACTOR.into()), peer.pid, &approve.method);
            apply(engine, &caller, &pending.action, profiles.as_ref())
        }
        Err(problem) => refuse(engine, peer, verb, problem),
    }
}

/// Whether `approve` answers `pending`, still in time and for what the
/// human was shown. Hands back the Profiles the check used, so the mint
/// grants from the same ones.
fn verify(
    shared: &Shared,
    engine: &mut Engine,
    pending: &Pending,
    approve: &Approve,
) -> Result<Option<Profiles>, Problem> {
    if Instant::now() > pending.deadline {
        return Err(timed_out(shared));
    }
    if !vault::METHODS.contains(&approve.method.as_str()) {
        return Err(Problem::new(
            PRESENCE_DENIED,
            format!("unknown unlock method {:?}", approve.method),
        ));
    }
    // Read once: the check below and the mint use these same Profiles, so
    // a profiles.toml rewritten in between can't widen the grant.
    let profiles = profiles_for(shared, &pending.action)?;
    if describe(engine, &pending.action, profiles.as_ref())? != pending.described {
        return Err(Problem::new(
            PRESENCE_DENIED,
            "what this grants changed since you were asked; run it again",
        ));
    }
    let Engine::Open { presence, .. } = engine else {
        return Err(locked());
    };
    let answered = approve
        .answer
        .as_deref()
        .is_some_and(|answer| presence.verify(&pending.nonce, &pending.described.text, answer));
    if !answered {
        return Err(Problem::new(
            PRESENCE_DENIED,
            "not approved; nothing changed",
        ));
    }
    Ok(profiles)
}

/// Runs an approved action. The token store logs it, refusals included.
fn apply(
    engine: &mut Engine,
    caller: &Caller,
    action: &Action,
    profiles: Option<&Profiles>,
) -> Response {
    let Engine::Open { dispatcher, .. } = engine else {
        return Response::denied(locked());
    };
    let (tokens, ledger) = dispatcher.stores();
    match (action, profiles) {
        (Action::Mint(request), Some(profiles)) => {
            match tokens.mint_for(ledger, caller, profiles, request) {
                Ok(minted) => Response::ok(MintedToken {
                    id: minted.id,
                    secret: zeroize::Zeroizing::new(minted.secret.expose().to_string()),
                    expires_ms: minted.expires_ms,
                }),
                Err(e) => Response::denied(store_problem(&e)),
            }
        }
        (Action::Revoke(id), _) => match tokens.revoke_for(ledger, caller, id) {
            Ok(_) => Response::ok(RevokedToken { id: id.clone() }),
            Err(e) => Response::denied(store_problem(&e)),
        },
        (Action::Mint(_), None) => {
            eprintln!("kiskadee broker: a mint reached apply without its Profiles");
            internal()
        }
    }
}

/// Ends a connection's open challenge unanswered: the connection closed,
/// timed out, sent something else or broke. Logged as `presence.timeout`;
/// one that already timed out was logged then.
pub(super) fn abandon(shared: &Shared, peer: Peer, open: Option<Open>) {
    let Some(Open::Waiting(pending)) = open else {
        return;
    };
    let mut slot = shared.engine();
    if let Some(engine) = slot.as_mut() {
        refuse(engine, peer, pending.action.verb(), timed_out(shared));
    }
}

/// Every token's metadata. No presence: any same-user process can already
/// read the same from `tokens.db`, whose rows are sealed, not encrypted.
pub(super) fn tokens(shared: &Shared, peer: Peer) -> Response {
    let mut slot = shared.engine();
    let Some(engine) = slot.as_mut() else {
        return internal();
    };
    if let Err(response) = rate_limited(engine.rate(), LIST_VERB, peer, engine.ledger_mut()) {
        return response;
    }
    let Engine::Open { dispatcher, .. } = engine else {
        return Response::denied(locked());
    };
    match dispatcher.stores().0.list() {
        Ok(tokens) => Response::ok(
            tokens
                .into_iter()
                .map(|t| TokenRow {
                    id: t.id,
                    profile: t.profile,
                    scope: t.scope,
                    created_ms: t.created_ms,
                    expires_ms: t.expires_ms,
                    revoked_ms: t.revoked_ms,
                    reads_used: t.reads_used,
                })
                .collect::<Vec<_>>(),
        ),
        Err(e) => {
            eprintln!("kiskadee broker: token list: {e}");
            internal()
        }
    }
}

/// The Profiles a mint needs, read from disk; none for other actions.
fn profiles_for(shared: &Shared, action: &Action) -> Result<Option<Profiles>, Problem> {
    match action {
        Action::Mint(_) => Profiles::load(&shared.files.profiles)
            .map(Some)
            .map_err(|e| Problem::new(protocol::REQUEST_INVALID, format!("{e}"))),
        Action::Revoke(_) => Ok(None),
    }
}

/// What `action` would do, or why it's refused before any challenge.
fn describe(
    engine: &mut Engine,
    action: &Action,
    profiles: Option<&Profiles>,
) -> Result<Described, Problem> {
    let Engine::Open { dispatcher, .. } = engine else {
        return Err(locked());
    };
    match (action, profiles) {
        (Action::Mint(request), Some(profiles)) => {
            let grant = Resolved::of(profiles, request).map_err(|e| store_problem(&e))?;
            Ok(Described {
                text: mint_text(&grant),
                grant: Some(grant),
            })
        }
        (Action::Revoke(id), _) => Ok(Described {
            text: revoke_text(dispatcher.stores().0, id)?,
            grant: None,
        }),
        (Action::Mint(_), None) => Err(Problem::new(
            protocol::INTERNAL,
            "the call failed inside kiskadee",
        )),
    }
}

/// The revoke's Action text, or why there's nothing to revoke: no prompt
/// for a no-op.
fn revoke_text(tokens: &TokenStore, id: &str) -> Result<String, Problem> {
    let token = tokens
        .get(id)
        .map_err(|e| store_problem(&e))?
        .ok_or_else(|| {
            Problem::new(
                Denial::UnknownToken.code(),
                format!("no token with id {id:?}"),
            )
        })?;
    if token.scope.is_none() {
        return Err(Problem::new(
            Denial::Tampered.code(),
            format!("token {id:?} was changed outside kiskadee"),
        ));
    }
    if token.revoked_ms.is_some() {
        return Err(Problem::new(
            ALREADY_REVOKED,
            format!("token {id:?} is already revoked"),
        ));
    }
    Ok(format!("revoke token `{id}` (profile `{}`)", token.profile))
}

/// "mint a token for profile `readonly`: list, read, search; Accounts: all;
/// folders: all; 500 reads; expires in 8h"
fn mint_text(grant: &Resolved) -> String {
    let scope = &grant.scope;
    let verbs: Vec<String> = scope.verbs.iter().map(ToString::to_string).collect();
    format!(
        "mint a token for profile `{}`: {}; Accounts: {}; folders: {}; {} reads; expires in {}",
        grant.profile,
        verbs.join(", "),
        selector(&scope.accounts),
        selector(&scope.resources),
        scope.read_budget,
        lifetime(grant.ttl_ms),
    )
}

fn selector(selector: &Selector) -> String {
    match selector {
        Selector::All => "all".into(),
        Selector::Only(names) => names
            .iter()
            .map(|name| format!("{name:?}"))
            .collect::<Vec<_>>()
            .join(", "),
    }
}

/// A token lifetime in the largest whole unit that fits it exactly.
fn lifetime(ttl_ms: i64) -> String {
    const SECOND_MS: i64 = 1000;
    const MINUTE_MS: i64 = 60 * SECOND_MS;
    const HOUR_MS: i64 = 60 * MINUTE_MS;
    const DAY_MS: i64 = 24 * HOUR_MS;
    for (unit_ms, suffix) in [
        (DAY_MS, "d"),
        (HOUR_MS, "h"),
        (MINUTE_MS, "m"),
        (SECOND_MS, "s"),
    ] {
        if ttl_ms % unit_ms == 0 {
            return format!("{}{suffix}", ttl_ms / unit_ms);
        }
    }
    format!("{ttl_ms}ms")
}

fn store_problem(e: &kiskadee_core::tokens::Error) -> Problem {
    let (status, code) = e.outcome();
    if status == Status::Error {
        eprintln!("kiskadee broker: {e}");
        return Problem::new(protocol::INTERNAL, "the call failed inside kiskadee");
    }
    Problem::new(code, e.to_string())
}

fn locked() -> Problem {
    Problem::new(
        BROKER_LOCKED,
        "kiskadee is locked; run `kiskadee unlock` first",
    )
}

fn timed_out(shared: &Shared) -> Problem {
    Problem::new(
        PRESENCE_TIMEOUT,
        format!(
            "not approved within {}s; nothing changed",
            shared.challenge_ttl.as_secs()
        ),
    )
}

/// Logs `verb` as denied with `problem`'s code and answers with it.
fn refuse(engine: &mut Engine, peer: Peer, verb: &str, problem: Problem) -> Response {
    let logged = Log {
        ledger: engine.ledger_mut(),
        peer,
    }
    .record(verb, Status::Denied, Some(&problem.code));
    if !logged {
        return internal();
    }
    Response::denied(problem)
}
