//! What goes inside a frame: one JSON object per request and per response,
//! each carrying the protocol version `v`.
//!
//! ```text
//! {"v":1,"op":"ping"}
//! {"v":1,"op":"call","token":"…","verb":"list","account":"work",…}
//!
//! {"v":1,"ok":{…}}
//! {"v":1,"denied":{"code":"broker.locked","message":"…"}}
//! {"v":1,"error":{"code":"internal","message":"…"}}
//! ```

use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

pub const VERSION: u64 = 1;

/// Reply codes the transport itself gives.
pub const PROTOCOL_VERSION: &str = "protocol.version";
pub const REQUEST_INVALID: &str = "request.invalid";

/// Error codes for a call that failed inside kiskadee; the detail stays in
/// the Broker's log.
pub const BACKEND: &str = "backend";
pub const INTERNAL: &str = "internal";

/// Vault refusals (ADR 0004 point 4).
pub const VAULT_BAD_KEY: &str = "vault.bad_key";
pub const VAULT_MISSING: &str = "vault.missing";
pub const VAULT_UNREADABLE: &str = "vault.unreadable";

/// Presence refusals (intent 0006).
pub const PRESENCE_DENIED: &str = "presence.denied";
pub const PRESENCE_TIMEOUT: &str = "presence.timeout";

/// The Broker's refusal while it holds no keys.
pub const BROKER_LOCKED: &str = "broker.locked";

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
pub enum Request {
    // Struct variants, so `deny_unknown_fields` covers them too.
    Ping {},
    Call(Call),
    Unlock(Unlock),
    Lock {},
    Reset {},
    /// Mint a token: answered with a Presence challenge, applied on approve.
    Mint(Mint),
    /// Revoke a token: answered with a Presence challenge.
    Revoke(Revoke),
    /// The answer to this connection's open Presence challenge.
    Approve(Approve),
    /// Every token's metadata, no secrets.
    Tokens {},
}

impl Request {
    /// Whether this is an admin Verb, which takes effect only after
    /// presence (intent 0006). No wildcard: a new request type doesn't
    /// compile until it's classified here (AC-14).
    pub fn is_admin(&self) -> bool {
        match self {
            Request::Mint(_) | Request::Revoke(_) => true,
            // `lock` and `reset` over the pipe are a pinned `won't` (plan
            // Edge Cases): no more than killing the Broker or deleting the
            // vault. `approve` is the presence step itself.
            Request::Ping {}
            | Request::Call(_)
            | Request::Unlock(_)
            | Request::Lock {}
            | Request::Reset {}
            | Request::Approve(_)
            | Request::Tokens {} => false,
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Mint {
    /// The Profile to mint from; the token gets its whole ceiling.
    pub profile: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Revoke {
    pub id: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Approve {
    /// How the Client unwrapped the Master key: recorded in the Ledger.
    pub method: String,
    /// HMAC of the challenge under the PresenceKey; none when the Client's
    /// own unwrap failed, so the refusal is still logged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<String>,
}

/// What the human must approve, sent instead of acting.
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Challenge {
    pub nonce: String,
    /// The Broker's own description of the action, effective scope included.
    pub action: String,
}

/// An approved mint. The secret is shown here once and nowhere else.
#[derive(Deserialize, Serialize)]
pub struct MintedToken {
    pub id: String,
    pub secret: Zeroizing<String>,
    pub expires_ms: i64,
}

impl std::fmt::Debug for MintedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MintedToken")
            .field("id", &self.id)
            .field("secret", &"<redacted>")
            .field("expires_ms", &self.expires_ms)
            .finish()
    }
}

/// An approved revoke.
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct RevokedToken {
    pub id: String,
}

/// One token in a `tokens` answer.
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct TokenRow {
    pub id: String,
    pub profile: String,
    /// `None` when the row failed its integrity check.
    pub scope: Option<kiskadee_core::profiles::Scope>,
    pub created_ms: i64,
    pub expires_ms: i64,
    pub revoked_ms: Option<i64>,
    pub reads_used: u64,
}

/// Hands the Broker the Master key the user just unwrapped in a terminal.
/// A Client whose own unwrap failed sends no key, so the failure is logged.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Unlock {
    /// `hello` or `passphrase`: recorded in the Ledger.
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<Zeroizing<String>>,
}

/// Never prints the key, so no `{:?}` of a request can leak it to a log.
impl std::fmt::Debug for Unlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Unlock")
            .field("method", &self.method)
            .field("key", &self.key.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// The answer to an `unlock`, `lock` or `reset` that went through.
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct VaultState {
    pub locked: bool,
    /// The Broker was already in this state.
    #[serde(default)]
    pub already: bool,
}

/// A Verb call. The peer pid is never taken from here: the Broker reads it
/// from the OS.
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Call {
    pub token: String,
    pub verb: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub args: Value,
}

/// The answer to a `ping`.
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Pong {
    pub pid: u32,
    pub version: String,
    /// No Verb call can succeed until the user unlocks kiskadee.
    pub locked: bool,
}

/// The answer to a `call` that ran.
#[derive(Debug, Deserialize, Serialize)]
pub struct Reply {
    pub body: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reads_used: Option<u64>,
    pub reads_remaining: u64,
}

/// A refusal or a failure, as the Client sees it.
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Problem {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reads_remaining: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_s: Option<u64>,
    /// The Broker's protocol version, on a `protocol.version` refusal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub v: Option<u64>,
}

impl Problem {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Problem {
            code: code.into(),
            message: message.into(),
            reads_remaining: None,
            retry_after_s: None,
            v: None,
        }
    }
}

/// One response frame.
#[derive(Debug, Deserialize, Serialize)]
pub struct Response {
    pub v: u64,
    #[serde(flatten)]
    pub outcome: Outcome,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Ok(Value),
    Denied(Problem),
    Error(Problem),
}

impl Outcome {
    /// The `ok` value, or the refusal or failure.
    pub fn into_ok(self) -> Result<Value, Problem> {
        match self {
            Outcome::Ok(value) => Ok(value),
            Outcome::Denied(problem) | Outcome::Error(problem) => Err(problem),
        }
    }
}

impl Response {
    pub fn ok(value: impl Serialize) -> Self {
        Response {
            v: VERSION,
            outcome: Outcome::Ok(serde_json::to_value(value).unwrap_or(Value::Null)),
        }
    }

    pub fn denied(problem: Problem) -> Self {
        Response {
            v: VERSION,
            outcome: Outcome::Denied(problem),
        }
    }

    pub fn error(problem: Problem) -> Self {
        Response {
            v: VERSION,
            outcome: Outcome::Error(problem),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("a response always serializes")
    }
}

/// Wraps `request` with the protocol version.
pub fn encode(request: &Request) -> Vec<u8> {
    let mut value = serde_json::to_value(request).expect("a request always serializes");
    if let Value::Object(map) = &mut value {
        map.insert("v".into(), VERSION.into());
    }
    serde_json::to_vec(&value).expect("a JSON value always serializes")
}

/// What the Broker makes of one request frame.
pub enum Parsed {
    Request(Request),
    /// Valid JSON the Broker answers with a refusal.
    Refuse(Problem),
    /// Not a JSON object: the connection is closed without a reply.
    Garbage,
}

pub fn parse(frame: &[u8]) -> Parsed {
    let Ok(Value::Object(mut map)) = serde_json::from_slice::<Value>(frame) else {
        return Parsed::Garbage;
    };
    match map.remove("v").and_then(|v| v.as_u64()) {
        Some(VERSION) => {}
        _ => {
            let mut problem = Problem::new(
                PROTOCOL_VERSION,
                format!(
                    "this Broker speaks protocol v{VERSION}; restart the Broker or upgrade the Client"
                ),
            );
            problem.v = Some(VERSION);
            return Parsed::Refuse(problem);
        }
    }
    match serde_json::from_value(Value::Object(map)) {
        Ok(request) => Parsed::Request(request),
        Err(e) => Parsed::Refuse(Problem::new(REQUEST_INVALID, e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ping_round_trips_with_the_version() {
        let bytes = encode(&Request::Ping {});
        assert_eq!(bytes, br#"{"op":"ping","v":1}"#);
        assert!(matches!(parse(&bytes), Parsed::Request(Request::Ping {})));
    }

    #[test]
    fn another_protocol_version_is_refused_with_ours() {
        let Parsed::Refuse(problem) = parse(br#"{"v":2,"op":"ping"}"#) else {
            panic!("expected a refusal")
        };
        assert_eq!(
            (problem.code.as_str(), problem.v),
            (PROTOCOL_VERSION, Some(1))
        );
        assert!(matches!(parse(br#"{"op":"ping"}"#), Parsed::Refuse(_)));
    }

    #[test]
    fn a_debug_print_of_an_unlock_request_never_shows_the_key() {
        let request = Request::Unlock(Unlock {
            method: "passphrase".into(),
            key: Some(Zeroizing::new("ab".repeat(32))),
        });
        let printed = format!("{request:?}");
        assert!(!printed.contains(&"ab".repeat(32)), "{printed}");
        assert!(printed.contains("<redacted>"), "{printed}");
    }

    /// AC-14, first half: every request type is classified. `is_admin` has
    /// no wildcard, so a new type doesn't compile until it's classified;
    /// `tests/presence.rs` sends every admin type without presence.
    #[test]
    fn ac_14_every_request_type_is_classified_admin_or_not() {
        let all = [
            (Request::Ping {}, false),
            (Request::Call(Call::default()), false),
            (
                Request::Unlock(Unlock {
                    method: "passphrase".into(),
                    key: None,
                }),
                false,
            ),
            (Request::Lock {}, false),
            (Request::Reset {}, false),
            (
                Request::Mint(Mint {
                    profile: "readonly".into(),
                }),
                true,
            ),
            (Request::Revoke(Revoke { id: "ab".into() }), true),
            (
                Request::Approve(Approve {
                    method: "passphrase".into(),
                    answer: None,
                }),
                false,
            ),
            (Request::Tokens {}, false),
        ];
        for (request, admin) in all {
            assert_eq!(request.is_admin(), admin, "{request:?}");
        }
    }

    #[test]
    fn a_debug_print_of_a_minted_token_never_shows_the_secret() {
        let minted = MintedToken {
            id: "ab12".into(),
            secret: Zeroizing::new("ksk_secret".into()),
            expires_ms: 0,
        };
        assert!(!format!("{minted:?}").contains("ksk_secret"));
    }

    #[test]
    fn non_json_and_non_objects_are_garbage() {
        assert!(matches!(parse(b"\xff\xfe"), Parsed::Garbage));
        assert!(matches!(parse(b"[1,2]"), Parsed::Garbage));
    }

    #[test]
    fn unknown_fields_and_ops_are_refused_as_invalid() {
        for frame in [
            &br#"{"v":1,"op":"exec","cmd":"UID FETCH 1:* BODY[]"}"#[..],
            br#"{"v":1,"op":"call","token":"t","verb":"list","raw":"x"}"#,
            br#"{"v":1,"op":"ping","peer_pid":1}"#,
        ] {
            let Parsed::Refuse(problem) = parse(frame) else {
                panic!("expected a refusal for {}", String::from_utf8_lossy(frame))
            };
            assert_eq!(problem.code, REQUEST_INVALID);
        }
    }
}
