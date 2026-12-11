//! `kiskadee token mint | revoke | list`: the human's side of Capability
//! tokens (ADR 0004 points 2 and 3, intent 0006).
//!
//! Mint and revoke are admin Verbs. The Broker answers each with a
//! Presence challenge: what it's about to do, in its own words, and a
//! nonce. This command shows the text, unwraps the vault the same way
//! `unlock` does (Windows Hello, or the passphrase) and answers with the
//! PresenceKey's HMAC. A process without the passphrase or a Hello approval
//! can't answer, so it can't mint itself a token.

use std::process::ExitCode;

use kiskadee::broker::client::Client;
use kiskadee::broker::protocol::{
    Approve, Challenge, Mint, MintedToken, Problem, Request, Revoke, RevokedToken, TokenRow,
};
use kiskadee_core::vault::{self as core_vault, Vault};
use serde::de::DeserializeOwned;

use crate::vault::{Home, Refusal, Result, need_terminal, unwrap};

#[derive(clap::Subcommand)]
pub enum TokenCommand {
    /// Mint a token from a Profile, for an agent. Needs your approval.
    Mint {
        /// The Profile to mint from (`readonly`, `triage`, `drafter`, or
        /// one from profiles.toml).
        #[arg(long)]
        profile: String,
        /// Use the passphrase even where Windows Hello is set up.
        #[arg(long)]
        passphrase: bool,
    },
    /// Revoke a token by id. Needs your approval.
    Revoke {
        id: String,
        /// Use the passphrase even where Windows Hello is set up.
        #[arg(long)]
        passphrase: bool,
    },
    /// List every token: id, profile, scope, expiry. No secrets.
    List,
}

pub fn token(command: TokenCommand) -> Result<ExitCode> {
    match command {
        TokenCommand::Mint {
            profile,
            passphrase,
        } => {
            let approved = approve(
                "token mint",
                &Request::Mint(Mint { profile }),
                passphrase,
                "nothing was minted",
            )?;
            let Some(value) = approved else {
                return Ok(ExitCode::FAILURE);
            };
            let minted: MintedToken = serde_json::from_value(value)?;
            println!("{}", minted.secret.as_str());
            eprintln!(
                "Minted token {}. Give the line above to your agent as KISKADEE_TOKEN; it isn't shown again.",
                minted.id
            );
            Ok(ExitCode::SUCCESS)
        }
        TokenCommand::Revoke { id, passphrase } => {
            let approved = approve(
                "token revoke",
                &Request::Revoke(Revoke { id }),
                passphrase,
                "nothing was revoked",
            )?;
            let Some(value) = approved else {
                return Ok(ExitCode::FAILURE);
            };
            let revoked: RevokedToken = serde_json::from_value(value)?;
            println!("revoked {}", revoked.id);
            Ok(ExitCode::SUCCESS)
        }
        TokenCommand::List => list(),
    }
}

/// Sends an admin request, gets the human's approval for the Action text
/// the Broker answers with, and returns what the approved action produced.
/// `None` once the refusal has been reported.
fn approve(
    command: &str,
    request: &Request,
    want_passphrase: bool,
    nothing: &str,
) -> Result<Option<serde_json::Value>> {
    if let Some(_refused) = need_terminal(command) {
        return Ok(None);
    }
    let home = Home::resolve()?;
    let Some(vault) = Vault::load(&home.vault)? else {
        eprintln!("kiskadee: no vault yet; run `kiskadee unlock` to set one up");
        return Ok(None);
    };
    let mut client = home.connect_or_start()?;
    let challenge: Challenge = match ask(&mut client, request)? {
        Ok(challenge) => challenge,
        Err(problem) => return refused(&problem, nothing),
    };
    eprintln!("Approve: {}", challenge.action);
    let approve = match unwrap(&vault, want_passphrase)? {
        Ok((master, method)) => Approve {
            method: method.into(),
            answer: master
                .presence_key()
                .answer(&challenge.nonce, &challenge.action),
        },
        Err(refusal) => {
            // The Broker logs the refusal; no answer is sent.
            let method = if matches!(refusal, Refusal::WrongPassphrase) {
                core_vault::PASSPHRASE
            } else {
                core_vault::HELLO
            };
            let _ = ask::<serde_json::Value>(
                &mut client,
                &Request::Approve(Approve {
                    method: method.into(),
                    answer: None,
                }),
            );
            let _failed = refusal.report();
            eprintln!("kiskadee: not approved, {nothing}");
            return Ok(None);
        }
    };
    match ask(&mut client, &Request::Approve(approve))? {
        Ok(value) => Ok(Some(value)),
        Err(problem) => refused(&problem, nothing),
    }
}

fn list() -> Result<ExitCode> {
    let home = Home::resolve()?;
    let mut client = home.connect_or_start()?;
    let tokens: Vec<TokenRow> = match ask(&mut client, &Request::Tokens {})? {
        Ok(tokens) => tokens,
        Err(problem) => {
            eprintln!("kiskadee: {} ({})", problem.message, problem.code);
            return Ok(ExitCode::FAILURE);
        }
    };
    println!("{}", serde_json::to_string_pretty(&tokens)?);
    Ok(ExitCode::SUCCESS)
}

/// The `ok` value of `request`, or the Broker's refusal.
fn ask<T: DeserializeOwned>(
    client: &mut Client,
    request: &Request,
) -> Result<std::result::Result<T, Problem>> {
    match client.request(request)?.outcome.into_ok() {
        Ok(value) => Ok(Ok(serde_json::from_value(value)?)),
        Err(problem) => Ok(Err(problem)),
    }
}

fn refused(problem: &Problem, nothing: &str) -> Result<Option<serde_json::Value>> {
    eprintln!(
        "kiskadee: {} ({}); {nothing}",
        problem.message, problem.code
    );
    Ok(None)
}
