use std::process::ExitCode;

use clap::{Parser, Subcommand};

mod ledger;
mod run;
mod token;
mod vault;

/// Terminal email for you and your AI agents.
#[derive(Parser)]
#[command(name = "kiskadee", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run the Broker in the foreground. Clients start one on demand, so
    /// you rarely need this.
    Broker(run::BrokerArgs),
    /// Check the Broker answers, starting it if needed.
    Ping,
    /// Show what agents and you did: every Verb call, in order.
    Ledger(ledger::Args),
    /// Unlock kiskadee for this session (sets up the vault on first run).
    Unlock(vault::UnlockArgs),
    /// Lock kiskadee: the Broker forgets its keys until the next unlock.
    Lock,
    /// Manage the vault that encrypts your mail credentials.
    #[command(subcommand)]
    Vault(vault::VaultCommand),
    /// Mint, revoke and list the Capability tokens agents use.
    #[command(subcommand)]
    Token(token::TokenCommand),
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Some(Command::Broker(args)) => run::broker(args),
        Some(Command::Ping) => run::ping(),
        Some(Command::Ledger(args)) => ledger::run(args),
        Some(Command::Unlock(args)) => vault::unlock(args),
        Some(Command::Lock) => vault::lock(),
        Some(Command::Vault(command)) => vault::vault(command),
        Some(Command::Token(command)) => token::token(command),
        None => Ok(ExitCode::SUCCESS),
    };
    result.unwrap_or_else(|error| {
        eprintln!("kiskadee: {error}");
        ExitCode::FAILURE
    })
}
