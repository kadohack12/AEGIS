use std::process::ExitCode;

use clap::Parser;

mod chat;
mod cli;
mod commands;
mod mission;
mod session;
mod tui;
mod ui;

use cli::{Cli, Command, MissionMode};

fn main() -> ExitCode {
    let cli = Cli::parse();
    init_tracing(cli.verbose);

    let outcome = match &cli.command {
        Command::Roe(command) => commands::roe(command),
        Command::Policy(command) => commands::policy(command),
        Command::Guard(command) => commands::guard(command),
        Command::Audit(command) => commands::audit(command),
        Command::Mission(args) => match args.mode {
            MissionMode::Run => mission::run(args),
            MissionMode::Chat => chat::run(args),
        },
        Command::Ui(args) => ui::run(args),
        Command::Tui { roe } => tui::run(roe),
        Command::Doctor => commands::doctor(),
    };

    match outcome {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn init_tracing(verbose: u8) {
    let default_level = match verbose {
        0 => "warn",
        1 => "info",
        2 => "debug",
        _ => "trace",
    };
    let filter = std::env::var("AEGIS_LOG").unwrap_or_else(|_| default_level.to_owned());

    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
        .with_target(false)
        .with_writer(std::io::stderr)
        .try_init();
}
