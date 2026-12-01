use std::process::ExitCode;

use clap::Parser;

mod chat;
mod cli;
mod commands;
mod config;
mod mission;
mod session;
mod tui;
mod ui;
mod worker_server;

use cli::{Cli, Command, MissionMode, WorkerCommand};

fn main() -> ExitCode {
    let cli = Cli::parse();
    init_tracing(cli.verbose);

    // `.env`, then `~/.config/aegis/config.toml`; exported variables win. A
    // broken config file is reported, never silently ignored.
    let loaded = match config::load(cli.config.as_deref()) {
        Ok(loaded) => loaded,
        Err(error) => {
            eprintln!("error: {error:#}");
            return ExitCode::FAILURE;
        }
    };
    if cli.verbose > 0 {
        eprintln!("config: {}", loaded.describe());
    }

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
        Command::Lab(args) => {
            let mut args = args.clone();
            args.lab = true;
            ui::run(&args)
        }
        Command::Hunt(args) => {
            if args.scope.is_none() && args.target.is_none() {
                eprintln!("error: `aegis hunt` needs --scope \"*.example.com\" or --target");
                return ExitCode::FAILURE;
            }
            ui::run(args)
        }
        Command::Worker(WorkerCommand::Serve(args)) => {
            worker_server::run(worker_server::ServeOptions {
                listen: args.listen.clone(),
                token: args.token.clone(),
                workspace: args.workspace.clone(),
                proxy: args.proxy.clone(),
                max_output_bytes: args.max_output_bytes,
            })
        }
        Command::Tui { roe } => tui::run(roe),
        Command::Doctor => commands::doctor(&loaded),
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
