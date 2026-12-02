use clap::Parser;
use std::process::ExitCode;

mod cli;
mod node;

type Error = Box<dyn std::error::Error + Send + Sync>;

fn main() -> ExitCode {
    let result = match cli::Cli::parse().command {
        cli::Command::Node { command } => node::run(command),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("asteradm: {error}");
            ExitCode::FAILURE
        }
    }
}
