use std::process::ExitCode;

use clap::Parser;

mod cli;
mod mission;
mod node;

type Error = Box<dyn std::error::Error + Send + Sync>;

fn main() -> ExitCode {
    let cli = cli::Cli::parse();
    let result = match cli.command {
        cli::Command::Mission { command } => {
            mission::run(command, cli.json, aster_mesh::paths::Paths::new(cli.system))
        }
        cli::Command::Node { command } => {
            node::run(command, cli.json, aster_mesh::paths::Paths::new(cli.system))
        }
    }
    .and_then(|text| {
        use std::io::Write;
        match std::io::stdout().lock().write_all(text.as_bytes()) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
            Err(_) => Err("cannot write output".into()),
        }
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("asteradm: {error}");
            ExitCode::FAILURE
        }
    }
}
