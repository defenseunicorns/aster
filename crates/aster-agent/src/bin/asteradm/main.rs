use std::{path::PathBuf, process::ExitCode};

#[cfg(unix)]
mod node;

type Error = Box<dyn std::error::Error + Send + Sync>;

const HELP: &str = "Usage: asteradm node init --state PATH

Create a private node directory with identity.key, api-token and agent.json.
Print the public key to stdout. Existing complete initialization is preserved.
Existing success requires the same three-file initialization, with no extra files.
The parent directory must exist; symlinks and partial state are refused.

agent.json is preparatory systemd-v1 configuration. Before --config startup,
supply the mission bundle through the systemd credential provider and replace
credentials.mission_secret_ref_file and credentials.mission_load_id with its
reference file and load ID. The all-zero load ID is a placeholder, not a mission.
The separate development startup accepts --mission-bundle-unprotected-reference;
it cannot be combined with --config. See aster-agent --help.";

fn run() -> Result<(), Error> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args == ["--help"] || args == ["-h"] || args == ["node", "init", "--help"] {
        println!("{HELP}");
        return Ok(());
    }
    if args.len() != 4
        || args[0] != "node"
        || args[1] != "init"
        || args[2] != "--state"
        || args[3].is_empty()
    {
        return Err("usage: asteradm node init --state PATH".into());
    }
    let state = PathBuf::from(&args[3]);
    #[cfg(unix)]
    println!("{}", node::init(&state)?);
    #[cfg(not(unix))]
    {
        let _ = state;
        return Err("private node initialization requires Unix".into());
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("asteradm: {error}");
            ExitCode::FAILURE
        }
    }
}
