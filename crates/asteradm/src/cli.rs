use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(about = "Aster administration utility", disable_help_subcommand = true)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Manage local node state.
    #[command(disable_help_subcommand = true)]
    Node {
        #[command(subcommand)]
        command: NodeCommand,
    },
}

#[derive(Subcommand)]
pub(crate) enum NodeCommand {
    /// Create the node key, API token, and agent configuration.
    #[command(after_help = INIT_HELP)]
    Init(InitArgs),
}

#[derive(Args)]
pub(crate) struct InitArgs {
    /// Node directory. The parent directory must exist.
    #[arg(long, value_name = "PATH")]
    pub state: PathBuf,
}

const INIT_HELP: &str = "Example:
  asteradm node init --state ./node-1

Files:
  identity.key  Private node key
  api-token     API access token
  agent.json    Initial agent configuration

Only the current user has access to the new directory and files.
The command shows the public key. It does not show secret values.

An existing directory must contain these three files, with valid contents
and private permissions. The command leaves all files unchanged.
Missing or invalid required files cause an error. Required paths cannot be symbolic links.
Other files and directories are allowed. The command does not check database state.

Before agent startup, configure mission credentials in agent.json.
The initial mission_load_id contains zeros as a placeholder.";
