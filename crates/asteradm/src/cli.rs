use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(about = "Aster administration utility", disable_help_subcommand = true)]
pub(crate) struct Cli {
    /// Show the result as JSON.
    #[arg(long, global = true)]
    pub json: bool,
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
    /// Replace existing node files. This changes the node key and API token.
    #[arg(long)]
    pub force: bool,
}

const INIT_HELP: &str = "Example:
  asteradm node init --state ./node-1

Files:
  identity.key      Private node key
  identity.key.pub  Public node key
  api-token         API access token
  agent.json        Initial agent configuration

The command shows file paths and keeps key and token values in private files.
Without --force, if any of these names exists, the command stops without writing files.
Other files and directories remain unchanged. A later write error can leave partial output.

Before agent startup, configure mission credentials in agent.json.
The initial mission_load_id contains zeros as a placeholder.";
