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
    /// Manage the local mission authority.
    #[command(disable_help_subcommand = true)]
    Mission {
        #[command(subcommand)]
        command: MissionCommand,
    },
    /// Manage local node state.
    #[command(disable_help_subcommand = true)]
    Node {
        #[command(subcommand)]
        command: NodeCommand,
    },
}

#[derive(Subcommand)]
pub(crate) enum MissionCommand {
    /// Issue a node bundle from the local mission authority.
    Issue {
        /// Authority directory. Defaults to $XDG_DATA_HOME/aster/authority.
        #[arg(long, value_name = "PATH")]
        authority: Option<PathBuf>,
        /// Issuance label. Reuse it with the same grants to recover the same bundle.
        #[arg(long)]
        node: String,
        /// Access grant: type:scope:epochs[:topics]. Repeat for each grant.
        ///
        /// Types: member, relay, content-only. Epochs and topics use comma-separated lists.
        #[arg(long = "grant", required = true, value_name = "GRANT")]
        grants: Vec<String>,
        /// Permit the node to issue control notices.
        #[arg(long)]
        control_authority: bool,
        /// New plaintext bundle file, created with mode 0600.
        #[arg(long, value_name = "PATH")]
        out: PathBuf,
    },
    /// Create an encrypted mission seed and initial issuance state.
    Init {
        /// Authority directory. Defaults to $XDG_DATA_HOME/aster/authority.
        #[arg(long, value_name = "PATH")]
        authority: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub(crate) enum NodeCommand {
    /// Create the node keys and API token.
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

Create the node keys and API token in the specified directory.
Use --force to replace existing key and token files.";
