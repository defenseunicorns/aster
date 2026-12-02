use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(about = "Administer Aster nodes", disable_help_subcommand = true)]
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
    /// Create a private node directory and print its public key.
    #[command(after_help = INIT_HELP)]
    Init(InitArgs),
}

#[derive(Args)]
pub(crate) struct InitArgs {
    /// Node state directory; its parent must exist.
    #[arg(long, value_name = "PATH")]
    pub state: PathBuf,
}

const INIT_HELP: &str = "Create identity.key, api-token and agent.json.
Existing complete initialization is preserved. Existing success requires the
same three-file initialization, with no extra files. Symlinks and partial state
are refused.

agent.json is preparatory systemd-v1 configuration. Before --config startup,
supply the mission bundle through the systemd credential provider and replace
credentials.mission_secret_ref_file and credentials.mission_load_id with its
reference file and load ID. The all-zero load ID is a placeholder, not a mission.
The separate development startup accepts --mission-bundle-unprotected-reference;
it cannot be combined with --config. See aster-agent --help.";
