use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(about = "Aster administration utility", disable_help_subcommand = true)]
pub(crate) struct Cli {
    /// Show the result as JSON.
    #[arg(long, global = true)]
    pub json: bool,
    /// Use /var/lib/aster for default data paths.
    #[arg(long, global = true)]
    pub system: bool,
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
    /// Create a fresh node bundle from the local mission authority.
    Issue {
        /// Mission name (one path component).
        #[arg(value_name = "MISSION_NAME", value_parser = parse_mission_name)]
        mission_name: String,
        /// Encrypted root secret file. Defaults to $XDG_DATA_HOME/aster/missions/MISSION_NAME/root-secret.cred.
        #[arg(long, value_name = "PATH")]
        root_secret: Option<PathBuf>,
        /// Node label shown in the result.
        #[arg(long, value_name = "LABEL", value_parser = parse_node_label)]
        node: String,
        /// Access grant: type:scope:epochs[:topics]. Repeat for each grant.
        ///
        /// Types: member, relay, content-only. Epochs and topics use comma-separated lists.
        #[arg(long = "grant", required = true, value_name = "GRANT")]
        grants: Vec<String>,
        /// Create an admin bundle with permission to manage the mission.
        #[arg(long)]
        control_authority: bool,
        /// New plaintext bundle file, created with mode 0600. Defaults to ./<LABEL>.bundle.
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    /// Create an encrypted mission root secret.
    Init {
        /// Mission name (one path component).
        #[arg(value_name = "MISSION_NAME", value_parser = parse_mission_name)]
        mission_name: String,
        /// Authority directory. Defaults to $XDG_DATA_HOME/aster/missions/MISSION_NAME.
        #[arg(long, value_name = "PATH")]
        authority: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub(crate) enum NodeCommand {
    /// Show the node's public transport key.
    PublicKey {
        /// Keys directory. Defaults to $XDG_DATA_HOME/aster/keys.
        #[arg(long, value_name = "PATH")]
        state: Option<PathBuf>,
    },
    /// Show the local store summary. Stop the node before inspection.
    Inspect {
        /// Node directory containing mesh.redb.
        #[arg(long, value_name = "PATH")]
        state: PathBuf,
    },
    /// Create the node keys and API token.
    #[command(after_help = INIT_HELP)]
    Init(InitArgs),
}

#[derive(Args)]
pub(crate) struct InitArgs {
    /// Directory for keys and the API token. Defaults to $XDG_DATA_HOME/aster/keys.
    #[arg(long, value_name = "PATH")]
    pub state: Option<PathBuf>,
    /// Replace existing node files. This changes the node key and API token.
    #[arg(long)]
    pub force: bool,
}

fn parse_mission_name(value: &str) -> Result<String, String> {
    aster_mesh::paths::validate_mission_name(value)?;
    Ok(value.to_owned())
}

fn parse_node_label(value: &str) -> Result<String, String> {
    if !value
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
    {
        return Err("node label must start with an ASCII letter or digit and contain only ASCII letters, digits, dots, and hyphens".into());
    }
    Ok(value.to_owned())
}

const INIT_HELP: &str = "Example:
  asteradm node init

Files:
  identity.key      Private node key
  identity.key.pub  Public node key
  api-token         API access token

--state DIR overrides only the directory for these three files.
Set state.identity_key_file and credentials.client_token_file in agent.json
to use overridden paths. Node data uses state.directory.
Use --force to replace existing key and token files.";

#[cfg(test)]
#[path = "tests/cli.rs"]
mod tests;
