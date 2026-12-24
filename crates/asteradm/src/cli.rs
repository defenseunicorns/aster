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
    /// Manage mission secrets and install node bundles.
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

#[derive(Clone, Copy, clap::ValueEnum)]
pub(crate) enum MissionStore {
    SystemdCreds,
}

#[derive(Subcommand)]
pub(crate) enum MissionCommand {
    /// Encrypt a bundle from stdin for the systemd service. Requires root.
    /// Existing output files are not replaced.
    Install {
        #[arg(long, value_enum)]
        store: MissionStore,
        /// Encrypted output file. The parent directory must exist.
        /// Defaults to /etc/credstore.encrypted/aster-provisioning.bundle.
        #[arg(long, value_name = "PATH")]
        output: Option<PathBuf>,
    },
    /// Create a fresh node bundle from the local mission authority.
    Issue {
        /// Encrypted root secret file. Defaults to $XDG_DATA_HOME/aster/authority/root-secret.cred.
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
        /// Authority directory. Defaults to $XDG_DATA_HOME/aster/authority.
        #[arg(long, value_name = "PATH")]
        authority: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub(crate) enum NodeCommand {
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
    /// Node directory. The parent directory must exist.
    #[arg(long, value_name = "PATH")]
    pub state: PathBuf,
    /// Replace existing node files. This changes the node key and API token.
    #[arg(long)]
    pub force: bool,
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
  asteradm node init --state ./node-1

Files:
  identity.key      Private node key
  identity.key.pub  Public node key
  api-token         API access token

Create the node keys and API token in the specified directory.
Use --force to replace existing key and token files.";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_node_labels_follow_ascii_name_rules() {
        let check = |label: &str, valid: bool| {
            for output in [None, Some("custom.bundle")] {
                let mut args = vec!["asteradm", "mission", "issue", "--grant", "relay:team:1"];
                let node = format!("--node={label}");
                args.push(&node);
                if let Some(path) = output {
                    args.extend(["--out", path]);
                }
                assert_eq!(
                    Cli::try_parse_from(args).is_ok(),
                    valid,
                    "label {label:?}, output {output:?}"
                );
            }
        };
        for label in ["a", "Z", "0", "node-1.example", "A..--", &"a".repeat(1024)] {
            check(label, true);
        }
        for label in [
            "",
            ".",
            "..",
            ".node",
            "-node",
            "node_name",
            "node name",
            "node/name",
            "node\\name",
            "nödé",
            "９node",
            "node\n",
            "node:",
        ] {
            check(label, false);
        }
    }
}
