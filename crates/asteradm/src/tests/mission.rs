use clap::Parser;

use super::*;
use crate::cli::{Cli, Command};

#[test]
fn issue_output_defaults_to_label_and_preserves_explicit_paths() {
    for output in [
        None,
        Some("../custom name.bundle"),
        Some("/var/tmp/custom.bundle"),
    ] {
        let mut args = vec![
            "asteradm",
            "mission",
            "issue",
            "sample",
            "--node",
            "Node-1.example",
            "--grant",
            "relay:team:1",
        ];
        if let Some(path) = output {
            args.extend(["--out", path]);
        }
        let Command::Mission {
            command: MissionCommand::Issue { node, out, .. },
        } = Cli::try_parse_from(args).unwrap().command
        else {
            panic!("expected mission issue")
        };
        let path = issue_output_path(&node, out);
        assert_eq!(
            path.as_os_str(),
            output.unwrap_or("./Node-1.example.bundle")
        );
        if output.is_none() {
            assert_eq!(
                std::path::absolute(path).unwrap(),
                std::env::current_dir()
                    .unwrap()
                    .join("Node-1.example.bundle")
            );
        }
    }
}

#[test]
fn credential_child_uses_only_required_elevation() {
    for (root, tty, program, prefix) in [
        (true, false, "systemd-creds", vec![]),
        (false, true, "sudo", vec!["--", "systemd-creds"]),
        (false, false, "sudo", vec!["-n", "--", "systemd-creds"]),
    ] {
        let command = credential_command_for(root, tty);
        assert_eq!(command.get_program(), program);
        assert_eq!(command.get_args().collect::<Vec<_>>(), prefix);
    }
}
