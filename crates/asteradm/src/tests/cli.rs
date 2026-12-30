use super::*;

#[test]
fn issue_node_labels_follow_ascii_name_rules() {
    let check = |label: &str, valid: bool| {
        for output in [None, Some("custom.bundle")] {
            let mut args = vec![
                "asteradm",
                "mission",
                "issue",
                "sample",
                "--grant",
                "relay:team:1",
            ];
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

#[test]
fn mission_names_are_required_single_components() {
    for name in ["alpha", "mission space", "míssion", "a_b", "a.b"] {
        assert!(Cli::try_parse_from(["asteradm", "mission", "init", name]).is_ok());
        assert!(
            Cli::try_parse_from([
                "asteradm",
                "mission",
                "issue",
                name,
                "--node",
                "n",
                "--grant",
                "relay:team:1"
            ])
            .is_ok()
        );
    }
    for name in ["", ".", "..", "/alpha", "a/b", "a/", "./a"] {
        assert!(Cli::try_parse_from(["asteradm", "mission", "init", name]).is_err());
    }
    assert!(Cli::try_parse_from(["asteradm", "mission", "init"]).is_err());
    assert!(
        Cli::try_parse_from([
            "asteradm",
            "mission",
            "issue",
            "--node",
            "n",
            "--grant",
            "relay:team:1"
        ])
        .is_err()
    );
}
