use super::*;

#[test]
fn system_selection_and_explicit_overrides_reach_the_client() {
    let parsed = parse(
        [
            "--system",
            "client-status",
            "--client-id",
            "test",
            "--journal",
            "/chosen/journal",
        ]
        .into_iter()
        .map(OsString::from),
    )
    .unwrap();
    let Command::PublicationAction(options, identity, _, _) = parsed else {
        panic!("client status");
    };
    assert_eq!(options.token, TokenSource::Automatic { system: true });
    assert!(identity.system);
    assert_eq!(identity.path, PathBuf::from("/chosen/journal"));
    assert_eq!(identity.client_id, b"test");
    let Command::Status(options) = parse(
        ["--system", "--token-file", "/chosen/token"]
            .into_iter()
            .map(OsString::from),
    )
    .unwrap() else {
        panic!("status");
    };
    assert_eq!(options.token, TokenSource::File("/chosen/token".into()));
}
