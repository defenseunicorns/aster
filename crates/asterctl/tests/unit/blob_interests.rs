use super::*;
fn parse_args(words: &[&str]) -> Result<Action, String> {
    parse(words.iter().map(|s| (*s).to_owned()).collect())
}
#[test]
fn list_rejects_malformed_or_duplicate_server_values() {
    let valid = api::BlobReceiveInterest {
        topic: "images".into(),
        scope: "mission/team".into(),
        ..Default::default()
    };
    assert!(validate_response(&[]).is_ok());
    assert!(validate_response(std::slice::from_ref(&valid)).is_ok());
    assert!(validate_response(&[valid.clone(), valid.clone()]).is_err());
    assert!(
        validate_response(&[api::BlobReceiveInterest {
            topic: "images\u{1b}[2J".into(),
            ..valid
        }])
        .is_err()
    );
}
#[test]
fn complete_replacement_grammar() {
    assert_eq!(parse_args(&["interests", "list"]).unwrap(), Action::List);
    assert_eq!(
        parse_args(&["interests", "clear"]).unwrap(),
        Action::Set(vec![])
    );
    assert_eq!(
        parse_args(&["interests", "set", "images@mission/a"]).unwrap(),
        Action::Set(vec![("images".into(), "mission/a".into())])
    );
    for invalid in [
        vec!["interests", "set"],
        vec!["interests", "clear", "images@mission"],
        vec!["interests", "set", "images@mission", "images@mission"],
        vec!["interests", "set", "images@mission@a"],
    ] {
        assert!(parse_args(&invalid).is_err());
    }
}
