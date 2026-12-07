use crate::{api, validation};

pub const HELP: &str = "Usage: asterctl [OPTIONS] blob interests list|set TOPIC@SCOPE...|clear\n\nReplace the complete durable local Blob receive policy. Empty receives none.\nSet requires at least one unique exact TOPIC@SCOPE selector (maximum 256).\nRemoval cancels unmatched receives; stored data and serving are retained.\nSee asterctl --help for global options.\n";

#[derive(Debug, PartialEq)]
pub enum Action {
    List,
    Set(Vec<(String, String)>),
}

pub fn parse(words: Vec<String>) -> Result<Action, String> {
    if words.first().map(String::as_str) != Some("interests") {
        return Err("expected blob interests list|set|clear; see blob --help".into());
    }
    match words.get(1).map(String::as_str) {
        Some("list") if words.len() == 2 => Ok(Action::List),
        Some("clear") if words.len() == 2 => Ok(Action::Set(Vec::new())),
        Some("set") if (3..=258).contains(&words.len()) => {
            let mut interests = std::collections::BTreeSet::new();
            for value in &words[2..] {
                let (topic, scope) = value
                    .split_once('@')
                    .filter(|(_, scope)| !scope.contains('@'))
                    .ok_or("Blob interest must use TOPIC@SCOPE")?;
                validation::topic(topic)?;
                validation::scope(scope)?;
                if !interests.insert((topic.to_owned(), scope.to_owned())) {
                    return Err("duplicate Blob interest".into());
                }
            }
            Ok(Action::Set(interests.into_iter().collect()))
        }
        _ => Err("use list, clear, or set with 1–256 selectors; see blob --help".into()),
    }
}

pub fn validate_response(interests: &[api::BlobReceiveInterest]) -> Result<(), String> {
    let mut seen = std::collections::BTreeSet::new();
    if interests.len() > 256 {
        return Err("GetBlobInterests returned an invalid snapshot".into());
    }
    for interest in interests {
        if validation::topic(&interest.topic).is_err()
            || validation::scope(&interest.scope).is_err()
            || !seen.insert((&interest.topic, &interest.scope))
        {
            return Err("GetBlobInterests returned an invalid snapshot".into());
        }
    }
    Ok(())
}

pub fn format(
    interests: &[api::BlobReceiveInterest],
    json: bool,
) -> Result<String, serde_json::Error> {
    if json {
        serde_json::to_string(
            &serde_json::json!({ "interests": interests.iter().map(|interest| {
            serde_json::json!({"topic": interest.topic, "scope": interest.scope})
        }).collect::<Vec<_>>() }),
        )
        .map(|value| value + "\n")
    } else if interests.is_empty() {
        Ok("Blob receive interests: none\n".into())
    } else {
        Ok(interests
            .iter()
            .map(|interest| format!("{}@{}\n", interest.topic, interest.scope))
            .collect())
    }
}

#[cfg(test)]
mod tests {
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
}
