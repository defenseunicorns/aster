use crate::{api, validation};

pub const HELP: &str = "Usage: asterctl [OPTIONS] blob interests list|set TOPIC@SCOPE...|clear\n\nReplace the complete local Blob receive policy. Empty receives none.\nSet requires at least one unique exact TOPIC@SCOPE selector (maximum 256).\nChanges gate new receives; already admitted transfers finish normally.\nStored data and serving are retained.\nSee asterctl --help for global options.\n";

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
#[path = "../tests/unit/blob_interests.rs"]
mod tests;
