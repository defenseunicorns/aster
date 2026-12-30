use crate::auth::Token;
use std::{net::SocketAddr, time::Duration};

pub const HELP: &str = "Usage: asterctl [OPTIONS] peer COMMAND\n\nCommands:\n  list\n  add NAME --public-key KEY --endpoint IP:PORT\n  update NAME [--name NEW] [--endpoint IP:PORT]\n  remove NAME\n  reload\n\nPublic keys are immutable. Reload applies manual edits to the agent's peers.d directory.\nGlobal options: see asterctl --help.\n";

#[derive(Debug, PartialEq)]
pub enum Action {
    List,
    Add {
        name: String,
        public_key: String,
        endpoint: String,
    },
    Update {
        name: String,
        new_name: Option<String>,
        endpoint: Option<String>,
    },
    Remove(String),
    Reload,
}

pub fn parse(words: Vec<String>) -> Result<Action, String> {
    let invalid = || "invalid peer command; see peer --help".to_owned();
    let mut words = words.into_iter();
    let command = words.next().ok_or_else(invalid)?;
    if command == "list" || command == "reload" {
        if words.next().is_some() {
            return Err(invalid());
        }
        return Ok(if command == "list" {
            Action::List
        } else {
            Action::Reload
        });
    }
    let name = words
        .next()
        .filter(|name| !name.is_empty() && !name.starts_with("--"))
        .ok_or_else(invalid)?;
    if command == "remove" {
        if words.next().is_some() {
            return Err(invalid());
        }
        return Ok(Action::Remove(name));
    }
    let mut options = std::collections::BTreeMap::new();
    while let Some(option) = words.next() {
        let allowed = match command.as_str() {
            "add" => ["--public-key", "--endpoint"],
            "update" => ["--name", "--endpoint"],
            _ => return Err(invalid()),
        };
        if !allowed.contains(&option.as_str()) {
            return Err(invalid());
        }
        let value = words
            .next()
            .filter(|value| !value.is_empty())
            .ok_or_else(invalid)?;
        if options.insert(option, value).is_some() {
            return Err(invalid());
        }
    }
    let endpoint = options.remove("--endpoint");
    match command.as_str() {
        "add" => Ok(Action::Add {
            name,
            public_key: options.remove("--public-key").ok_or_else(invalid)?,
            endpoint: endpoint.ok_or_else(invalid)?,
        }),
        "update" => {
            let new_name = options.remove("--name");
            if new_name.is_none() && endpoint.is_none() {
                return Err(invalid());
            }
            Ok(Action::Update {
                name,
                new_name,
                endpoint,
            })
        }
        _ => Err(invalid()),
    }
}

pub async fn run(
    address: SocketAddr,
    token: &Token,
    timeout: Duration,
    action: Action,
    json: bool,
) -> Result<String, String> {
    let peers = crate::client::peers(address, token, timeout, action).await?;
    if json {
        serde_json::to_string_pretty(&peers.iter().map(|peer| serde_json::json!({"name":peer.name,"public_key":peer.public_key,"endpoint":peer.endpoint})).collect::<Vec<_>>()).map_err(|_| "cannot format peers".into())
    } else {
        Ok(peers
            .iter()
            .map(|peer| format!("{}\t{}\t{}", peer.name, peer.public_key, peer.endpoint))
            .collect::<Vec<_>>()
            .join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn words(input: &[&str]) -> Vec<String> {
        input.iter().map(|s| (*s).into()).collect()
    }
    #[test]
    fn updates_allow_alias_and_endpoint_but_not_identity_replacement() {
        assert_eq!(
            parse(words(&[
                "update",
                "old",
                "--name",
                "new",
                "--endpoint",
                "[::1]:3210"
            ]))
            .unwrap(),
            Action::Update {
                name: "old".into(),
                new_name: Some("new".into()),
                endpoint: Some("[::1]:3210".into())
            }
        );
        for input in [
            vec!["update", "old"],
            vec!["update", "old", "--public-key", "key"],
            vec!["add", "new", "--endpoint", "127.0.0.1:3"],
            vec!["add", "new", "--mission", "id"],
            vec!["list", "extra"],
            vec!["remove"],
            vec!["update", "old", "--name", "new", "--name", "newer"],
        ] {
            assert!(parse(words(&input)).is_err());
        }
    }
}
