use crate::{Error, cli::NodeCommand};

#[cfg(unix)]
mod init;

pub(crate) fn run(command: NodeCommand, json: bool) -> Result<String, Error> {
    match command {
        NodeCommand::Init(args) => {
            #[cfg(unix)]
            {
                let result = init::init(&args.state, args.force)?;
                if json {
                    return Ok(serde_json::to_string_pretty(&serde_json::json!({
                        "state": result.state,
                        "public_key_file": result.state.join("identity.key.pub"),
                        "files": result.files,
                    }))? + "\n");
                }
                let mut text = format!(
                    "{} node directory: {}\n",
                    if result.directory_created {
                        "Created"
                    } else {
                        "Using"
                    },
                    result.state.display()
                );
                for (name, label) in [
                    ("identity.key", "node private key"),
                    ("identity.key.pub", "node public key"),
                    ("api-token", "API token"),
                    ("agent.json", "agent configuration"),
                ] {
                    let action = if result.files[name] == "replaced" {
                        "Replaced"
                    } else {
                        "Created"
                    };
                    text.push_str(&format!(
                        "{action} {label}: {}\n",
                        result.state.join(name).display()
                    ));
                }
                Ok(text)
            }
            #[cfg(not(unix))]
            {
                let _ = (args, json);
                Err("private node initialization requires Unix".into())
            }
        }
    }
}
