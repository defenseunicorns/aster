use crate::{Error, cli::NodeCommand};

mod init;
mod inspect;

pub(crate) fn run(
    command: NodeCommand,
    json: bool,
    paths: aster_mesh::paths::Paths,
) -> Result<String, Error> {
    match command {
        NodeCommand::PublicKey { state } => {
            let directory = state.map_or_else(|| paths.keys_directory(), Ok)?;
            let text = std::fs::read_to_string(directory.join("identity.key.pub"))?;
            let key = text.trim();
            if key.len() != 64 || !key.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err("invalid public node key".into());
            }
            if json {
                Ok(serde_json::to_string(&serde_json::json!({"public_key": key}))? + "\n")
            } else {
                Ok(format!("{key}\n"))
            }
        }
        NodeCommand::Inspect { state } => inspect::run(&state, json),
        NodeCommand::Init(args) => {
            let directory = match args.state {
                Some(path) => path,
                None => paths.keys_directory()?,
            };
            let result = init::init(&directory, args.force)?;
            if json {
                return Ok(serde_json::to_string_pretty(&serde_json::json!({
                    "state": result.state.to_string_lossy(),
                    "public_key_file": result.state.join("identity.key.pub").to_string_lossy(),
                    "files": result.files,
                }))? + "\n");
            }
            let mut text = format!(
                "{} keys directory: {}\n",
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
    }
}
