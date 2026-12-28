use crate::{
    Error,
    cli::{ConnectionArgs, MissionCommand},
};
use aster_agent::proto::aster::application::v1alpha1 as api;
use aster_mesh::{Scope, Topic};
use buffa::Message as _;
use connectrpc::client::{ClientConfig, HttpClient};
use std::{fs::File, io::Read, path::Path, time::Duration};
use zeroize::Zeroizing;

pub(super) fn run(command: MissionCommand, json: bool) -> Result<String, Error> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(execute(command, json))
}

async fn execute(command: MissionCommand, json: bool) -> Result<String, Error> {
    match command {
        MissionCommand::Revoke {
            connection,
            subject,
            generation,
        } => {
            let request = api::PublishRevocationRequest {
                subject: node_id(&subject)?,
                generation: generation.get(),
                ..Default::default()
            };
            let (client, timeout) = client(&connection)?;
            let response = tokio::time::timeout(timeout, client.publish_revocation(request))
                .await
                .map_err(|_| "request timed out; retry the same subject and generation")?
                .map_err(|error| format!("mission revoke failed: {:?}", error.code))?
                .into_owned();
            report(
                &response.transfer_id,
                response.sequence,
                response.emitted,
                response.activated,
                json,
            )
        }
        MissionCommand::Rekey {
            connection,
            signed_public_registry,
            minimum_registry_generation,
            scope,
            epoch,
            route_recipient,
            member_recipient,
            content_recipient,
        } => {
            let scope = Scope::new(scope).map_err(|_| "invalid scope")?;
            let mut recipients = Vec::new();
            for node in route_recipient {
                recipients.push(api::ScopeRekeyRecipient {
                    node: node_id(&node)?,
                    route_access: true,
                    ..Default::default()
                });
            }
            for (specs, route_access) in [(member_recipient, true), (content_recipient, false)] {
                for spec in specs {
                    let (node, topics) = spec
                        .split_once('=')
                        .ok_or("recipient must be NODE_ID=TOPIC[,TOPIC...]")?;
                    let readable_topics = topics
                        .split(',')
                        .map(|topic| Topic::new(topic).map(|topic| topic.as_str().to_owned()))
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|_| "invalid recipient topic")?;
                    recipients.push(api::ScopeRekeyRecipient {
                        node: node_id(node)?,
                        route_access,
                        readable_topics,
                        ..Default::default()
                    });
                }
            }
            if recipients.is_empty() {
                return Err("at least one recipient is required".into());
            }
            let request = api::PublishScopeRekeyRequest {
                signed_public_registry: read_registry(&signed_public_registry)?,
                minimum_registry_generation: minimum_registry_generation.get(),
                scope: scope.as_str().to_owned(),
                epoch: epoch.get(),
                recipients,
                ..Default::default()
            };
            if request.encoded_len() as usize > aster_agent::MAX_AGENT_MESSAGE_BYTES {
                return Err("rekey request exceeds the agent message limit".into());
            }
            let (client, timeout) = client(&connection)?;
            let response = tokio::time::timeout(timeout, client.publish_scope_rekey(request))
                .await
                .map_err(
                    |_| "request timed out; retry the same registry, scope, epoch, and recipients",
                )?
                .map_err(|error| format!("mission rekey failed: {:?}", error.code))?
                .into_owned();
            report(
                &response.transfer_id,
                response.sequence,
                response.emitted,
                response.activated,
                json,
            )
        }
        _ => Err("not a live mission command".into()),
    }
}

fn client(
    connection: &ConnectionArgs,
) -> Result<(api::AsterApplicationServiceClient<HttpClient>, Duration), Error> {
    if !connection.address.ip().is_loopback() {
        return Err("the agent address must be loopback".into());
    }
    let timeout = Duration::from_secs(connection.timeout.get());
    let file = File::from(
        rustix::fs::open(
            &connection.token_file,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|_| "cannot open token file")?,
    );
    if !file.metadata()?.is_file() {
        return Err("token file must be a regular file".into());
    }
    let mut token = Zeroizing::new(Vec::new());
    file.take(259)
        .read_to_end(&mut token)
        .map_err(|_| "cannot read token file")?;
    if token.len() > 258 {
        return Err("token file exceeds 258 bytes".into());
    }
    while matches!(token.last(), Some(b'\n' | b'\r')) {
        token.pop();
    }
    aster_agent::ClientToken::from_bytes(token.to_vec()).map_err(|_| "invalid API token")?;
    let text = Zeroizing::new(format!(
        "Bearer {}",
        std::str::from_utf8(&token).map_err(|_| "invalid API token")?
    ));
    let mut header = http::HeaderValue::from_str(&text).map_err(|_| "invalid API token")?;
    header.set_sensitive(true);
    let config = ClientConfig::new(format!("http://{}", connection.address).parse()?)
        .with_default_header(http::header::AUTHORIZATION, header)
        .with_default_timeout(timeout)
        .with_default_max_message_size(aster_agent::MAX_AGENT_RESPONSE_PROTO_BYTES as usize)
        .with_default_element_memory_limit(aster_agent::MAX_AGENT_ELEMENT_MEMORY_BYTES);
    Ok((
        api::AsterApplicationServiceClient::new(HttpClient::plaintext(), config),
        timeout,
    ))
}

fn read_registry(path: &Path) -> Result<Vec<u8>, Error> {
    let file = File::from(rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?);
    if !file.metadata()?.is_file() {
        return Err("registry must be a regular file".into());
    }
    let mut bytes = Vec::new();
    file.take(aster_agent::MAX_AGENT_MESSAGE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > aster_agent::MAX_AGENT_MESSAGE_BYTES {
        return Err("registry is empty or exceeds the agent message limit".into());
    }
    Ok(bytes)
}

fn node_id(value: &str) -> Result<Vec<u8>, Error> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("mission node ID must contain 64 hexadecimal characters".into());
    }
    (0..64)
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).map_err(Into::into))
        .collect()
}

fn report(
    id: &[u8],
    sequence: u64,
    emitted: bool,
    activated: u64,
    json: bool,
) -> Result<String, Error> {
    if id.len() != 32 || sequence == 0 {
        return Err("agent returned an invalid control result".into());
    }
    let transfer_id: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
    if json {
        Ok(format!(
            "{}\n",
            serde_json::json!({"transfer_id": transfer_id, "sequence": sequence, "emitted": emitted, "activated": activated})
        ))
    } else {
        Ok(format!(
            "{} control {transfer_id} (sequence {sequence}, activated {activated})\n",
            if emitted { "Published" } else { "Recovered" }
        ))
    }
}
