use crate::auth::Token;
use crate::blob_publish::Publication as BlobPublication;
use crate::blob_read::Read as BlobRead;
use crate::blob_status::Status as BlobStatus;
use crate::publish::Publication;
use crate::query::Query;
use crate::subscribe::Subscription;
use std::{
    ffi::OsString,
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    time::Duration,
};

pub const HELP: &str = "Usage: asterctl [OPTIONS] [COMMAND [ARGS...]]
       asterctl --help

Introspect and control Aster nodes through a running Aster agent.

COMMANDS:
  status            Display node status (default)
  mission           Manage missions
  peer              Manage configured peers
  publish           Publish a journaled numbered Event
  client-status     Observe Event client ownership without takeover
  publication-reconstruct  Explicit partial recovery into a new journal after loss
  publication-recover  Recover journaled operations
  publication-show  Inspect one original journaled intent; --sequence N
  publication-retry Retry a journaled intent; --sequence N
  publication-abandon  Explicitly consume an unadmitted sequence; --sequence N
  publication-ack   Compact an applied committed result; --sequence N
                    Recovery/retry/abandon/ack reuse the journal and client ID
  blob              Publish, read, or inspect Blobs; see blob --help
  query             Query stored Events
  subscribe         Create an Event subscription
  subscriptions     List Event subscriptions
  unsubscribe       Remove an Event subscription

OPTIONS:
  -h, --host IP          Loopback agent IP address (default: 127.0.0.1)
  -p, --port PORT        Aster node RPC port (default: 8181)
      --timeout SECONDS Client RPC timeout, 1–86400 seconds
                        Default: 10; Blob publish/read: 900
                        Agent-side deadlines may be shorter (currently at most 15m)
  -j, --json             Print output in JSON (when possible)
  -t, --token TOKEN      Aster node API token as plain text
      --token-file PATH  Read the agent API token from a file
      --system           Use /var/lib/aster for automatic paths
      --help             Show this help

Event client defaults:
  A UUID v4 is saved in $XDG_DATA_HOME/aster/asterctl/client-id.
  Journals use $XDG_DATA_HOME/aster/asterctl/<client_id>/<host>_<port>/journal.redb.
  If XDG_DATA_HOME is unset, empty, or relative, use $HOME/.local/share.
  The API token defaults to $XDG_DATA_HOME/aster/keys/api-token.
  --token TOKEN (-t) or --token-file PATH overrides the default token file.
  --client-id ID and --journal PATH override these defaults on Event commands.
";

pub const BLOB_HELP: &str = "Usage: asterctl [OPTIONS] blob COMMAND [ARGS...]

COMMANDS:
  publish  Publish a file as a Blob
  read     Read a Blob to a new file
  status   Inspect a Blob and optional receiver save progress

Use blob COMMAND --help for command options.
Global options: see asterctl --help.
";

#[derive(Debug, PartialEq)]
pub enum TokenSource {
    Automatic { system: bool },
    Plain(Token),
    File(PathBuf),
}

#[derive(Debug, PartialEq)]
pub struct Options {
    pub host: IpAddr,
    pub port: u16,
    pub timeout: Duration,
    pub json: bool,
    pub token: TokenSource,
}

#[derive(Debug, PartialEq)]
pub enum Command {
    Help,
    PublishHelp,
    BlobHelp,
    BlobPublishHelp,
    BlobReadHelp,
    BlobStatusHelp,
    BlobInterestsHelp,
    QueryHelp,
    SubscribeHelp,
    SubscriptionsHelp,
    UnsubscribeHelp,
    MissionHelp,
    PeerHelp,
    Peer(Options, crate::peer::Action),
    MissionList(Options),
    Status(Options),
    Subscriptions(Options),
    Unsubscribe(Options, Vec<u8>, crate::journal::Identity),
    Publish(Options, Box<Publication>),
    PublicationAction(
        Options,
        crate::journal::Identity,
        crate::journal::Action,
        Option<u64>,
    ),
    BlobPublish(Options, Box<BlobPublication>),
    BlobRead(Options, BlobRead),
    BlobStatus(Options, BlobStatus),
    BlobInterests(Options, crate::blob_interests::Action),
    Query(Options, Query),
    Subscribe(Options, Subscription),
}

pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Command, String> {
    let mut host = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let mut port = 8181;
    let mut timeout = crate::client::DEFAULT_TIMEOUT;
    let mut timeout_explicit = false;
    let mut json = false;
    let mut system = false;
    let mut token = None;
    let mut status = false;
    let mut mission_list = false;
    let mut peer_words: Option<Vec<String>> = None;
    let mut subscriptions = false;
    let mut unsubscribe = false;
    let mut subscription_id = None;
    let mut publication: Option<Publication> = None;
    let mut journal_action = None;
    let mut journal_identity = crate::journal::Identity::default();
    let mut sequence = None;
    let mut blob_publication: Option<BlobPublication> = None;
    let mut blob_read: Option<BlobRead> = None;
    let mut blob_status: Option<BlobStatus> = None;
    let mut blob_interests: Option<Vec<String>> = None;
    let mut query: Option<Query> = None;
    let mut subscription: Option<Subscription> = None;
    let mut positional = false;
    let mut command_options = std::collections::HashSet::new();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let arg = arg.to_str().ok_or("invalid argument; see --help")?;
        if !arg.starts_with('-')
            && let Some(words) = peer_words.as_mut()
        {
            words.push(arg.to_owned());
            continue;
        }
        if journal_action.is_some() && !arg.starts_with('-') {
            return Err("publication journal commands accept options only; see --help".into());
        }
        if (positional || !arg.starts_with('-'))
            && let Some(words) = blob_interests.as_mut()
        {
            words.push(arg.to_owned());
            continue;
        }
        if unsubscribe && !arg.starts_with('-') {
            if subscription_id.is_some() {
                return Err("unsubscribe accepts exactly one SUBSCRIPTION_ID".into());
            }
            subscription_id = Some(
                crate::validation::identity(arg)
                    .ok_or("SUBSCRIPTION_ID must be a Base64 32-byte ID")?,
            );
            continue;
        }
        if positional
            || (!arg.starts_with('-') && (publication.is_some() || subscription.is_some()))
        {
            if let Some(publication) = &mut publication {
                publication.set_message(arg)?;
            } else if let Some(subscription) = &mut subscription {
                subscription.set_topic(arg)?;
            } else {
                return Err("unexpected argument; see --help".into());
            }
            continue;
        }
        let (name, inline) = arg
            .split_once('=')
            .map_or((arg, None), |(name, value)| (name, Some(value)));
        match name {
            "--name" | "--endpoint" | "--public-key" if peer_words.is_some() => {
                let value = text_option_value(name, inline, &mut args)?;
                peer_words
                    .as_mut()
                    .unwrap()
                    .extend([name.to_owned(), value]);
            }
            "--system" if inline.is_none() => system = true,
            "--help" => {
                if inline.is_some() {
                    return Err("--help does not take a value".into());
                }
                return Ok(if peer_words.is_some() {
                    Command::PeerHelp
                } else if mission_list {
                    Command::MissionHelp
                } else if blob_interests.is_some() {
                    Command::BlobInterestsHelp
                } else if publication.is_some() {
                    Command::PublishHelp
                } else if blob_publication.is_some() {
                    Command::BlobPublishHelp
                } else if blob_read.is_some() {
                    Command::BlobReadHelp
                } else if blob_status.is_some() {
                    Command::BlobStatusHelp
                } else if query.is_some() {
                    Command::QueryHelp
                } else if subscription.is_some() {
                    Command::SubscribeHelp
                } else if unsubscribe {
                    Command::UnsubscribeHelp
                } else if subscriptions {
                    Command::SubscriptionsHelp
                } else {
                    Command::Help
                });
            }
            "publication-show"
            | "publication-reconstruct"
            | "publication-recover"
            | "publication-retry"
            | "publication-abandon"
            | "publication-ack"
            | "client-status"
                if inline.is_none()
                    && !status
                    && !subscriptions
                    && !unsubscribe
                    && publication.is_none()
                    && query.is_none()
                    && subscription.is_none()
                    && blob_publication.is_none()
                    && blob_read.is_none()
                    && journal_action.is_none() =>
            {
                journal_action = Some(match name {
                    "client-status" => crate::journal::Action::ClientStatus,
                    "publication-reconstruct" => crate::journal::Action::Reconstruct,
                    "publication-recover" => crate::journal::Action::Recover,
                    "publication-show" => crate::journal::Action::Show,
                    "publication-retry" => crate::journal::Action::Retry,
                    "publication-abandon" => crate::journal::Action::Abandon,
                    "publication-ack" => crate::journal::Action::Acknowledge,
                    _ => unreachable!(),
                });
            }
            "--journal" | "--client-id"
                if journal_action.is_some() || subscription.is_some() || unsubscribe =>
            {
                if !command_options.insert(name.to_owned()) {
                    return Err(format!("{name} must not be repeated"));
                }
                if name == "--journal" {
                    let value = option_value(name, inline, &mut args)?;
                    if value.is_empty() {
                        return Err("publication journal path must not be empty".into());
                    }
                    journal_identity.path = value.into();
                } else {
                    journal_identity
                        .set_option(name, text_option_value(name, inline, &mut args)?)?;
                }
            }
            "--sequence" if journal_action.is_some() => {
                if sequence.is_some() {
                    return Err("--sequence must not be repeated".into());
                }
                let value = text_option_value(name, inline, &mut args)?;
                sequence = Some(
                    value
                        .parse::<u64>()
                        .ok()
                        .filter(|n| *n > 0 && value.bytes().all(|b| b.is_ascii_digit()))
                        .ok_or("sequence must be a positive integer")?,
                );
            }
            "unsubscribe"
                if inline.is_none()
                    && !status
                    && publication.is_none()
                    && blob_publication.is_none()
                    && blob_read.is_none()
                    && blob_status.is_none()
                    && query.is_none()
                    && subscription.is_none()
                    && !subscriptions
                    && !unsubscribe =>
            {
                unsubscribe = true;
            }
            "subscriptions"
                if inline.is_none()
                    && !status
                    && publication.is_none()
                    && blob_publication.is_none()
                    && blob_read.is_none()
                    && blob_status.is_none()
                    && query.is_none()
                    && subscription.is_none()
                    && !subscriptions
                    && !unsubscribe =>
            {
                subscriptions = true;
            }
            "peer"
                if inline.is_none()
                    && !status
                    && !subscriptions
                    && !unsubscribe
                    && publication.is_none()
                    && blob_publication.is_none()
                    && blob_read.is_none()
                    && blob_status.is_none()
                    && query.is_none()
                    && subscription.is_none()
                    && journal_action.is_none()
                    && blob_interests.is_none() =>
            {
                status = true;
                peer_words = Some(Vec::new());
            }
            "status" | "mission"
                if inline.is_none()
                    && !status
                    && publication.is_none()
                    && blob_publication.is_none()
                    && blob_read.is_none()
                    && blob_status.is_none()
                    && query.is_none()
                    && subscription.is_none()
                    && !subscriptions
                    && !unsubscribe =>
            {
                status = true;
                if name == "mission" {
                    match args.next().as_deref().and_then(|value| value.to_str()) {
                        Some("list") => mission_list = true,
                        None | Some("--help") => return Ok(Command::MissionHelp),
                        _ => return Err("expected mission list; see mission --help".into()),
                    }
                }
            }
            "publish"
                if inline.is_none()
                    && !status
                    && publication.is_none()
                    && blob_publication.is_none()
                    && blob_read.is_none()
                    && blob_status.is_none()
                    && query.is_none()
                    && subscription.is_none()
                    && !subscriptions
                    && !unsubscribe =>
            {
                publication = Some(Publication::default())
            }
            "blob"
                if inline.is_none()
                    && !status
                    && publication.is_none()
                    && blob_publication.is_none()
                    && blob_read.is_none()
                    && blob_status.is_none()
                    && query.is_none()
                    && subscription.is_none()
                    && !subscriptions
                    && !unsubscribe =>
            {
                match args.next().as_deref().and_then(|arg| arg.to_str()) {
                    Some("publish") => blob_publication = Some(BlobPublication::default()),
                    Some("read") => blob_read = Some(BlobRead::default()),
                    Some("status") => blob_status = Some(BlobStatus::default()),
                    Some("interests") => blob_interests = Some(vec!["interests".into()]),
                    Some("--help") => return Ok(Command::BlobHelp),
                    _ => return Err("expected a Blob command; see blob --help".into()),
                }
            }
            "query"
                if inline.is_none()
                    && !status
                    && publication.is_none()
                    && blob_publication.is_none()
                    && blob_read.is_none()
                    && blob_status.is_none()
                    && query.is_none()
                    && subscription.is_none()
                    && !subscriptions
                    && !unsubscribe =>
            {
                query = Some(Query::default())
            }
            "subscribe"
                if inline.is_none()
                    && !status
                    && publication.is_none()
                    && blob_publication.is_none()
                    && blob_read.is_none()
                    && blob_status.is_none()
                    && query.is_none()
                    && subscription.is_none()
                    && !subscriptions
                    && !unsubscribe =>
            {
                subscription = Some(Subscription::default())
            }
            "--" if inline.is_none() && (publication.is_some() || subscription.is_some()) => {
                positional = true
            }
            "-j" | "--json" => {
                if inline.is_some() {
                    return Err(format!("{name} does not take a value"));
                }
                json = true;
            }
            "-h" | "--host" | "-p" | "--port" | "--timeout" | "-t" | "--token" | "--token-file" => {
                let value = option_value(name, inline, &mut args)?;
                match name {
                    "-h" | "--host" => {
                        host = value
                            .to_str()
                            .and_then(|s| s.parse().ok())
                            .ok_or("host must be an IPv4 or IPv6 address")?;
                    }
                    "-p" | "--port" => {
                        port = value
                            .to_str()
                            .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
                            .and_then(|s| s.parse().ok())
                            .filter(|p| *p != 0)
                            .ok_or("port must be an integer from 1 to 65535")?;
                    }
                    "--timeout" => {
                        let seconds = value
                            .to_str()
                            .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
                            .and_then(|s| s.parse::<u64>().ok())
                            .filter(|s| (1..=86400).contains(s))
                            .ok_or("timeout must be an integer from 1 to 86400 seconds")?;
                        timeout = Duration::from_secs(seconds);
                        timeout_explicit = true;
                    }
                    _ => {
                        if token.is_some() {
                            return Err("specify exactly one of --token or --token-file".into());
                        }
                        token = Some(if name == "--token-file" {
                            if value.is_empty() {
                                return Err("token file path must not be empty".into());
                            }
                            TokenSource::File(value.into())
                        } else {
                            TokenSource::Plain(Token::parse(
                                value.into_string().map_err(|_| "token must be ASCII")?,
                            )?)
                        });
                    }
                }
            }
            "--topic" | "--scope" | "--priority" | "--logical-key" | "--predecessor"
            | "--ttl-ms" | "--tombstone" | "--journal" | "--client-id"
                if publication.is_some() =>
            {
                if !command_options.insert(name.to_owned()) {
                    return Err(format!("{name} must not be repeated"));
                }
                let publication = publication.as_mut().expect("publish command");
                if name == "--tombstone" {
                    if inline.is_some() {
                        return Err("--tombstone does not take a value".into());
                    }
                    publication.request.tombstone = true;
                } else if name == "--journal" {
                    let value = option_value(name, inline, &mut args)?;
                    if value.is_empty() {
                        return Err("publication journal path must not be empty".into());
                    }
                    publication.identity.path = value.into();
                } else {
                    let value = text_option_value(name, inline, &mut args)?;
                    publication.set_option(name, value)?;
                }
            }
            "--file" if blob_publication.is_some() => {
                if !command_options.insert(name.to_owned()) {
                    return Err(format!("{name} must not be repeated"));
                }
                let value = option_value(name, inline, &mut args)?;
                blob_publication
                    .as_mut()
                    .expect("Blob publish command")
                    .set_file(value.into())?;
            }
            "--wait" if blob_publication.is_some() => {
                if inline.is_some() {
                    return Err("--wait does not take a value".into());
                }
                if !command_options.insert(name.to_owned()) {
                    return Err("--wait must not be repeated".into());
                }
                blob_publication
                    .as_mut()
                    .expect("Blob publish command")
                    .set_wait();
            }
            "--remote-progress" if blob_publication.is_some() => {
                if inline.is_some() {
                    return Err("--remote-progress does not take a value".into());
                }
                if !command_options.insert(name.to_owned()) {
                    return Err("--remote-progress must not be repeated".into());
                }
                blob_publication
                    .as_mut()
                    .expect("Blob publish command")
                    .set_remote_progress();
            }
            "--topic"
            | "--scope"
            | "--priority"
            | "--media-type"
            | "--schema-id"
            | "--ttl-ms"
            | "--operation-key"
            | "--progress"
            | "--remote-progress-interval"
            | "--remote-progress-ttl-ms"
            | "--remote-progress-timeout"
                if blob_publication.is_some() =>
            {
                if !command_options.insert(name.to_owned()) {
                    return Err(format!("{name} must not be repeated"));
                }
                let value = text_option_value(name, inline, &mut args)?;
                blob_publication
                    .as_mut()
                    .expect("Blob publish command")
                    .set_option(name, value)?;
            }
            "--output" if blob_read.is_some() => {
                if !command_options.insert(name.to_owned()) {
                    return Err(format!("{name} must not be repeated"));
                }
                let value = option_value(name, inline, &mut args)?;
                blob_read
                    .as_mut()
                    .expect("Blob read command")
                    .set_output(value.into())?;
            }
            "--id" | "--topic" | "--scope" | "--progress" if blob_read.is_some() => {
                if !command_options.insert(name.to_owned()) {
                    return Err(format!("{name} must not be repeated"));
                }
                let value = text_option_value(name, inline, &mut args)?;
                blob_read
                    .as_mut()
                    .expect("Blob read command")
                    .set_option(name, value)?;
            }
            "--wait" if blob_status.is_some() => {
                if inline.is_some() {
                    return Err("--wait does not take a value".into());
                }
                if !command_options.insert(name.to_owned()) {
                    return Err("--wait must not be repeated".into());
                }
                blob_status
                    .as_mut()
                    .expect("Blob status command")
                    .set_wait();
            }
            "--remote-progress" if blob_status.is_some() => {
                if inline.is_some() {
                    return Err("--remote-progress does not take a value".into());
                }
                if !command_options.insert(name.to_owned()) {
                    return Err("--remote-progress must not be repeated".into());
                }
                blob_status
                    .as_mut()
                    .expect("Blob status command")
                    .set_remote_progress();
            }
            "--publication-id"
            | "--topic"
            | "--scope"
            | "--poll-ms"
            | "--remote-progress-interval"
            | "--remote-progress-ttl-ms"
            | "--remote-progress-timeout"
                if blob_status.is_some() =>
            {
                if !command_options.insert(name.to_owned()) {
                    return Err(format!("{name} must not be repeated"));
                }
                let value = text_option_value(name, inline, &mut args)?;
                blob_status
                    .as_mut()
                    .expect("Blob status command")
                    .set_option(name, value)?;
            }
            "--topic" | "--scope" | "--publisher" | "--logical-key" | "--limit"
                if query.is_some() =>
            {
                if !command_options.insert(name.to_owned()) {
                    return Err(format!("{name} must not be repeated"));
                }
                let value = text_option_value(name, inline, &mut args)?;
                query
                    .as_mut()
                    .expect("query command")
                    .set_option(name, value)?;
            }
            "--scope" | "--operation-key" if subscription.is_some() => {
                if !command_options.insert(name.to_owned()) {
                    return Err(format!("{name} must not be repeated"));
                }
                let value = text_option_value(name, inline, &mut args)?;
                subscription
                    .as_mut()
                    .expect("subscribe command")
                    .set_option(name, value)?;
            }
            _ => return Err("unknown argument or command; see --help".into()),
        }
    }
    if !host.is_loopback() {
        return Err(
            "host must be a loopback IPv4 or IPv6 address; plaintext RPC is local-only".into(),
        );
    }
    if let Some(publication) = &publication {
        publication.validate()?;
    }
    if let Some(publication) = &blob_publication {
        publication.validate()?;
    }
    if let Some(read) = &blob_read {
        read.validate()?;
    }
    if let Some(status) = &blob_status {
        status.validate()?;
    }
    if let Some(subscription) = &subscription {
        subscription.validate()?;
        journal_identity.validate()?;
    }
    if unsubscribe {
        journal_identity.validate()?;
    }
    if unsubscribe && subscription_id.is_none() {
        return Err("SUBSCRIPTION_ID is required; see unsubscribe --help".into());
    }
    if !timeout_explicit && (blob_publication.is_some() || blob_read.is_some()) {
        timeout = crate::client::BLOB_TRANSFER_DEFAULT_TIMEOUT;
    }
    if let Some(action) = journal_action {
        journal_identity.validate()?;
        if matches!(
            action,
            crate::journal::Action::Reconstruct
                | crate::journal::Action::Recover
                | crate::journal::Action::ClientStatus
        ) {
            if sequence.is_some() {
                return Err("this publication command does not take --sequence".into());
            }
        } else if sequence.is_none() {
            return Err("--sequence is required".into());
        }
    }
    let blob_interests = blob_interests
        .map(crate::blob_interests::parse)
        .transpose()?;
    journal_identity.system = system;
    if let Some(publication) = &mut publication {
        publication.identity.system = system;
    }
    let options = Options {
        host,
        port,
        timeout,
        json,
        token: token.unwrap_or(TokenSource::Automatic { system }),
    };
    Ok(if let Some(words) = peer_words {
        if words.is_empty() {
            Command::PeerHelp
        } else {
            Command::Peer(options, crate::peer::parse(words)?)
        }
    } else if let Some(action) = blob_interests {
        Command::BlobInterests(options, action)
    } else if let Some(action) = journal_action {
        Command::PublicationAction(options, journal_identity, action, sequence)
    } else if let Some(publication) = publication {
        Command::Publish(options, Box::new(publication))
    } else if let Some(publication) = blob_publication {
        Command::BlobPublish(options, Box::new(publication))
    } else if let Some(read) = blob_read {
        Command::BlobRead(options, read)
    } else if let Some(status) = blob_status {
        Command::BlobStatus(options, status)
    } else if let Some(query) = query {
        Command::Query(options, query)
    } else if let Some(mut subscription) = subscription {
        subscription.identity = journal_identity;
        Command::Subscribe(options, subscription)
    } else if let Some(id) = subscription_id {
        Command::Unsubscribe(options, id, journal_identity)
    } else if mission_list {
        Command::MissionList(options)
    } else if subscriptions {
        Command::Subscriptions(options)
    } else {
        Command::Status(options)
    })
}

fn option_value(
    name: &str,
    inline: Option<&str>,
    args: &mut impl Iterator<Item = OsString>,
) -> Result<OsString, String> {
    match inline {
        Some(value) if name.starts_with("--") => Ok(OsString::from(value)),
        Some(_) => Err(format!("use a separate value after {name}")),
        None => args
            .next()
            .ok_or_else(|| format!("{name} requires a value")),
    }
}

fn text_option_value(
    name: &str,
    inline: Option<&str>,
    args: &mut impl Iterator<Item = OsString>,
) -> Result<String, String> {
    option_value(name, inline, args)?
        .into_string()
        .map_err(|_| format!("{name} value must be UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arguments(args: &[&str]) -> Result<Command, String> {
        raw_arguments(&[&["--token-file", "/tmp/asterctl-fixture-token"][..], args].concat())
    }

    fn raw_arguments(args: &[&str]) -> Result<Command, String> {
        parse(args.iter().map(OsString::from))
    }

    #[test]
    fn rejects_non_loopback_hosts_for_every_command() {
        for command in ["status", "publish", "query", "subscribe"] {
            for host in [
                "0.0.0.0",
                "192.0.2.1",
                "::",
                "2001:db8::1",
                "::ffff:127.0.0.1",
            ] {
                let error = arguments(&[command, "--host", host]).unwrap_err();
                assert!(error.contains("loopback"), "{command} {host}: {error}");
            }
        }
        for host in ["127.0.0.1", "127.0.0.2", "::1"] {
            assert!(arguments(&["status", "--host", host]).is_ok());
        }
    }

    #[test]
    fn status_defaults_to_local_agent() {
        for args in [&["status"][..], &[]] {
            assert_eq!(
                arguments(args),
                Ok(Command::Status(Options {
                    host: "127.0.0.1".parse().unwrap(),
                    port: 8181,
                    timeout: Duration::from_secs(10),
                    json: false,
                    token: TokenSource::File("/tmp/asterctl-fixture-token".into()),
                }))
            );
        }
    }

    #[test]
    fn blob_transfer_gets_a_long_bounded_default_but_honors_explicit_timeout() {
        let parse_publish = |timeout: Option<&str>| {
            let mut args = vec![
                "blob",
                "publish",
                "--file=/tmp/blob",
                "--topic=imagery.maps",
                "--scope=mission/team/alpha",
                "--operation-key=test",
            ];
            if let Some(timeout) = timeout {
                args.extend(["--timeout", timeout]);
            }
            let Command::BlobPublish(options, _) = arguments(&args).unwrap() else {
                panic!("Blob publish command")
            };
            options.timeout
        };
        assert_eq!(
            parse_publish(None),
            crate::client::BLOB_TRANSFER_DEFAULT_TIMEOUT
        );
        assert_eq!(parse_publish(Some("7")), Duration::from_secs(7));
    }

    #[test]
    fn blob_progress_defaults_to_auto_and_accepts_only_documented_modes() {
        for (value, expected) in [
            (None, crate::progress::ProgressMode::Auto),
            (Some("auto"), crate::progress::ProgressMode::Auto),
            (Some("always"), crate::progress::ProgressMode::Always),
            (Some("never"), crate::progress::ProgressMode::Never),
        ] {
            let mut args = vec![
                "blob",
                "publish",
                "--file=/tmp/blob",
                "--topic=imagery.maps",
                "--scope=mission/team/alpha",
                "--operation-key=test",
            ];
            if let Some(value) = value {
                args.extend(["--progress", value]);
            }
            let Command::BlobPublish(_, publication) = arguments(&args).unwrap() else {
                panic!("Blob publish command")
            };
            assert_eq!(publication.progress, expected);
        }

        for value in ["", "sometimes", "ALWAYS"] {
            assert!(
                arguments(&[
                    "blob",
                    "read",
                    "--id=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "--topic=x",
                    "--scope=x",
                    "--output=/tmp/blob",
                    "--progress",
                    value,
                ])
                .is_err()
            );
        }
        assert!(arguments(&["status", "--progress=always"]).is_err());
    }

    #[test]
    fn accepts_short_and_long_flags_around_status() {
        for args in [
            vec!["-h", "::1", "-p", "8189", "status", "-j"],
            vec!["status", "--host", "::1", "--port", "8189", "--json"],
            vec!["--host=::1", "status", "--port=8189", "--json"],
            vec!["--host=::1", "--port=8189", "--json"],
        ] {
            assert_eq!(
                arguments(&args),
                Ok(Command::Status(Options {
                    host: "::1".parse().unwrap(),
                    port: 8189,
                    timeout: Duration::from_secs(10),
                    json: true,
                    token: TokenSource::File("/tmp/asterctl-fixture-token".into()),
                }))
            );
        }
    }

    #[test]
    fn help_is_long_only() {
        assert_eq!(arguments(&["--help"]), Ok(Command::Help));
        assert_eq!(arguments(&["status", "--help"]), Ok(Command::Help));
        assert!(arguments(&["-h"]).is_err());
    }

    #[test]
    fn accepts_each_approved_token_source() {
        for args in [
            vec!["status", "-t", "asterctl-test-token-00000000000000"],
            vec!["--token", "asterctl-test-token-00000000000000", "status"],
            vec!["status", "--token=asterctl-test-token-00000000000000"],
            vec!["--token-file", "/tmp/asterctl-fixture-token", "status"],
            vec!["status", "--token-file=/tmp/asterctl-fixture-token"],
        ] {
            assert!(raw_arguments(&args).is_ok(), "token source rejected");
        }
    }

    #[test]
    fn rejects_ambiguous_and_invalid_token_sources_without_echoing_values() {
        for args in [
            vec!["status", "--token", "invalid-secret"],
            vec!["status", "--token"],
            vec!["status", "--token-file"],
            vec!["status", "--token-file="],
            vec!["status", "--token-file", "a", "--token-file", "b"],
            vec![
                "status",
                "-t",
                "asterctl-test-token-00000000000000",
                "--token-file",
                "a",
            ],
        ] {
            let error = raw_arguments(&args).unwrap_err();
            assert!(!error.contains("invalid-secret"));
            assert!(!error.contains("asterctl-test-token-00000000000000"));
        }
        assert!(raw_arguments(&["status"]).is_ok());
        assert!(raw_arguments(&[]).is_ok());
        assert!(raw_arguments(&["--json"]).is_ok());
        assert_eq!(raw_arguments(&["--help"]), Ok(Command::Help));
    }

    #[test]
    fn rejects_invalid_commands_addresses_ports_and_options() {
        for args in [
            vec!["publish"],
            vec!["status", "status"],
            vec!["status", "--unknown"],
            vec!["status", "--host"],
            vec!["status", "--host", "127.0.0.1:8181"],
            vec!["status", "--host", "http://127.0.0.1"],
            vec!["status", "--host", "localhost"],
            vec!["status", "--port"],
            vec!["status", "--port", "0"],
            vec!["status", "--port", "65536"],
            vec!["status", "--port", "-1"],
            vec!["status", "--port", "+8181"],
            vec!["status", "--port", "port"],
            vec!["status", "--json=true"],
        ] {
            assert!(arguments(&args).is_err(), "accepted {args:?}");
        }
    }

    #[test]
    fn publish_validates_required_fields_and_byte_limits() {
        for args in [
            vec!["publish", "--topic=x"],
            vec!["publish", "--scope=x"],
            vec!["--topic=x", "publish", "--scope=x"],
            vec!["status", "publish"],
            vec!["publish", "--topic=x", "--scope=x", "--tombstone=false"],
        ] {
            assert!(arguments(&args).is_err());
        }
        for (option, valid, invalid) in [
            ("--topic", "a".repeat(128), "a".repeat(129)),
            ("--scope", "a".repeat(128), "a".repeat(129)),
            ("--client-id", "ї".repeat(32), "ї".repeat(33)),
            ("--logical-key", "ї".repeat(2048), "ї".repeat(2049)),
        ] {
            for (value, accepted) in [(valid, true), (invalid, false)] {
                let mut args = vec!["publish"];
                if option != "--topic" {
                    args.push("--topic=x");
                }
                if option != "--scope" {
                    args.push("--scope=x");
                }
                args.push("--journal=/tmp/asterctl-unit-journal");
                if option != "--client-id" {
                    args.push("--client-id=test");
                }
                args.extend([option, &value]);
                assert_eq!(arguments(&args).is_ok(), accepted, "{option}");
            }
        }
        for scope in ["/a", "a/", "a//b", ".", "..", "a/./b", "a/../b", "a b", "ї"] {
            assert!(arguments(&["publish", "--topic=x", "--scope", scope]).is_err());
        }
        for topic in ["", "a/b", "a b", "ї"] {
            assert!(arguments(&["publish", "--topic", topic, "--scope=x"]).is_err());
        }
    }

    #[test]
    fn publish_accepts_all_priorities_and_the_full_ttl_range() {
        for (priority, expected) in [
            ("routine", crate::api::Priority::PRIORITY_ROUTINE),
            ("priority", crate::api::Priority::PRIORITY_PRIORITY),
            ("immediate", crate::api::Priority::PRIORITY_IMMEDIATE),
            ("flash", crate::api::Priority::PRIORITY_FLASH),
        ] {
            let Command::Publish(options, publication) = arguments(&[
                "publish",
                "--topic=x",
                "--scope=mission-1/team/alpha_2",
                "--journal=/tmp/asterctl-unit-journal",
                "--client-id=test",
                "--priority",
                priority,
                "--ttl-ms=18446744073709551615",
                "--json",
                "a=b",
            ])
            .unwrap() else {
                panic!("publish command")
            };
            assert!(options.json);
            assert_eq!(publication.request.priority, expected);
            assert_eq!(publication.request.ttl_ms, Some(u64::MAX));
            assert_eq!(
                publication
                    .into_request(std::io::empty())
                    .unwrap()
                    .0
                    .payload,
                b"a=b"
            );
        }
    }

    #[test]
    fn rejects_blob_command_followed_by_publication_journal_command() {
        for command in ["publish", "read"] {
            assert!(
                arguments(&[
                    "blob",
                    command,
                    "publication-recover",
                    "--journal=/tmp/asterctl-unit-journal",
                    "--client-id=test",
                ])
                .is_err(),
                "{command}"
            );
        }
    }

    #[test]
    fn rejects_repeated_blob_commands() {
        assert!(
            arguments(&[
                "blob",
                "publish",
                "blob",
                "publish",
                "--file=/tmp/blob",
                "--topic=x",
                "--scope=x",
                "--operation-key=test",
            ])
            .is_err()
        );
        assert!(
            arguments(&[
                "blob",
                "read",
                "blob",
                "read",
                "--id=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "--topic=x",
                "--scope=x",
                "--output=/tmp/blob",
            ])
            .is_err()
        );
    }

    #[test]
    fn blob_status_requires_exact_selector() {
        let valid = [
            "blob",
            "status",
            "--publication-id=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "--topic=imagery.maps",
            "--scope=mission/team/alpha",
        ];
        assert!(matches!(arguments(&valid), Ok(Command::BlobStatus(_, _))));

        for omitted in ["--publication-id", "--topic", "--scope"] {
            let args: Vec<_> = valid
                .iter()
                .copied()
                .filter(|value| !value.starts_with(omitted))
                .collect();
            assert!(arguments(&args).is_err(), "accepted missing {omitted}");
        }
        assert!(
            arguments(&[
                "blob",
                "status",
                "--publication-id=AA==",
                "--topic=imagery.maps",
                "--scope=mission/team/alpha",
            ])
            .is_err()
        );
        assert!(
            arguments(&[
                "blob",
                "status",
                "--publication-id=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "--topic=imagery.maps",
                "--scope=mission/team/alpha",
            ])
            .is_err()
        );
    }

    #[test]
    fn blob_status_poll_range_is_100_through_60000() {
        for poll_ms in ["100", "60000"] {
            assert!(
                arguments(&[
                    "blob",
                    "status",
                    "--publication-id=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                    "--topic=imagery.maps",
                    "--scope=mission/team/alpha",
                    "--wait",
                    "--poll-ms",
                    poll_ms,
                ])
                .is_ok()
            );
        }
        for poll_ms in ["0", "99", "60001", "invalid"] {
            assert!(
                arguments(&[
                    "blob",
                    "status",
                    "--publication-id=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                    "--topic=imagery.maps",
                    "--scope=mission/team/alpha",
                    "--wait",
                    "--poll-ms",
                    poll_ms,
                ])
                .is_err(),
                "accepted poll interval {poll_ms}"
            );
        }
        assert!(
            arguments(&[
                "blob",
                "status",
                "--publication-id=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "--topic=imagery.maps",
                "--scope=mission/team/alpha",
                "--poll-ms=1000",
            ])
            .is_err()
        );
    }

    #[test]
    fn blob_status_poll_defaults_to_1000() {
        let Command::BlobStatus(_, status) = arguments(&[
            "blob",
            "status",
            "--publication-id=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "--topic=imagery.maps",
            "--scope=mission/team/alpha",
            "--wait",
        ])
        .unwrap() else {
            panic!("Blob status command")
        };
        let (_, wait, poll, remote_timeout) = status.into_parts();
        assert!(wait);
        assert_eq!(poll, Duration::from_millis(1_000));
        assert_eq!(remote_timeout, None);
    }

    #[test]
    fn blob_status_accepts_the_remote_progress_controls() {
        let Command::BlobStatus(_, status) = arguments(&[
            "blob",
            "status",
            "--publication-id=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "--topic=imagery.maps",
            "--scope=mission/team/alpha",
            "--remote-progress",
            "--remote-progress-interval=1",
            "--remote-progress-ttl-ms=5000",
            "--remote-progress-timeout=2",
        ])
        .unwrap() else {
            panic!("Blob status command")
        };
        let (request, wait, poll, remote_timeout) = status.into_parts();
        let remote = request
            .remote_progress_request
            .as_option()
            .expect("remote request");
        assert_eq!(remote.interval_ms, 1_000);
        assert_eq!(remote.ttl_ms, Some(5_000));
        assert!(!wait);
        assert_eq!(poll, Duration::from_secs(1));
        assert_eq!(remote_timeout, Some(Duration::from_secs(2)));
    }

    #[test]
    fn blob_publish_accepts_only_valid_remote_progress_controls() {
        let base = [
            "blob",
            "publish",
            "--file=/tmp/blob",
            "--topic=imagery.maps",
            "--scope=mission/team/alpha",
            "--operation-key=test",
        ];
        let mut valid = base.to_vec();
        valid.extend([
            "--remote-progress",
            "--remote-progress-interval=1",
            "--remote-progress-ttl-ms=5000",
            "--remote-progress-timeout=2",
            "--progress=never",
        ]);
        assert!(matches!(arguments(&valid), Ok(Command::BlobPublish(_, _))));

        for invalid in [
            vec!["--remote-progress-interval=1"],
            vec!["--remote-progress"],
            vec!["--wait"],
            vec![
                "--remote-progress",
                "--remote-progress-ttl-ms=5000",
                "--wait",
                "--remote-progress-timeout=2",
            ],
        ] {
            let mut args = base.to_vec();
            args.extend(invalid);
            assert!(arguments(&args).is_err(), "invalid arguments were accepted");
        }
    }
}

#[cfg(test)]
#[path = "tests/args_defaults.rs"]
mod defaults_tests;
