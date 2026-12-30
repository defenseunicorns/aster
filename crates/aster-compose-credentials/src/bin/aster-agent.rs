use std::{
    env,
    fs::{Metadata, OpenOptions},
    io::Read as _,
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _},
    path::{Path, PathBuf},
    process::ExitCode,
};

#[cfg(feature = "compose-btle")]
use aster_agent::config::validate_compose_btle_config_bytes;
#[cfg(all(feature = "compose-btle", target_os = "linux"))]
use aster_agent::runtime::run_customer_agent_with_credentials_and_btle_provider_factory;
use aster_agent::{
    ClientToken,
    config::ValidatedComposeAgentConfig,
    credentials::{CredentialGeneration, StartupCredentials},
    runtime::{AgentExit, wait_for_retained_runtime_cleanup},
};
#[cfg(not(feature = "compose-btle"))]
use aster_agent::{
    config::validate_compose_config_bytes,
    runtime::{TokenReloadPolicy, run_customer_agent_with_credentials},
};
#[cfg(any(not(feature = "compose-btle"), target_os = "linux"))]
use aster_agent::{
    credentials::CredentialReason,
    runtime::{AgentRuntimeError, AgentSignal},
};
#[cfg(feature = "compose-btle")]
use aster_compose_credentials::ComposeBtleRosterCredentialLoader;
use aster_compose_credentials::{
    ComposeActivation, ComposeClientToken, ComposeCredentialError, ComposeProvisioningLoader,
    read_client_token_file, validate_policy_for_activation,
};
#[cfg(feature = "compose-btle")]
use aster_host::DiscoveryCredentialArtifactProvider as _;
use sha2::{Digest as _, Sha256};

type BoxError = Box<dyn std::error::Error + Send + Sync>;
const MAX_CONFIG_BYTES: usize = 256 * 1024;

enum Invocation {
    CheckConfig(PathBuf),
    Run(PathBuf),
}

fn main() -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            eprintln!("ERROR runtime initialization failed");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(run());
    wait_for_retained_runtime_cleanup();
    match result {
        Ok(Some(exit)) => ExitCode::from(exit_code(exit)),
        Ok(None) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ERROR {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<Option<AgentExit>, BoxError> {
    std::hint::black_box(aster_compose_credentials::PROVIDER_CONTRACT);
    match parse_invocation(env::args().skip(1))? {
        Invocation::CheckConfig(path) => {
            let config = load_digest_bound_config(&path)?;
            let (credentials, mut loader) = load_compose_credentials()?;
            loader.load_with_reason(credentials.mission_load(), credentials.mission_reference())?;
            check_btle_roster_source(&config)?;
            Ok(None)
        }
        #[cfg(all(feature = "compose-btle", not(target_os = "linux")))]
        Invocation::Run(path) => {
            load_digest_bound_config(&path)?;
            Err("BTLE Compose requires Linux".into())
        }
        #[cfg(any(not(feature = "compose-btle"), target_os = "linux"))]
        Invocation::Run(path) => {
            let config = load_digest_bound_config(&path)?;
            let signals = translated_signals()?;
            #[cfg(not(feature = "compose-btle"))]
            let exit = run_customer_agent_with_credentials(
                config.into_runtime(),
                || {
                    load_compose_credentials()
                        .map_err(|_| AgentRuntimeError::Credential(CredentialReason::FileAccess))
                },
                signals,
                TokenReloadPolicy::Disabled,
            )
            .await?;
            #[cfg(all(feature = "compose-btle", target_os = "linux"))]
            let exit = run_customer_agent_with_credentials_and_btle_provider_factory(
                config.into_runtime(),
                || {
                    load_compose_credentials()
                        .map_err(|_| AgentRuntimeError::Credential(CredentialReason::FileAccess))
                },
                signals,
                || Ok(ComposeBtleRosterCredentialLoader::new()),
            )
            .await?;
            Ok(Some(exit))
        }
    }
}

fn load_digest_bound_config(path: &Path) -> Result<ValidatedComposeAgentConfig, BoxError> {
    let encoded =
        env::var("ASTER_AGENT_CONFIG_SHA256").map_err(|_| "configuration digest is required")?;
    let expected = decode_config_digest(&encoded)?;
    let bytes = read_bounded_config(path)?;
    let actual = Sha256::digest(&bytes);
    if actual[..] != expected {
        return Err("configuration digest does not match".into());
    }
    #[cfg(not(feature = "compose-btle"))]
    let config = validate_compose_config_bytes(&bytes)?;
    #[cfg(feature = "compose-btle")]
    let config = validate_compose_btle_config_bytes(&bytes)?;
    Ok(config)
}

#[cfg(not(feature = "compose-btle"))]
fn check_btle_roster_source(_config: &ValidatedComposeAgentConfig) -> Result<(), BoxError> {
    Ok(())
}

#[cfg(feature = "compose-btle")]
fn check_btle_roster_source(_config: &ValidatedComposeAgentConfig) -> Result<(), BoxError> {
    ComposeBtleRosterCredentialLoader::new()
        .load_bounded_artifact()
        .map(|_| ())
        .map_err(|_| "BTLE roster is unavailable".into())
}

fn read_bounded_config(path: &Path) -> Result<Vec<u8>, BoxError> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "configuration file is invalid")?;
    let before = file
        .metadata()
        .map_err(|_| "configuration file is invalid")?;
    if !before.is_file() || before.len() == 0 || before.len() > MAX_CONFIG_BYTES as u64 {
        return Err("configuration file is invalid".into());
    }
    let mut bytes = Vec::with_capacity(before.len() as usize + 1);
    (&mut file)
        .take(MAX_CONFIG_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "configuration file is invalid")?;
    let after = file
        .metadata()
        .map_err(|_| "configuration file is invalid")?;
    if bytes.len() > MAX_CONFIG_BYTES || !same_config_metadata(&before, &after) {
        return Err("configuration file is invalid".into());
    }
    Ok(bytes)
}

fn same_config_metadata(before: &Metadata, after: &Metadata) -> bool {
    before.is_file()
        && after.is_file()
        && before.dev() == after.dev()
        && before.ino() == after.ino()
        && before.len() == after.len()
        && before.mode() == after.mode()
        && before.uid() == after.uid()
        && before.gid() == after.gid()
        && before.nlink() == after.nlink()
        && before.mtime() == after.mtime()
        && before.mtime_nsec() == after.mtime_nsec()
        && before.ctime() == after.ctime()
        && before.ctime_nsec() == after.ctime_nsec()
}

fn decode_config_digest(encoded: &str) -> Result<[u8; 32], BoxError> {
    if encoded.len() != 64 {
        return Err("configuration digest is invalid".into());
    }
    let mut digest = [0_u8; 32];
    for (index, pair) in encoded.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        digest[index] = (digest_nibble(pair[0])? << 4) | digest_nibble(pair[1])?;
    }
    Ok(digest)
}

fn digest_nibble(byte: u8) -> Result<u8, BoxError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err("configuration digest is invalid".into()),
    }
}

fn parse_invocation(arguments: impl Iterator<Item = String>) -> Result<Invocation, BoxError> {
    let arguments = arguments.collect::<Vec<_>>();
    match arguments.as_slice() {
        [flag, path] if flag == "--check-config" => {
            Ok(Invocation::CheckConfig(PathBuf::from(path)))
        }
        [flag, path] if flag == "--config" => Ok(Invocation::Run(PathBuf::from(path))),
        _ => Err("expected exactly --config PATH or --check-config PATH".into()),
    }
}

fn load_compose_credentials() -> Result<(StartupCredentials, ComposeProvisioningLoader), BoxError> {
    load_compose_credentials_with(
        ComposeActivation::from_fixed_file,
        validate_policy_for_activation,
        read_client_token_file,
        ComposeProvisioningLoader::from_fixed_file,
    )
}

fn load_compose_credentials_with<LoadActivation, ValidatePolicy, LoadToken, LoadBundle>(
    load_activation: LoadActivation,
    validate_policy: ValidatePolicy,
    load_token: LoadToken,
    load_bundle: LoadBundle,
) -> Result<(StartupCredentials, ComposeProvisioningLoader), BoxError>
where
    LoadActivation: FnOnce() -> Result<ComposeActivation, ComposeCredentialError>,
    ValidatePolicy: FnOnce(&ComposeActivation) -> Result<(), ComposeCredentialError>,
    LoadToken: FnOnce() -> Result<ComposeClientToken, ComposeCredentialError>,
    LoadBundle:
        FnOnce(ComposeActivation) -> Result<ComposeProvisioningLoader, ComposeCredentialError>,
{
    let activation = load_activation()?;
    validate_policy(&activation)?;
    let token_envelope = load_token()?;
    let mut token_bytes = token_envelope.into_token_for_activation(&activation)?;
    let token = ClientToken::from_bytes(std::mem::take(&mut *token_bytes))?;
    let generation = CredentialGeneration::new(*activation.generation().as_bytes());
    let credentials = StartupCredentials::new(
        token,
        activation.secret_ref().clone(),
        activation.operation(),
        Some(generation),
    );
    let loader = load_bundle(activation)?;
    Ok((credentials, loader))
}

const fn exit_code(exit: AgentExit) -> u8 {
    match exit {
        AgentExit::Clean => 0,
        AgentExit::Failed(_) => 1,
        AgentExit::Forced => 2,
    }
}

#[cfg(all(unix, any(not(feature = "compose-btle"), target_os = "linux")))]
fn translated_signals() -> Result<tokio::sync::mpsc::Receiver<AgentSignal>, BoxError> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut hangup = signal(SignalKind::hangup())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let (sender, receiver) = tokio::sync::mpsc::channel(4);
    tokio::spawn(async move {
        loop {
            let translated = tokio::select! {
                received = hangup.recv() => received.map(|()| AgentSignal::Hangup),
                received = interrupt.recv() => received.map(|()| AgentSignal::Terminate),
                received = terminate.recv() => received.map(|()| AgentSignal::Terminate),
            };
            let Some(translated) = translated else {
                return;
            };
            if sender.send(translated).await.is_err() {
                return;
            }
        }
    });
    Ok(receiver)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use aster_compose_credentials::{
        ComposeCredentialError, ComposeCredentialGeneration, ComposeCredentialReason,
        encode_activation, provisioning_secret_ref,
    };
    use aster_mesh::ProvisioningLoadId;

    use super::*;

    fn activation() -> ComposeActivation {
        let generation = ComposeCredentialGeneration::new([0x41; 32]);
        let operation = ProvisioningLoadId::new([0x52; 32]);
        let secret_ref = provisioning_secret_ref(generation, [0x63; 32]).expect("reference");
        let encoded = encode_activation(generation, operation, &secret_ref).expect("activation");
        ComposeActivation::from_bytes(&encoded).expect("parsed activation")
    }

    #[test]
    fn policy_rejection_stops_before_token_and_bundle_reads() {
        let calls = RefCell::new(Vec::new());

        let result = load_compose_credentials_with(
            || {
                calls.borrow_mut().push("activation");
                Ok(activation())
            },
            |_| {
                calls.borrow_mut().push("policy");
                Err(ComposeCredentialError::new(
                    ComposeCredentialReason::InvalidPolicy,
                ))
            },
            || {
                calls.borrow_mut().push("token");
                panic!("token read after policy rejection")
            },
            |_| {
                calls.borrow_mut().push("bundle");
                panic!("bundle read after policy rejection")
            },
        );

        let error = match result {
            Err(error) => error,
            Ok(_) => panic!("policy rejection accepted"),
        };
        assert_eq!(error.to_string(), "credential policy is invalid");
        assert_eq!(*calls.borrow(), ["activation", "policy"]);
    }

    #[test]
    fn matching_policy_proceeds_to_the_token_read() {
        let calls = RefCell::new(Vec::new());

        let result = load_compose_credentials_with(
            || {
                calls.borrow_mut().push("activation");
                Ok(activation())
            },
            |_| {
                calls.borrow_mut().push("policy");
                Ok(())
            },
            || {
                calls.borrow_mut().push("token");
                Err(ComposeCredentialError::new(
                    ComposeCredentialReason::InvalidToken,
                ))
            },
            |_| {
                calls.borrow_mut().push("bundle");
                panic!("bundle read after token rejection")
            },
        );

        let error = match result {
            Err(error) => error,
            Ok(_) => panic!("token rejection accepted"),
        };
        assert_eq!(error.to_string(), "credential token is invalid");
        assert_eq!(*calls.borrow(), ["activation", "policy", "token"]);
    }
}

#[cfg(all(not(unix), any(not(feature = "compose-btle"), target_os = "linux")))]
fn translated_signals() -> Result<tokio::sync::mpsc::Receiver<AgentSignal>, BoxError> {
    let (sender, receiver) = tokio::sync::mpsc::channel(4);
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = sender.send(AgentSignal::Terminate).await;
        }
    });
    Ok(receiver)
}
