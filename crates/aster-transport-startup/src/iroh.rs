use std::{error::Error, fmt};

use aster_iroh::{IrohEndpointStartupConfig, IrohError, SecretKey};
use aster_mesh::NodeId;
use aster_node::{
    MissionExpectedPeer, NodeConfig, NodeIdentity, SelectedForwardingConfig,
    TransportNeutralNodeConfig,
};

/// Concrete native-Iroh configuration retained by the shared startup transaction.
pub struct IrohStartup {
    pub endpoint: IrohEndpointStartupConfig,
    pub peers: Vec<MissionExpectedPeer>,
    pub forwarding: SelectedForwardingConfig,
    pub event_peer: Option<NodeId>,
}

#[derive(Debug)]
pub enum IrohStartupError {
    Configuration(&'static str),
    Identity,
    Carrier(IrohError),
}

impl fmt::Display for IrohStartupError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Configuration(message) => formatter.write_str(message),
            Self::Identity => formatter.write_str("Iroh identity is unavailable"),
            Self::Carrier(error) => write!(formatter, "{error}"),
        }
    }
}

impl Error for IrohStartupError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Carrier(error) => Some(error),
            Self::Configuration(_) | Self::Identity => None,
        }
    }
}

impl IrohStartup {
    /// Keeps the endpoint available for agent-managed transport pins, including an empty set.
    pub fn managed(
        endpoint: IrohEndpointStartupConfig,
        forwarding: SelectedForwardingConfig,
    ) -> Self {
        Self {
            endpoint,
            peers: Vec::new(),
            forwarding,
            event_peer: None,
        }
    }
    pub fn new(
        endpoint: IrohEndpointStartupConfig,
        peers: Vec<MissionExpectedPeer>,
        forwarding: SelectedForwardingConfig,
        event_peer: NodeId,
    ) -> Self {
        Self {
            endpoint,
            peers,
            forwarding,
            event_peer: Some(event_peer),
        }
    }

    pub(crate) fn validate_configuration(&self) -> Result<(), IrohStartupError> {
        self.endpoint
            .bind_policy()
            .map_err(IrohStartupError::Carrier)?;
        validate_forwarding_policy(&self.endpoint, &self.forwarding)?;
        #[cfg(feature = "nearby-discovery")]
        if self.forwarding.nearby_discovery_window().is_some() {
            return Err(IrohStartupError::Configuration(
                "nearby discovery is not supported for coordinated Iroh Event startup",
            ));
        }
        let Some(event_peer) = self.event_peer else {
            return if self.forwarding.pinned_peers().is_some() {
                Ok(())
            } else {
                Err(IrohStartupError::Configuration(
                    "managed Iroh requires a pinned peer set",
                ))
            };
        };
        let matching_event_peers = self
            .peers
            .iter()
            .filter(|peer| peer.mission == event_peer)
            .count();
        if matching_event_peers != 1 {
            return Err(IrohStartupError::Configuration(
                "Iroh Event peer must name exactly one configured peer",
            ));
        }
        Ok(())
    }

    pub(crate) fn into_node_config(
        self,
        node: TransportNeutralNodeConfig,
    ) -> Result<PreparedIrohStartup, IrohStartupError> {
        let identity = match self.forwarding.identity_file() {
            Some(path) => NodeIdentity::load_existing_file(path),
            None => NodeIdentity::load_or_create(&node.state),
        }
        .map_err(|_| IrohStartupError::Identity)?;
        let secret = identity.secret().map_err(|_| IrohStartupError::Identity)?;
        Ok(PreparedIrohStartup {
            secret,
            endpoint: self.endpoint.clone(),
            node: NodeConfig {
                state: node.state,
                bind: self.endpoint.endpoint.bind,
                mission: node.mission,
                peers: self.peers,
                mutable_interests: node.mutable_interests,
                sync_interval: node.sync_interval,
                run_for: node.run_for,
                application: node.application,
            },
            forwarding: self.forwarding,
            event_peer: self.event_peer,
        })
    }
}

fn validate_forwarding_policy(
    endpoint: &IrohEndpointStartupConfig,
    forwarding: &SelectedForwardingConfig,
) -> Result<(), IrohStartupError> {
    if endpoint.pinned_relay.as_ref() != forwarding.controlled_relay()
        || endpoint.relay_only != forwarding.controlled_relay_only()
    {
        return Err(IrohStartupError::Configuration(
            "Iroh endpoint and forwarding policies differ",
        ));
    }
    Ok(())
}

pub(crate) struct PreparedIrohStartup {
    pub(crate) secret: SecretKey,
    pub(crate) endpoint: IrohEndpointStartupConfig,
    pub(crate) node: NodeConfig,
    pub(crate) forwarding: SelectedForwardingConfig,
    pub(crate) event_peer: Option<NodeId>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use aster_iroh::{EndpointConfig, PinnedRelay};

    #[test]
    fn managed_endpoint_accepts_an_empty_peer_directory() {
        let startup = IrohStartup::managed(
            IrohEndpointStartupConfig {
                endpoint: EndpointConfig::direct(([127, 0, 0, 1], 0).into()),
                pinned_relay: None,
                relay_only: false,
            },
            SelectedForwardingConfig::default().with_pinned_peers(Vec::new()),
        );
        assert!(startup.validate_configuration().is_ok());
    }

    #[test]
    fn endpoint_and_forwarding_policy_must_match_before_bind() {
        let endpoint = IrohEndpointStartupConfig {
            endpoint: EndpointConfig::direct(([127, 0, 0, 1], 0).into()),
            pinned_relay: None,
            relay_only: false,
        };
        let relay = PinnedRelay::new("https://relay.example.invalid".parse().expect("relay URL"))
            .expect("pinned relay");
        let forwarding = SelectedForwardingConfig::default().with_controlled_relay(relay);

        assert!(matches!(
            validate_forwarding_policy(&endpoint, &forwarding),
            Err(IrohStartupError::Configuration(
                "Iroh endpoint and forwarding policies differ"
            ))
        ));
    }
}
