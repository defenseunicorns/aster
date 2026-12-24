mod application_queue;
mod authenticated_caches;
mod automatic_transport;
mod blob_lifecycle;
mod blob_maintenance;
mod blob_selection;
mod contact_lifetime;
mod contact_wakeup;
mod control_policy;
mod custody_clock;
mod custody_schedule;
mod demo_receipts;
mod event_budget;
mod event_custody;
mod event_insertion;
mod event_pages;
mod event_propagation;
mod event_publication;
mod event_serialization;
mod event_status;
mod lane_scheduling;
mod live_blobs;
mod live_controls;
mod live_events;
mod live_mutable;
mod mutable_contacts;
mod mutable_protocol;
mod native_contacts;
mod nearby_configuration;
mod node_configuration;
mod operation_audit;
mod operator_output;
mod ordered_contact_outcomes;
mod ordered_event_sessions;
mod peer_authorization;
mod prepared_endpoints;
mod profile_negotiation;
mod support;
mod transport_authority;
mod zeroization;

use support::*;

mod native_publication_test;

mod operation_rate_test;

use std::sync::{Barrier, mpsc as std_mpsc};

use super::*;

use crate::{
    AuthorizedEventRoster, AuthorizedEventRoute, EventAdapterState, EventCarrierConstraint,
    EventRouteAuthorizationError, EventTransportKind,
};

use aster_ble_l2cap::BleL2capContact;

use aster_contact::{
    CarrierPeerEvidence, ChannelBindingCapability, StableCarrierId, TransientLocator,
};

use tokio::io::duplex;

use crate::application::BlobSubscriptionRequest;

use crate::bridge_runtime::SelectedEventBridgeEdge;

use crate::mission::initiate_over_iroh;

use aster_mesh::{
    BridgeAuthorizationLink, SelectedBridgeAuthorizationPolicy, SelectedBridgeNarrowingPolicy,
    SelectedEventBridgeAdapter,
};

use redb::{ReadableDatabase as _, ReadableTable as _};

include!("blob_receive_policy_tests.rs");
