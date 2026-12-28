use super::{BluezClient, BluezError, adapter_path};
use crate::{ASTER_ROSTER_BEACON_V1_BYTES, ASTER_ROSTER_SERVICE_UUID};
use dbus::{
    arg::{PropMap, Variant},
    channel::{MatchingReceiver, Token},
    message::MatchRule,
    nonblock::SyncConnection,
    strings::Path,
};
use dbus_crossroads::{Crossroads, IfaceBuilder, MethodErr};
use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::sync::watch;

const ADVERTISEMENT_INTERFACE: &str = "org.bluez.LEAdvertisement1";
const ADVERTISING_MANAGER_INTERFACE: &str = "org.bluez.LEAdvertisingManager1";
const ADVERTISEMENT_PATH_PREFIX: &str = "/org/bluez/bluer/advertising/";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AdvertisementSpec {
    Fixed,
    Rostered([u8; ASTER_ROSTER_BEACON_V1_BYTES]),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AdvertisementTermination {
    Released,
    OwnerLost,
}

pub(crate) type AdvertisementTerminationFuture =
    Pin<Box<dyn Future<Output = AdvertisementTermination> + Send + 'static>>;

#[derive(Clone, Debug, Eq, PartialEq)]
struct AdvertisementProperties {
    advertisement_type: &'static str,
    service_uuids: Vec<String>,
    service_data: HashMap<String, Vec<u8>>,
    discoverable: Option<bool>,
    secondary_channel: Option<String>,
    min_interval_ms: Option<u32>,
    max_interval_ms: Option<u32>,
    timeout_seconds: Option<u16>,
}

impl From<AdvertisementSpec> for AdvertisementProperties {
    fn from(spec: AdvertisementSpec) -> Self {
        let mut properties = Self {
            advertisement_type: "peripheral",
            service_uuids: Vec::new(),
            service_data: HashMap::new(),
            discoverable: None,
            secondary_channel: None,
            min_interval_ms: None,
            max_interval_ms: None,
            timeout_seconds: None,
        };
        if let AdvertisementSpec::Rostered(record) = spec {
            let service_uuid = bluer::Uuid::from_bytes(ASTER_ROSTER_SERVICE_UUID).to_string();
            properties.service_uuids.push(service_uuid.clone());
            properties
                .service_data
                .insert(service_uuid, record.to_vec());
            properties.discoverable = Some(false);
            properties.secondary_channel = Some("1M".to_owned());
            properties.min_interval_ms = Some(250);
            properties.max_interval_ms = Some(250);
            properties.timeout_seconds = Some(30);
        }
        properties
    }
}

struct AdvertisementObject {
    properties: AdvertisementProperties,
    expected_owner: String,
    termination: watch::Sender<Option<AdvertisementTermination>>,
}

impl AdvertisementObject {
    fn register_interface(
        crossroads: &mut Crossroads,
        rostered: bool,
    ) -> dbus_crossroads::IfaceToken<Self> {
        crossroads.register(
            ADVERTISEMENT_INTERFACE,
            move |interface: &mut IfaceBuilder<Self>| {
                interface
                    .property::<String, _>("Type")
                    .get(|_, object| Ok(object.properties.advertisement_type.to_owned()));
                if rostered {
                    interface
                        .property::<Vec<String>, _>("ServiceUUIDs")
                        .get(|_, object| Ok(object.properties.service_uuids.clone()));
                    interface
                        .property::<HashMap<String, Variant<Vec<u8>>>, _>("ServiceData")
                        .get(|_, object| {
                            Ok(object
                                .properties
                                .service_data
                                .iter()
                                .map(|(uuid, data)| (uuid.clone(), Variant(data.clone())))
                                .collect())
                        });
                    interface
                        .property::<bool, _>("Discoverable")
                        .get(|_, object| {
                            object
                                .properties
                                .discoverable
                                .ok_or_else(|| MethodErr::no_property("Discoverable"))
                        });
                    interface
                        .property::<String, _>("SecondaryChannel")
                        .get(|_, object| {
                            object
                                .properties
                                .secondary_channel
                                .clone()
                                .ok_or_else(|| MethodErr::no_property("SecondaryChannel"))
                        });
                    interface
                        .property::<u32, _>("MinInterval")
                        .get(|_, object| {
                            object
                                .properties
                                .min_interval_ms
                                .ok_or_else(|| MethodErr::no_property("MinInterval"))
                        });
                    interface
                        .property::<u32, _>("MaxInterval")
                        .get(|_, object| {
                            object
                                .properties
                                .max_interval_ms
                                .ok_or_else(|| MethodErr::no_property("MaxInterval"))
                        });
                    interface.property::<u16, _>("Timeout").get(|_, object| {
                        object
                            .properties
                            .timeout_seconds
                            .ok_or_else(|| MethodErr::no_property("Timeout"))
                    });
                }
                interface.method("Release", (), (), |context, object, ()| {
                    let sender = context.message().sender();
                    if !release_sender_is_authorized(sender.as_deref(), &object.expected_owner) {
                        return Err((
                            "org.freedesktop.DBus.Error.AccessDenied",
                            "Release caller is not the recorded BlueZ owner",
                        )
                            .into());
                    }
                    object
                        .termination
                        .send_replace(Some(AdvertisementTermination::Released));
                    Ok(())
                });
            },
        )
    }
}

fn release_sender_is_authorized(sender: Option<&str>, expected_owner: &str) -> bool {
    sender == Some(expected_owner)
}

struct AdvertisementExport {
    connection: Arc<SyncConnection>,
    crossroads: Arc<Mutex<Crossroads>>,
    path: Path<'static>,
    receiver: Mutex<Option<Token>>,
    removed: AtomicBool,
}

impl AdvertisementExport {
    fn publish(
        client: &BluezClient,
        path: Path<'static>,
        properties: AdvertisementProperties,
    ) -> (Arc<Self>, watch::Receiver<Option<AdvertisementTermination>>) {
        let (termination, receiver) = watch::channel(None);
        let object = AdvertisementObject {
            properties,
            expected_owner: client.owner().to_string(),
            termination,
        };
        let mut crossroads = Crossroads::new();
        let rostered = !object.properties.service_uuids.is_empty();
        let interface = AdvertisementObject::register_interface(&mut crossroads, rostered);
        crossroads.insert(path.clone(), &[interface], object);
        let crossroads = Arc::new(Mutex::new(crossroads));
        let route_crossroads = crossroads.clone();
        let connection = client.connection();
        let receiver_token = connection.start_receive(
            MatchRule::new_method_call().with_path(path.clone()),
            Box::new(move |message, connection| {
                let mut crossroads = route_crossroads
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let _ = crossroads.handle_message(message, connection);
                true
            }),
        );
        (
            Arc::new(Self {
                connection,
                crossroads,
                path,
                receiver: Mutex::new(Some(receiver_token)),
                removed: AtomicBool::new(false),
            }),
            receiver,
        )
    }

    fn remove(&self) {
        if self.removed.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(receiver) = self
            .receiver
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            self.connection.stop_receive(receiver);
        }
        let _: Option<AdvertisementObject> = self
            .crossroads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.path);
    }
}

struct RegistrationState {
    exported: bool,
    unregister_started: bool,
}

impl RegistrationState {
    const fn new() -> Self {
        Self {
            exported: true,
            unregister_started: false,
        }
    }

    fn begin_unregister(&mut self) -> bool {
        if self.unregister_started || !self.exported {
            return false;
        }
        self.unregister_started = true;
        true
    }

    fn confirm_removed(&mut self) {
        self.exported = false;
    }

    const fn is_exported(&self) -> bool {
        self.exported
    }
}

pub(crate) struct BluezAdvertisement {
    client: BluezClient,
    manager: Path<'static>,
    path: Path<'static>,
    export: Arc<AdvertisementExport>,
    release: watch::Receiver<Option<AdvertisementTermination>>,
    state: RegistrationState,
}

impl BluezAdvertisement {
    pub(crate) async fn register(
        client: BluezClient,
        adapter_name: &str,
        spec: AdvertisementSpec,
    ) -> Result<Self, BluezError> {
        let manager = adapter_path(adapter_name)?;
        let path = Path::new(format!(
            "{ADVERTISEMENT_PATH_PREFIX}{}",
            bluer::Uuid::new_v4().as_simple()
        ))
        .map(Path::into_static)
        .map_err(|_| BluezError::InvalidData)?;
        let (export, release) = AdvertisementExport::publish(
            &client,
            path.clone(),
            AdvertisementProperties::from(spec),
        );
        let registered: Result<(), BluezError> = client
            .call_method(
                manager.clone(),
                ADVERTISING_MANAGER_INTERFACE,
                "RegisterAdvertisement",
                (path.clone(), PropMap::new()),
            )
            .await;
        if let Err(error) = registered {
            export.remove();
            return Err(error);
        }
        Ok(Self {
            client,
            manager,
            path,
            export,
            release,
            state: RegistrationState::new(),
        })
    }

    pub(crate) async fn unregister(&mut self) -> Result<(), BluezError> {
        if !self.state.begin_unregister() {
            return if self.state.is_exported() {
                Err(BluezError::Unavailable)
            } else {
                Ok(())
            };
        }
        let removed: () = self
            .client
            .call_method(
                self.manager.clone(),
                ADVERTISING_MANAGER_INTERFACE,
                "UnregisterAdvertisement",
                (self.path.clone(),),
            )
            .await?;
        self.state.confirm_removed();
        self.export.remove();
        Ok(removed)
    }

    pub(crate) fn termination(&self) -> AdvertisementTerminationFuture {
        let release = self.release.clone();
        let validity = self.client.validity();
        let export = self.export.clone();
        Box::pin(async move {
            let termination = wait_for_advertisement_termination(release, validity).await;
            export.remove();
            termination
        })
    }
}

async fn wait_for_advertisement_termination(
    mut release: watch::Receiver<Option<AdvertisementTermination>>,
    mut validity: watch::Receiver<bool>,
) -> AdvertisementTermination {
    loop {
        if let Some(termination) = *release.borrow_and_update() {
            return termination;
        }
        if !*validity.borrow_and_update() {
            return AdvertisementTermination::OwnerLost;
        }
        tokio::select! {
            changed = release.changed() => {
                if changed.is_err() {
                    return AdvertisementTermination::OwnerLost;
                }
            }
            changed = validity.changed() => {
                if changed.is_err() {
                    return AdvertisementTermination::OwnerLost;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_advertisement_has_no_payload_or_timing() {
        let properties = AdvertisementProperties::from(AdvertisementSpec::Fixed);

        assert_eq!(properties.advertisement_type, "peripheral");
        assert!(properties.service_uuids.is_empty());
        assert!(properties.service_data.is_empty());
        assert_eq!(properties.discoverable, None);
        assert_eq!(properties.secondary_channel, None);
        assert_eq!(properties.min_interval_ms, None);
        assert_eq!(properties.max_interval_ms, None);
        assert_eq!(properties.timeout_seconds, None);
    }

    #[test]
    fn rostered_advertisement_exports_exact_service_and_timing() {
        let record = [0x5a; ASTER_ROSTER_BEACON_V1_BYTES];
        let properties = AdvertisementProperties::from(AdvertisementSpec::Rostered(record));
        let service_uuid = bluer::Uuid::from_bytes(ASTER_ROSTER_SERVICE_UUID).to_string();

        assert_eq!(properties.advertisement_type, "peripheral");
        assert_eq!(
            properties.service_uuids,
            std::slice::from_ref(&service_uuid)
        );
        assert_eq!(
            properties.service_data.get(&service_uuid),
            Some(&record.to_vec())
        );
        assert_eq!(properties.service_data.len(), 1);
        assert_eq!(properties.discoverable, Some(false));
        assert_eq!(properties.secondary_channel.as_deref(), Some("1M"));
        assert_eq!(properties.min_interval_ms, Some(250));
        assert_eq!(properties.max_interval_ms, Some(250));
        assert_eq!(properties.timeout_seconds, Some(30));
    }

    #[test]
    fn release_accepts_only_the_recorded_bluez_owner() {
        assert!(release_sender_is_authorized(Some(":1.42"), ":1.42"));
        assert!(!release_sender_is_authorized(Some(":1.7"), ":1.42"));
        assert!(!release_sender_is_authorized(None, ":1.42"));
    }

    #[test]
    fn unregister_state_sends_once_and_removes_only_after_reply() {
        let mut state = RegistrationState::new();

        assert!(state.begin_unregister());
        assert!(!state.begin_unregister());
        assert!(state.is_exported());

        state.confirm_removed();
        assert!(!state.is_exported());
    }

    #[tokio::test]
    async fn owner_loss_terminates_the_advertisement() {
        let (_release, release) = watch::channel(None);
        let (validity, valid) = watch::channel(true);
        validity.send_replace(false);

        assert_eq!(
            wait_for_advertisement_termination(release, valid).await,
            AdvertisementTermination::OwnerLost
        );
    }
}
