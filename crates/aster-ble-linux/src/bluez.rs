use crate::{ASTER_ROSTER_BEACON_V1_BYTES, ASTER_ROSTER_SERVICE_UUID};
use bluer::{Address, AddressType};
use dbus::{
    Message,
    arg::{AppendAll, Dict, Iter, ReadAll, RefArg, TypeMismatchError, Variant},
    message::{MatchRule, SignalArgs},
    nonblock::{
        MsgMatch, NonblockReply, Proxy, SyncConnection,
        stdintf::org_freedesktop_dbus::{
            ObjectManagerInterfacesAdded, ObjectManagerInterfacesRemoved, Properties,
            PropertiesPropertiesChanged,
        },
    },
    strings::{BusName, Path},
};
use dbus_tokio::connection;
use futures::Stream;
use std::{
    collections::HashMap,
    fmt,
    pin::Pin,
    str::FromStr,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
    time::timeout,
};

mod advertisement;
mod discovery;

pub(crate) use advertisement::{
    AdvertisementSpec, AdvertisementTermination, AdvertisementTerminationFuture, BluezAdvertisement,
};
pub(crate) use discovery::{BluezDiscovery, DiscoverySignal, DiscoveryTermination};

const BLUEZ_SERVICE: &str = "org.bluez";
const DBUS_SERVICE: &str = "org.freedesktop.DBus";
const ADAPTER_INTERFACE: &str = "org.bluez.Adapter1";
const DEVICE_INTERFACE: &str = "org.bluez.Device1";
const BLUEZ_ROOT: &str = "/org/bluez";
const METHOD_TIMEOUT: Duration = Duration::from_secs(120);
const ADAPTER_NAME_MAX_BYTES: usize = 64;
const MANAGED_ADAPTER_CAPACITY: usize = 256;
const INITIAL_DEVICE_CAPACITY: usize = 256;
const SIGNAL_CAPACITY: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BluezError {
    Unavailable,
    CleanupUnconfirmed,
    Absent,
    Unauthorized,
    Rejected,
    Unsupported,
    CapacityExceeded,
    InvalidData,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AdapterSnapshot {
    pub(crate) powered: bool,
    pub(crate) address: Address,
    pub(crate) address_type: AddressType,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RosterData {
    Absent,
    Exact([u8; ASTER_ROSTER_BEACON_V1_BYTES]),
    WrongLength,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DeviceSnapshot {
    pub(crate) address_type: AddressType,
    pub(crate) roster_data: RosterData,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum BluezSignal {
    OwnerLost,
    AdapterAdded(String),
    AdapterRemoved(String),
    AdapterChanged(String),
    DeviceAdded {
        adapter: String,
        address: Address,
    },
    DeviceChanged {
        adapter: String,
        address: Address,
    },
    DiscoveryStopped {
        adapter: String,
        controller_changed: bool,
    },
    Overflow,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum SignalScope {
    Controllers,
    Adapter(String),
    Devices(String),
}

impl SignalScope {
    fn accepts(&self, signal: &BluezSignal) -> bool {
        match (self, signal) {
            (Self::Controllers, BluezSignal::AdapterAdded(_))
            | (Self::Controllers, BluezSignal::AdapterRemoved(_)) => true,
            (Self::Adapter(expected), BluezSignal::AdapterRemoved(name))
            | (Self::Adapter(expected), BluezSignal::AdapterChanged(name)) => expected == name,
            (
                Self::Adapter(expected),
                BluezSignal::DiscoveryStopped {
                    adapter,
                    controller_changed: true,
                },
            ) => expected == adapter,
            (
                Self::Devices(expected),
                BluezSignal::DiscoveryStopped { adapter, .. }
                | BluezSignal::DeviceAdded { adapter, .. }
                | BluezSignal::DeviceChanged { adapter, .. },
            ) => expected == adapter,
            (Self::Devices(expected), BluezSignal::AdapterRemoved(name)) => expected == name,
            (_, BluezSignal::OwnerLost | BluezSignal::Overflow) => true,
            _ => false,
        }
    }

    fn validate(&self) -> Result<(), BluezError> {
        match self {
            Self::Controllers => Ok(()),
            Self::Adapter(name) | Self::Devices(name) if valid_adapter_name(name) => Ok(()),
            Self::Adapter(_) | Self::Devices(_) => Err(BluezError::InvalidData),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum BluezObject {
    Adapter(String),
    Device { adapter: String, address: Address },
}

struct AdapterObjectsReply(Result<Vec<String>, BluezError>);

impl AdapterObjectsReply {
    fn into_names(self) -> Result<Vec<String>, BluezError> {
        self.0
    }
}

type ManagedProperties<'a> = Dict<'a, &'a str, Variant<Iter<'a>>, Iter<'a>>;
type ManagedInterfaces<'a> = Dict<'a, &'a str, ManagedProperties<'a>, Iter<'a>>;
type ManagedObjectEntries<'a> = Dict<'a, Path<'static>, ManagedInterfaces<'a>, Iter<'a>>;

impl ReadAll for AdapterObjectsReply {
    fn read(iter: &mut Iter<'_>) -> Result<Self, TypeMismatchError> {
        let objects: ManagedObjectEntries<'_> = iter.read()?;
        let mut adapters = Vec::new();
        for (path, interfaces) in objects {
            let Some(BluezObject::Adapter(name)) = parse_object_path(path.as_ref()) else {
                continue;
            };
            if !interfaces
                .into_iter()
                .any(|(interface, _)| interface == ADAPTER_INTERFACE)
            {
                continue;
            }
            if adapters.len() == MANAGED_ADAPTER_CAPACITY {
                return Ok(Self(Err(BluezError::CapacityExceeded)));
            }
            adapters.push(name);
        }
        Ok(Self(Ok(adapters)))
    }
}

fn device_addresses_from_reply(
    reply: &Message,
    selected_adapter: &str,
) -> Result<Vec<Address>, BluezError> {
    let mut iter = reply.iter_init();
    let objects: ManagedObjectEntries<'_> = iter.read().map_err(|_| BluezError::InvalidData)?;
    let mut addresses = Vec::new();
    for (path, interfaces) in objects {
        let Some(BluezObject::Device { adapter, address }) = parse_object_path(path.as_ref())
        else {
            continue;
        };
        if adapter != selected_adapter
            || !interfaces
                .into_iter()
                .any(|(interface, _)| interface == DEVICE_INTERFACE)
        {
            continue;
        }
        if addresses.len() == INITIAL_DEVICE_CAPACITY {
            return Err(BluezError::CapacityExceeded);
        }
        addresses.push(address);
    }
    addresses.sort_unstable();
    addresses.dedup();
    Ok(addresses)
}

// A resolver can retain an old and a new set of adapter streams during refresh.
const SIGNAL_SUBSCRIPTION_CAPACITY: usize =
    1 + 2 * crate::controller_selection::MAX_CONTROLLER_CANDIDATES;
#[derive(Default)]
struct SignalRoutes {
    subscriptions: Vec<(SignalScope, SignalAdmission)>,
    overflowed: bool,
}

struct BluezIoTask(JoinHandle<()>);

impl Drop for BluezIoTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct BluezClientInner {
    connection: Arc<SyncConnection>,
    owner: BusName<'static>,
    valid: watch::Sender<bool>,
    routes: Option<Arc<Mutex<SignalRoutes>>>,
    _matches: Vec<MsgMatch>,
    _io_task: BluezIoTask,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ControlCall {
    Configure,
    Acquire,
    Cleanup,
}

#[derive(Clone)]
pub(crate) struct BluezClient {
    inner: Arc<BluezClientInner>,
}

impl fmt::Debug for BluezClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BluezClient")
    }
}

impl BluezClient {
    pub(crate) async fn open() -> Result<Self, BluezError> {
        Self::open_system(false).await
    }

    pub(crate) async fn open_observer() -> Result<Self, BluezError> {
        Self::open_system(true).await
    }

    async fn open_system(observe: bool) -> Result<Self, BluezError> {
        let (resource, connection) = tokio::task::spawn_blocking(connection::new_system_sync)
            .await
            .map_err(|_| BluezError::Unavailable)?
            .map_err(|_| BluezError::Unavailable)?;
        Self::initialize(resource, connection, observe).await
    }

    async fn initialize(
        resource: connection::IOResource<SyncConnection>,
        connection: Arc<SyncConnection>,
        observe: bool,
    ) -> Result<Self, BluezError> {
        let (valid, _) = watch::channel(true);
        let routes = observe.then(|| Arc::new(Mutex::new(SignalRoutes::default())));
        let io_valid = valid.clone();
        let io_routes = routes.clone();
        let io_task = BluezIoTask(tokio::spawn(async move {
            let _ = resource.await;
            invalidate(&io_valid, io_routes.as_deref());
        }));

        let owner = BusName::new(bluez_owner(&connection).await?)
            .map(BusName::into_static)
            .map_err(|_| BluezError::InvalidData)?;
        let owner_change = MatchRule::new_signal(DBUS_SERVICE, "NameOwnerChanged")
            .with_strict_sender(DBUS_SERVICE)
            .with_path("/org/freedesktop/DBus");
        let expected_owner = owner.clone();
        let owner_valid = valid.clone();
        let owner_routes = routes.clone();
        let owner_match = connection
            .add_match(owner_change)
            .await
            .map_err(classify_dbus_error)?
            .msg_cb(move |message| {
                if is_expected_sender_name(&message, DBUS_SERVICE)
                    && let Ok((name, old_owner, new_owner)) =
                        message.read3::<String, String, String>()
                    && name == BLUEZ_SERVICE
                    && old_owner == expected_owner.as_ref()
                    && new_owner != expected_owner.as_ref()
                {
                    invalidate(&owner_valid, owner_routes.as_deref());
                }
                true
            });
        let mut matches = vec![owner_match];
        if let Some(routes) = &routes {
            for (rule, translate) in [
                (
                    ObjectManagerInterfacesAdded::match_rule(None, None),
                    translate_interfaces_added as fn(&Message) -> Option<BluezSignal>,
                ),
                (
                    ObjectManagerInterfacesRemoved::match_rule(None, None),
                    translate_interfaces_removed,
                ),
                (
                    PropertiesPropertiesChanged::match_rule(None, None),
                    translate_properties_changed,
                ),
            ] {
                let expected_owner = owner.clone();
                let routes = routes.clone();
                matches.push(
                    connection
                        .add_match(rule.with_strict_sender(owner.clone()))
                        .await
                        .map_err(classify_dbus_error)?
                        .msg_cb(move |message| {
                            route_bluez_signal(&message, &expected_owner, &routes, translate);
                            true
                        }),
                );
            }
        }
        if bluez_owner(&connection).await? != owner.as_ref() || !*valid.borrow() {
            return Err(BluezError::Unavailable);
        }

        Ok(Self {
            inner: Arc::new(BluezClientInner {
                connection,
                owner,
                valid,
                routes,
                _matches: matches,
                _io_task: io_task,
            }),
        })
    }

    pub(crate) async fn subscribe(&self, scope: SignalScope) -> Result<BluezSignals, BluezError> {
        scope.validate()?;
        self.ensure_owner_current().await?;
        let mut routes = self
            .inner
            .routes
            .as_ref()
            .ok_or(BluezError::InvalidData)?
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !*self.inner.valid.borrow() {
            return Err(BluezError::Unavailable);
        }
        routes
            .subscriptions
            .retain(|(_, admission)| !admission.sender.is_closed());
        if routes.subscriptions.len() == SIGNAL_SUBSCRIPTION_CAPACITY {
            return Err(BluezError::CapacityExceeded);
        }
        let (admission, signals) = signal_channel();
        routes.subscriptions.push((scope, admission));
        Ok(signals)
    }

    pub(crate) fn signal_overflowed(&self) -> bool {
        self.inner.routes.as_ref().is_some_and(|routes| {
            routes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .overflowed
        })
    }

    pub(crate) async fn adapter_names(&self) -> Result<Vec<String>, BluezError> {
        let reply: AdapterObjectsReply = self.managed_objects().await?;
        let mut names = reply.into_names()?;
        names.sort_unstable();
        Ok(names)
    }

    pub(crate) async fn adapter_snapshot(
        &self,
        adapter: &str,
    ) -> Result<AdapterSnapshot, BluezError> {
        let path = adapter_path(adapter)?;
        let powered = self
            .property::<bool>(&path, ADAPTER_INTERFACE, "Powered")
            .await?;
        let address = self
            .property::<String>(&path, ADAPTER_INTERFACE, "Address")
            .await?
            .parse()
            .map_err(|_| BluezError::InvalidData)?;
        let address_type = self
            .property::<String>(&path, ADAPTER_INTERFACE, "AddressType")
            .await?
            .parse()
            .map_err(|_| BluezError::InvalidData)?;
        Ok(AdapterSnapshot {
            powered,
            address,
            address_type,
        })
    }

    pub(crate) async fn device_addresses(&self, adapter: &str) -> Result<Vec<Address>, BluezError> {
        if !valid_adapter_name(adapter) {
            return Err(BluezError::InvalidData);
        }
        let reply = self.managed_objects_reply().await?;
        device_addresses_from_reply(&reply, adapter)
    }

    pub(crate) async fn device_connected(
        &self,
        adapter: &str,
        address: Address,
    ) -> Result<bool, BluezError> {
        let path = device_path(adapter, address)?;
        self.property::<bool>(&path, DEVICE_INTERFACE, "Connected")
            .await
    }

    pub(crate) async fn discovery_snapshot(
        &self,
        adapter: &str,
        address: Address,
    ) -> Result<DeviceSnapshot, BluezError> {
        let path = device_path(adapter, address)?;
        let address_type = self
            .property::<String>(&path, DEVICE_INTERFACE, "AddressType")
            .await?
            .parse()
            .map_err(|_| BluezError::InvalidData)?;
        let roster_data = self.roster_data(&path).await?;
        Ok(DeviceSnapshot {
            address_type,
            roster_data,
        })
    }

    async fn roster_data(&self, path: &Path<'_>) -> Result<RosterData, BluezError> {
        let service_data = match self
            .property::<HashMap<String, Variant<Box<dyn RefArg + 'static>>>>(
                path,
                DEVICE_INTERFACE,
                "ServiceData",
            )
            .await
        {
            Ok(service_data) => service_data,
            Err(BluezError::Absent) => return Ok(RosterData::Absent),
            Err(error) => return Err(error),
        };
        let service_uuid = bluer::Uuid::from_bytes(ASTER_ROSTER_SERVICE_UUID).to_string();
        let Some(value) = service_data.get(&service_uuid) else {
            return Ok(RosterData::Absent);
        };
        let Some(value) = dbus::arg::cast::<Vec<u8>>(&value.0) else {
            return Err(BluezError::InvalidData);
        };
        Ok(value
            .as_slice()
            .try_into()
            .map(RosterData::Exact)
            .unwrap_or(RosterData::WrongLength))
    }

    async fn managed_objects<R>(&self) -> Result<R, BluezError>
    where
        R: ReadAll + 'static,
    {
        self.ensure_owner_current().await?;
        let result: R = Proxy::new(
            self.inner.owner.clone(),
            "/",
            METHOD_TIMEOUT,
            self.inner.connection.clone(),
        )
        .method_call(
            "org.freedesktop.DBus.ObjectManager",
            "GetManagedObjects",
            (),
        )
        .await
        .map_err(classify_dbus_error)?;
        self.ensure_owner_current().await?;
        Ok(result)
    }

    async fn managed_objects_reply(&self) -> Result<Message, BluezError> {
        self.ensure_owner_current().await?;
        let message = Message::new_method_call(
            self.inner.owner.clone(),
            "/",
            "org.freedesktop.DBus.ObjectManager",
            "GetManagedObjects",
        )
        .map_err(|_| BluezError::InvalidData)?;
        let (reply_sender, reply_receiver) = oneshot::channel();
        let callback = <SyncConnection as NonblockReply>::make_f(move |message, _| {
            let _ = reply_sender.send(message);
        });
        let token = self
            .inner
            .connection
            .send_with_reply(message, callback)
            .map_err(|_| BluezError::Unavailable)?;
        let mut reply = match timeout(METHOD_TIMEOUT, reply_receiver).await {
            Ok(Ok(reply)) => reply,
            Ok(Err(_)) | Err(_) => {
                self.inner.connection.cancel_reply(token);
                return Err(BluezError::Unavailable);
            }
        };
        reply.as_result().map_err(classify_dbus_error)?;
        self.ensure_owner_current().await?;
        Ok(reply)
    }

    async fn property<T>(
        &self,
        path: &Path<'_>,
        interface: &str,
        property: &str,
    ) -> Result<T, BluezError>
    where
        T: for<'value> dbus::arg::Get<'value> + 'static,
    {
        self.ensure_owner_current().await?;
        let result = Proxy::new(
            self.inner.owner.clone(),
            path.clone().into_static(),
            METHOD_TIMEOUT,
            self.inner.connection.clone(),
        )
        .get(interface, property)
        .await
        .map_err(classify_dbus_error)?;
        self.ensure_owner_current().await?;
        Ok(result)
    }

    async fn ensure_owner_current(&self) -> Result<(), BluezError> {
        if !*self.inner.valid.borrow() {
            return Err(BluezError::Unavailable);
        }
        let current = bluez_owner(&self.inner.connection).await?;
        if current == self.inner.owner.as_ref() && *self.inner.valid.borrow() {
            Ok(())
        } else {
            invalidate(&self.inner.valid, self.inner.routes.as_deref());
            Err(BluezError::Unavailable)
        }
    }

    pub(super) fn connection(&self) -> Arc<SyncConnection> {
        self.inner.connection.clone()
    }

    pub(super) fn owner(&self) -> BusName<'static> {
        self.inner.owner.clone()
    }

    pub(super) fn validity(&self) -> watch::Receiver<bool> {
        self.inner.valid.subscribe()
    }

    pub(super) async fn call_method<R, A>(
        &self,
        path: Path<'static>,
        interface: &'static str,
        member: &'static str,
        arguments: A,
    ) -> Result<R, BluezError>
    where
        R: ReadAll + 'static,
        A: AppendAll,
    {
        self.call_method_inner(path, interface, member, arguments, ControlCall::Configure)
            .await
    }

    pub(super) async fn call_owned_method<R, A>(
        &self,
        path: Path<'static>,
        interface: &'static str,
        member: &'static str,
        arguments: A,
    ) -> Result<R, BluezError>
    where
        R: ReadAll + 'static,
        A: AppendAll,
    {
        self.call_method_inner(path, interface, member, arguments, ControlCall::Acquire)
            .await
    }

    pub(super) async fn call_cleanup_method<A: AppendAll>(
        &self,
        path: Path<'static>,
        interface: &'static str,
        member: &'static str,
        arguments: A,
    ) -> Result<(), BluezError> {
        self.call_method_inner(path, interface, member, arguments, ControlCall::Cleanup)
            .await
    }

    async fn call_method_inner<R, A>(
        &self,
        path: Path<'static>,
        interface: &'static str,
        member: &'static str,
        arguments: A,
        call: ControlCall,
    ) -> Result<R, BluezError>
    where
        R: ReadAll + 'static,
        A: AppendAll,
    {
        self.ensure_owner_current().await?;
        let result = Proxy::new(
            self.inner.owner.clone(),
            path,
            METHOD_TIMEOUT,
            self.inner.connection.clone(),
        )
        .method_call(interface, member, arguments)
        .await
        .map_err(|error| {
            if call != ControlCall::Configure {
                classify_owned_dbus_error(error)
            } else {
                classify_dbus_error(error)
            }
        })?;
        // The reply from the pinned destination confirms cleanup even if BlueZ now restarts.
        if call != ControlCall::Cleanup
            && let Err(error) = self.ensure_owner_current().await
        {
            return Err(if call == ControlCall::Acquire {
                BluezError::CleanupUnconfirmed
            } else {
                error
            });
        }
        Ok(result)
    }
}

fn dbus_proxy(connection: &Arc<SyncConnection>) -> Proxy<'static, Arc<SyncConnection>> {
    Proxy::new(
        DBUS_SERVICE,
        "/org/freedesktop/DBus",
        METHOD_TIMEOUT,
        connection.clone(),
    )
}

async fn bluez_owner(connection: &Arc<SyncConnection>) -> Result<String, BluezError> {
    let (owner,): (String,) = dbus_proxy(connection)
        .method_call(DBUS_SERVICE, "GetNameOwner", (BLUEZ_SERVICE,))
        .await
        .map_err(classify_dbus_error)?;
    Ok(owner)
}

fn classify_dbus_error(error: dbus::Error) -> BluezError {
    match error.name().unwrap_or_default() {
        "org.bluez.Error.DoesNotExist"
        | "org.bluez.Error.NotFound"
        | "org.freedesktop.DBus.Error.InvalidArgs"
        | "org.freedesktop.DBus.Error.UnknownObject"
        | "org.freedesktop.DBus.Error.UnknownProperty" => BluezError::Absent,
        "org.bluez.Error.NotAuthorized"
        | "org.bluez.Error.NotPermitted"
        | "org.freedesktop.DBus.Error.AccessDenied"
        | "org.freedesktop.DBus.Error.AuthFailed" => BluezError::Unauthorized,
        "org.bluez.Error.InvalidArguments"
        | "org.bluez.Error.InvalidLength"
        | "org.bluez.Error.Rejected" => BluezError::Rejected,
        "org.bluez.Error.NotSupported" => BluezError::Unsupported,
        _ => BluezError::Unavailable,
    }
}

fn classify_owned_dbus_error(error: dbus::Error) -> BluezError {
    let explicit_bluez_reply = error
        .name()
        .is_some_and(|name| name.starts_with("org.bluez.Error."));
    match classify_dbus_error(error) {
        BluezError::Unavailable if explicit_bluez_reply => BluezError::Unavailable,
        BluezError::Unavailable => BluezError::CleanupUnconfirmed,
        error => error,
    }
}

pub(super) fn adapter_path(adapter: &str) -> Result<Path<'static>, BluezError> {
    if !valid_adapter_name(adapter) {
        return Err(BluezError::InvalidData);
    }
    Path::new(format!("{BLUEZ_ROOT}/{adapter}"))
        .map(Path::into_static)
        .map_err(|_| BluezError::InvalidData)
}

fn device_path(adapter: &str, address: Address) -> Result<Path<'static>, BluezError> {
    let adapter = adapter_path(adapter)?;
    Path::new(format!(
        "{adapter}/dev_{}",
        address.to_string().replace(':', "_")
    ))
    .map(Path::into_static)
    .map_err(|_| BluezError::InvalidData)
}

fn valid_adapter_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= ADAPTER_NAME_MAX_BYTES
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn parse_object_path(path: &str) -> Option<BluezObject> {
    let relative = path.strip_prefix("/org/bluez/")?;
    let mut parts = relative.split('/');
    let adapter = parts.next()?;
    if !valid_adapter_name(adapter) {
        return None;
    }
    let Some(device) = parts.next() else {
        return Some(BluezObject::Adapter(adapter.to_owned()));
    };
    if parts.next().is_some() {
        return None;
    }
    let address = parse_device_path_part(device)?;
    Some(BluezObject::Device {
        adapter: adapter.to_owned(),
        address,
    })
}

fn parse_device_path_part(part: &str) -> Option<Address> {
    let encoded = part.strip_prefix("dev_")?;
    let fields = encoded.split('_').collect::<Vec<_>>();
    if fields.len() != 6
        || fields
            .iter()
            .any(|field| field.len() != 2 || !field.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        return None;
    }
    Address::from_str(&fields.join(":"))
        .ok()
        .filter(|address| *address != Address::any())
}

fn is_expected_sender(message: &Message, expected: &BusName<'_>) -> bool {
    message.sender().as_ref() == Some(expected)
}

fn is_expected_sender_name(message: &Message, expected: &str) -> bool {
    message.sender().is_some_and(|sender| sender == expected)
}

fn route_bluez_signal(
    message: &Message,
    expected_owner: &BusName<'_>,
    routes: &Mutex<SignalRoutes>,
    translate: fn(&Message) -> Option<BluezSignal>,
) {
    if is_expected_sender(message, expected_owner)
        && let Some(signal) = translate(message)
    {
        let mut routes = routes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let SignalRoutes {
            subscriptions,
            overflowed,
        } = &mut *routes;
        for (scope, admission) in subscriptions {
            if scope.accepts(&signal) {
                admission.admit(signal.clone(), overflowed);
            }
        }
    }
}

fn invalidate(valid: &watch::Sender<bool>, routes: Option<&Mutex<SignalRoutes>>) {
    valid.send_replace(false);
    if let Some(routes) = routes {
        let mut routes = routes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (_, mut admission) in routes.subscriptions.drain(..) {
            admission.terminate(BluezSignal::OwnerLost);
        }
    }
}

fn translate_interfaces_added(message: &Message) -> Option<BluezSignal> {
    let added = ObjectManagerInterfacesAdded::from_message(message)?;
    match parse_object_path(added.object.as_ref())? {
        BluezObject::Adapter(name) if added.interfaces.contains_key(ADAPTER_INTERFACE) => {
            Some(BluezSignal::AdapterAdded(name))
        }
        BluezObject::Device { adapter, address }
            if added.interfaces.contains_key(DEVICE_INTERFACE) =>
        {
            Some(BluezSignal::DeviceAdded { adapter, address })
        }
        _ => None,
    }
}

fn translate_interfaces_removed(message: &Message) -> Option<BluezSignal> {
    let removed = ObjectManagerInterfacesRemoved::from_message(message)?;
    match parse_object_path(removed.object.as_ref())? {
        BluezObject::Adapter(name)
            if removed
                .interfaces
                .iter()
                .any(|name| name == ADAPTER_INTERFACE) =>
        {
            Some(BluezSignal::AdapterRemoved(name))
        }
        _ => None,
    }
}

fn translate_properties_changed(message: &Message) -> Option<BluezSignal> {
    let path = message.path()?;
    let changed = PropertiesPropertiesChanged::from_message(message)?;
    let includes = |property: &str| {
        changed.changed_properties.contains_key(property)
            || changed
                .invalidated_properties
                .iter()
                .any(|invalidated| invalidated == property)
    };
    match parse_object_path(path.as_ref())? {
        BluezObject::Adapter(name) if changed.interface_name == ADAPTER_INTERFACE => {
            let controller_changed = ["Address", "AddressType", "Powered"]
                .into_iter()
                .any(includes);
            let discovery_stopped = changed
                .changed_properties
                .get("Discovering")
                .and_then(|value| dbus::arg::cast::<bool>(value.0.as_ref()))
                == Some(&false);
            if discovery_stopped {
                Some(BluezSignal::DiscoveryStopped {
                    adapter: name,
                    controller_changed,
                })
            } else {
                controller_changed.then_some(BluezSignal::AdapterChanged(name))
            }
        }
        BluezObject::Device { adapter, address }
            if changed.interface_name == DEVICE_INTERFACE
                && ["AddressType", "ServiceData"].into_iter().any(includes) =>
        {
            Some(BluezSignal::DeviceChanged { adapter, address })
        }
        _ => None,
    }
}

struct SignalAdmission {
    sender: mpsc::Sender<BluezSignal>,
    open: bool,
}

impl SignalAdmission {
    fn admit(&mut self, signal: BluezSignal, overflowed: &mut bool) -> bool {
        if !self.open {
            return false;
        }
        // Only this admission holds the sender. Leave its last slot for a terminal event.
        self.open = if self.sender.capacity() <= 1 {
            // A closed receiver does not establish an event gap.
            *overflowed |= self.sender.try_send(BluezSignal::Overflow).is_ok();
            false
        } else {
            self.sender.try_send(signal).is_ok()
        };
        self.open
    }

    fn terminate(&mut self, signal: BluezSignal) {
        if self.open {
            self.open = false;
            let _ = self.sender.try_send(signal);
        }
    }
}

fn signal_channel() -> (SignalAdmission, BluezSignals) {
    let (sender, receiver) = mpsc::channel(SIGNAL_CAPACITY + 1);
    (
        SignalAdmission { sender, open: true },
        BluezSignals { receiver },
    )
}

pub(crate) struct BluezSignals {
    receiver: mpsc::Receiver<BluezSignal>,
}

impl BluezSignals {
    pub(crate) fn close(&mut self) {
        self.receiver.close();
    }

    #[cfg(test)]
    pub(crate) async fn recv(&mut self) -> Option<BluezSignal> {
        self.receiver.recv().await
    }

    #[cfg(test)]
    fn try_recv(&mut self) -> Result<BluezSignal, mpsc::error::TryRecvError> {
        self.receiver.try_recv()
    }
}

impl Stream for BluezSignals {
    type Item = BluezSignal;

    fn poll_next(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.receiver.poll_recv(context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bluer::Address;
    use dbus::{Message, strings::BusName};
    use std::{
        io::{BufRead, BufReader},
        process::{Child, Command, Stdio},
        str::FromStr,
    };

    struct TestBus(Child);

    impl TestBus {
        fn start() -> (Self, String) {
            let mut bus = Self(
                Command::new("dbus-daemon")
                    .args(["--session", "--nofork", "--print-address=1"])
                    .stdout(Stdio::piped())
                    .spawn()
                    .expect("start private D-Bus daemon"),
            );
            let mut address = String::new();
            BufReader::new(bus.0.stdout.take().unwrap())
                .read_line(&mut address)
                .unwrap();
            assert!(
                !address.is_empty(),
                "private D-Bus daemon must print its address"
            );
            (bus, address.trim().to_owned())
        }
    }

    impl Drop for TestBus {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn connect_to_bus(
        address: &str,
    ) -> (connection::IOResource<SyncConnection>, Arc<SyncConnection>) {
        let mut channel = dbus::channel::Channel::open_private(address).unwrap();
        channel.register().unwrap();
        connection::from_channel(channel).unwrap()
    }

    #[tokio::test]
    async fn bus_replacing_streams_keeps_one_match_per_signal() {
        let (_bus, address) = TestBus::start();
        let (resource, owner) = connect_to_bus(&address);
        let owner_io = tokio::spawn(resource);
        let (reply,): (u32,) = dbus_proxy(&owner)
            .method_call(DBUS_SERVICE, "RequestName", (BLUEZ_SERVICE, 0_u32))
            .await
            .unwrap();
        assert_eq!(reply, 1, "private connection must acquire the BlueZ name");
        let (resource, connection) = connect_to_bus(&address);
        let client = BluezClient::initialize(resource, connection, true)
            .await
            .unwrap();
        for _ in 0..=SIGNAL_SUBSCRIPTION_CAPACITY {
            drop(
                client
                    .subscribe(SignalScope::Adapter("hci0".into()))
                    .await
                    .unwrap(),
            );
        }
        let connection = client.connection();
        for rule in [
            ObjectManagerInterfacesAdded::match_rule(None, None),
            ObjectManagerInterfacesRemoved::match_rule(None, None),
            PropertiesPropertiesChanged::match_rule(None, None),
        ] {
            let rule = rule
                .with_strict_sender(owner.unique_name().into_static())
                .match_str();
            connection.remove_match_no_cb(&rule).await.unwrap();
            let error = connection.remove_match_no_cb(&rule).await.unwrap_err();
            assert_eq!(
                error.name(),
                Some("org.freedesktop.DBus.Error.MatchRuleNotFound"),
                "replacing streams must not accumulate D-Bus matches for {rule}"
            );
        }
        owner_io.abort();
    }

    #[tokio::test]
    async fn bus_cancelling_client_setup_closes_connection() {
        let (_bus, address) = TestBus::start();
        let (observer_resource, observer) = connect_to_bus(&address);
        let observer_io = tokio::spawn(observer_resource);
        let (resource, connection) = connect_to_bus(&address);
        let name = connection.unique_name().to_string();
        let mut setup = Box::pin(BluezClient::initialize(resource, connection, true));
        assert!(futures::poll!(&mut setup).is_pending());
        drop(setup);
        let proxy = dbus_proxy(&observer);
        let result = timeout(Duration::from_secs(1), async {
            loop {
                let (has_owner,): (bool,) = proxy
                    .method_call(DBUS_SERVICE, "NameHasOwner", (&name,))
                    .await
                    .unwrap();
                if !has_owner {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await;
        observer_io.abort();
        assert!(
            result.is_ok(),
            "cancelling setup must close its D-Bus connection"
        );
    }

    #[tokio::test]
    async fn bus_unregister_keeps_export_until_reply_and_retains_acknowledgement_on_owner_loss() {
        use dbus::channel::{MatchingReceiver, Sender};

        let (_bus, address) = TestBus::start();
        let (resource, owner) = connect_to_bus(&address);
        let _owner_io = BluezIoTask(tokio::spawn(async move {
            let _ = resource.await;
        }));
        let (reply,): (u32,) = dbus_proxy(&owner)
            .method_call(DBUS_SERVICE, "RequestName", (BLUEZ_SERVICE, 0_u32))
            .await
            .unwrap();
        assert_eq!(reply, 1);
        let (send, mut requests) = mpsc::channel(2);
        owner.start_receive(
            MatchRule::new_method_call().with_path("/org/bluez/hci0"),
            Box::new(move |message, connection| {
                if message
                    .member()
                    .is_some_and(|member| member == "RegisterAdvertisement")
                {
                    connection.send(message.method_return()).unwrap();
                }
                send.try_send(message).unwrap();
                true
            }),
        );
        let (resource, connection) = connect_to_bus(&address);
        let client = BluezClient::initialize(resource, connection, false)
            .await
            .unwrap();
        let mut validity = client.validity();
        let name = client.connection().unique_name().into_static();
        let mut advertisement = timeout(
            Duration::from_secs(1),
            crate::platform::discovery::start_fixed_advertisement(client, "hci0"),
        )
        .await
        .unwrap()
        .unwrap();
        let path: Path<'static> = requests.recv().await.unwrap().read1().unwrap();
        let export = Proxy::new(name, path, Duration::from_secs(1), owner.clone());
        let ended = advertisement.terminated();
        let unregister = tokio::spawn(async move { advertisement.release().await });
        let request = timeout(Duration::from_secs(1), requests.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(request.member().as_deref(), Some("UnregisterAdvertisement"));
        let (properties,): (dbus::arg::PropMap,) = export
            .method_call(
                "org.freedesktop.DBus.Properties",
                "GetAll",
                ("org.bluez.LEAdvertisement1",),
            )
            .await
            .unwrap();
        assert!(properties.contains_key("Type"));
        let (reply,): (u32,) = dbus_proxy(&owner)
            .method_call(DBUS_SERVICE, "ReleaseName", (BLUEZ_SERVICE,))
            .await
            .unwrap();
        assert_eq!(reply, 1);
        timeout(Duration::from_secs(1), validity.changed())
            .await
            .unwrap()
            .unwrap();
        assert!(!*validity.borrow());
        assert!(timeout(Duration::from_millis(20), ended).await.is_err());
        owner.send(request.method_return()).unwrap();
        assert_eq!(
            timeout(Duration::from_secs(1), unregister)
                .await
                .unwrap()
                .unwrap(),
            Ok(())
        );
    }

    #[tokio::test]
    async fn bus_discovery_ignores_a_stop_notice_from_before_start() {
        use dbus::channel::{MatchingReceiver, Sender};

        let (_bus, address) = TestBus::start();
        let (resource, owner) = connect_to_bus(&address);
        let _owner_io = BluezIoTask(tokio::spawn(async move {
            let _ = resource.await;
        }));
        let (reply,): (u32,) = dbus_proxy(&owner)
            .method_call(DBUS_SERVICE, "RequestName", (BLUEZ_SERVICE, 0_u32))
            .await
            .unwrap();
        assert_eq!(reply, 1);
        owner.start_receive(
            MatchRule::new_method_call().with_path("/org/bluez/hci0"),
            Box::new(|message, connection| {
                let reply = if message.member().is_some_and(|member| member == "Get") {
                    assert_eq!(
                        message.read2::<&str, &str>().unwrap(),
                        (ADAPTER_INTERFACE, "Discovering")
                    );
                    message.method_return().append1(Variant(true))
                } else {
                    if message
                        .member()
                        .is_some_and(|member| member == "SetDiscoveryFilter")
                    {
                        let mut properties = dbus::arg::PropMap::new();
                        properties.insert("Discovering".to_owned(), Variant(Box::new(false)));
                        let stopped = Message::new_signal(
                            "/org/bluez/hci0",
                            "org.freedesktop.DBus.Properties",
                            "PropertiesChanged",
                        )
                        .unwrap()
                        .append3(
                            ADAPTER_INTERFACE,
                            properties,
                            Vec::<String>::new(),
                        );
                        connection.send(stopped).unwrap();
                    }
                    message.method_return()
                };
                connection.send(reply).unwrap();
                true
            }),
        );
        let (resource, connection) = connect_to_bus(&address);
        let client = BluezClient::initialize(resource, connection, true)
            .await
            .unwrap();
        let mut discovery = timeout(
            Duration::from_secs(1),
            BluezDiscovery::start(client, "hci0", ASTER_ROSTER_SERVICE_UUID),
        )
        .await
        .unwrap()
        .unwrap();
        let wake = Message::new_signal(
            "/org/bluez/hci0/dev_02_00_00_00_00_01",
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
        )
        .unwrap()
        .append3(
            DEVICE_INTERFACE,
            dbus::arg::PropMap::new(),
            vec!["ServiceData".to_owned()],
        );
        owner.send(wake).unwrap();
        assert_eq!(
            timeout(Duration::from_secs(1), discovery.next_signal())
                .await
                .unwrap()
                .unwrap(),
            DiscoverySignal::Snapshot(Address::from_str("02:00:00:00:00:01").unwrap()),
        );
    }

    #[test]
    fn rejects_wrong_signal_sender() {
        let expected = BusName::new(":1.42").expect("test unique bus name");
        let mut changed_properties = dbus::arg::PropMap::new();
        changed_properties.insert("Powered".to_owned(), Variant(Box::new(true)));
        let mut message = Message::new_signal(
            "/org/bluez/hci0",
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
        )
        .expect("test signal")
        .append3(ADAPTER_INTERFACE, changed_properties, Vec::<String>::new());
        let (admission, mut signals) = signal_channel();
        let routes = Mutex::new(SignalRoutes {
            subscriptions: vec![(SignalScope::Adapter("hci0".to_owned()), admission)],
            ..SignalRoutes::default()
        });

        message.set_sender(Some(BusName::new(":1.41").expect("test sender")));
        route_bluez_signal(&message, &expected, &routes, translate_properties_changed);
        assert!(signals.try_recv().is_err());

        message.set_sender(Some(expected.clone()));
        route_bluez_signal(&message, &expected, &routes, translate_properties_changed);
        assert_eq!(
            signals.try_recv(),
            Ok(BluezSignal::AdapterChanged("hci0".to_owned()))
        );
    }

    #[test]
    fn ignores_properties_that_do_not_affect_control_or_observation() {
        let adapter = Message::new_signal(
            "/org/bluez/hci0",
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
        )
        .expect("test signal")
        .append3(
            ADAPTER_INTERFACE,
            {
                let mut properties = dbus::arg::PropMap::new();
                properties.insert("Discovering".to_owned(), Variant(Box::new(true)));
                properties
            },
            Vec::<String>::new(),
        );
        assert_eq!(translate_properties_changed(&adapter), None);

        let device = Message::new_signal(
            "/org/bluez/hci0/dev_02_00_00_00_00_0A",
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
        )
        .expect("test signal")
        .append3(
            DEVICE_INTERFACE,
            {
                let mut properties = dbus::arg::PropMap::new();
                properties.insert("RSSI".to_owned(), Variant(Box::new(-40_i16)));
                properties
            },
            Vec::<String>::new(),
        );
        assert_eq!(translate_properties_changed(&device), None);

        assert!(!SignalScope::Controllers.accepts(&BluezSignal::AdapterChanged("hci0".to_owned())));
    }

    #[test]
    fn only_discovering_false_ends_discovery() {
        let signal = |discovering, powered: Option<bool>| {
            let mut changed = dbus::arg::PropMap::new();
            changed.insert("Discovering".to_owned(), Variant(Box::new(discovering)));
            if let Some(powered) = powered {
                changed.insert("Powered".to_owned(), Variant(Box::new(powered)));
            }
            Message::new_signal(
                "/org/bluez/hci0",
                "org.freedesktop.DBus.Properties",
                "PropertiesChanged",
            )
            .unwrap()
            .append3(ADAPTER_INTERFACE, changed, Vec::<String>::new())
        };
        assert_eq!(translate_properties_changed(&signal(true, None)), None);
        let stopped = translate_properties_changed(&signal(false, None)).unwrap();
        assert!(SignalScope::Devices("hci0".to_owned()).accepts(&stopped));
        assert!(!SignalScope::Devices("hci1".to_owned()).accepts(&stopped));
        assert!(!SignalScope::Adapter("hci0".to_owned()).accepts(&stopped));
        let stopped_and_unpowered =
            translate_properties_changed(&signal(false, Some(false))).unwrap();
        assert!(SignalScope::Devices("hci0".to_owned()).accepts(&stopped_and_unpowered));
        assert!(SignalScope::Adapter("hci0".to_owned()).accepts(&stopped_and_unpowered));
    }

    #[test]
    fn admits_properties_used_by_control_and_observation() {
        let adapter = Message::new_signal(
            "/org/bluez/hci0",
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
        )
        .expect("test signal")
        .append3(
            ADAPTER_INTERFACE,
            dbus::arg::PropMap::new(),
            vec!["Powered".to_owned()],
        );
        assert_eq!(
            translate_properties_changed(&adapter),
            Some(BluezSignal::AdapterChanged("hci0".to_owned()))
        );

        let device = Message::new_signal(
            "/org/bluez/hci0/dev_02_00_00_00_00_0A",
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
        )
        .expect("test signal")
        .append3(
            DEVICE_INTERFACE,
            {
                let mut properties = dbus::arg::PropMap::new();
                properties.insert(
                    "ServiceData".to_owned(),
                    Variant(Box::new(HashMap::<String, Vec<u8>>::new())),
                );
                properties
            },
            Vec::<String>::new(),
        );
        assert!(matches!(
            translate_properties_changed(&device),
            Some(BluezSignal::DeviceChanged { adapter, address })
                if adapter == "hci0"
                    && address == Address::from_str("02:00:00:00:00:0A").expect("test address")
        ));
    }

    #[test]
    fn parses_only_canonical_adapter_and_device_paths() {
        assert_eq!(
            parse_object_path("/org/bluez/hci7"),
            Some(BluezObject::Adapter("hci7".to_owned()))
        );
        assert_eq!(
            parse_object_path("/org/bluez/hci7/dev_02_00_00_00_00_0A"),
            Some(BluezObject::Device {
                adapter: "hci7".to_owned(),
                address: Address::from_str("02:00:00:00:00:0A").expect("test address"),
            })
        );

        assert_eq!(parse_object_path("/org/bluez/hci7/dev_bad"), None);
        assert_eq!(parse_object_path("/org/bluez/hci7/other"), None);
        assert_eq!(parse_object_path("/org/bluez/hci7/child/extra"), None);
        assert_eq!(
            parse_object_path(&format!("/org/bluez/{}", "a".repeat(65))),
            None
        );
    }

    #[test]
    fn owned_control_distinguishes_rejection_from_ambiguous_failure() {
        assert_eq!(
            classify_owned_dbus_error(dbus::Error::new_custom(
                "org.bluez.Error.Rejected",
                "test rejection",
            )),
            BluezError::Rejected
        );
        for name in [
            "org.bluez.Error.NotReady",
            "org.bluez.Error.Failed",
            "org.bluez.Error.InProgress",
            "org.bluez.Error.AlreadyExists",
        ] {
            assert_eq!(
                classify_owned_dbus_error(dbus::Error::new_custom(name, "test rejection")),
                BluezError::Unavailable,
                "{name} is an explicit daemon reply"
            );
        }
        assert_eq!(
            classify_owned_dbus_error(dbus::Error::new_custom(
                "org.freedesktop.DBus.Error.NoReply",
                "test missing reply",
            )),
            BluezError::CleanupUnconfirmed
        );
        assert_eq!(
            classify_owned_dbus_error(dbus::Error::new_custom(
                "org.freedesktop.DBus.Error.Timeout",
                "test timeout",
            )),
            BluezError::CleanupUnconfirmed
        );
    }

    #[test]
    fn adapter_object_decode_ignores_device_overflow() {
        let mut objects = HashMap::new();
        for index in 0..=INITIAL_DEVICE_CAPACITY {
            let path = Path::new(format!(
                "/org/bluez/hci0/dev_02_00_00_00_{:02X}_{:02X}",
                index >> 8,
                index & 0xff
            ))
            .expect("test device path")
            .into_static();
            let mut interfaces = HashMap::new();
            interfaces.insert(DEVICE_INTERFACE.to_owned(), dbus::arg::PropMap::new());
            objects.insert(path, interfaces);
        }
        let mut interfaces = HashMap::new();
        interfaces.insert(ADAPTER_INTERFACE.to_owned(), dbus::arg::PropMap::new());
        objects.insert(
            Path::new("/org/bluez/hci7")
                .expect("test adapter path")
                .into_static(),
            interfaces,
        );
        let message = Message::new_signal("/test", "test.Interface", "Objects")
            .expect("test message")
            .append1(objects);

        let decoded = message
            .read_all::<AdapterObjectsReply>()
            .expect("typed adapter-object reply")
            .into_names()
            .expect("bounded adapter names");

        assert_eq!(decoded, ["hci7"]);
    }

    #[test]
    fn device_object_decode_bounds_only_the_selected_adapter() {
        let mut objects = HashMap::new();
        for index in 0..=INITIAL_DEVICE_CAPACITY {
            let path = Path::new(format!(
                "/org/bluez/hci1/dev_02_00_00_00_{:02X}_{:02X}",
                index >> 8,
                index & 0xff
            ))
            .expect("test device path")
            .into_static();
            let mut interfaces = HashMap::new();
            interfaces.insert(DEVICE_INTERFACE.to_owned(), dbus::arg::PropMap::new());
            objects.insert(path, interfaces);
        }
        let mut interfaces = HashMap::new();
        interfaces.insert(DEVICE_INTERFACE.to_owned(), dbus::arg::PropMap::new());
        objects.insert(
            Path::new("/org/bluez/hci0/dev_02_00_00_00_00_0A")
                .expect("test device path")
                .into_static(),
            interfaces,
        );
        let message = Message::new_signal("/test", "test.Interface", "Objects")
            .expect("test message")
            .append1(objects);

        assert_eq!(
            device_addresses_from_reply(&message, "hci0"),
            Ok(vec![
                Address::from_str("02:00:00:00:00:0A").expect("test address")
            ])
        );

        let message = Message::new_signal("/test", "test.Interface", "Objects")
            .expect("test message")
            .append1({
                let mut objects = HashMap::new();
                for index in 0..=INITIAL_DEVICE_CAPACITY {
                    let path = Path::new(format!(
                        "/org/bluez/hci1/dev_02_00_00_00_{:02X}_{:02X}",
                        index >> 8,
                        index & 0xff
                    ))
                    .expect("test device path")
                    .into_static();
                    let mut interfaces = HashMap::new();
                    interfaces.insert(DEVICE_INTERFACE.to_owned(), dbus::arg::PropMap::new());
                    objects.insert(path, interfaces);
                }
                objects
            });
        assert_eq!(
            device_addresses_from_reply(&message, "hci1"),
            Err(BluezError::CapacityExceeded)
        );

        let mut objects = HashMap::new();
        for index in 1..=MANAGED_ADAPTER_CAPACITY + 1 {
            let path = Path::new(format!("/org/bluez/hci{index}/dev_02_00_00_00_00_0A"))
                .expect("test device path")
                .into_static();
            let mut interfaces = HashMap::new();
            interfaces.insert(DEVICE_INTERFACE.to_owned(), dbus::arg::PropMap::new());
            objects.insert(path, interfaces);
        }
        let mut interfaces = HashMap::new();
        interfaces.insert(DEVICE_INTERFACE.to_owned(), dbus::arg::PropMap::new());
        objects.insert(
            Path::new("/org/bluez/hci0/dev_02_00_00_00_00_0B")
                .expect("test device path")
                .into_static(),
            interfaces,
        );
        let message = Message::new_signal("/test", "test.Interface", "Objects")
            .expect("test message")
            .append1(objects);
        assert_eq!(
            device_addresses_from_reply(&message, "hci0"),
            Ok(vec![
                Address::from_str("02:00:00:00:00:0B").expect("test address")
            ])
        );
    }

    #[tokio::test]
    async fn preserves_accepted_order_before_overflow() {
        let (mut admission, mut signals) = signal_channel();
        let mut overflowed = false;

        for index in 0..SIGNAL_CAPACITY {
            assert!(admission.admit(
                BluezSignal::AdapterChanged(format!("hci{index}")),
                &mut overflowed
            ));
        }
        assert!(!admission.admit(
            BluezSignal::AdapterChanged("hci-overflow".to_owned()),
            &mut overflowed
        ));
        assert!(overflowed);

        for index in 0..SIGNAL_CAPACITY {
            assert_eq!(
                signals.recv().await,
                Some(BluezSignal::AdapterChanged(format!("hci{index}")))
            );
        }
        assert_eq!(signals.recv().await, Some(BluezSignal::Overflow));
        assert!(!admission.admit(
            BluezSignal::AdapterAdded("hci1".to_owned()),
            &mut overflowed
        ));
        assert!(signals.try_recv().is_err());
    }
}
