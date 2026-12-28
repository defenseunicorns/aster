use crate::{ASTER_ROSTER_BEACON_V1_BYTES, ASTER_ROSTER_SERVICE_UUID};
use bluer::{Address, AddressType};
use dbus::{
    Message,
    arg::{AppendAll, ReadAll, RefArg, Variant},
    message::{MatchRule, SignalArgs},
    nonblock::{
        MsgMatch, Proxy, SyncConnection,
        stdintf::org_freedesktop_dbus::{
            ObjectManager, ObjectManagerInterfacesAdded, ObjectManagerInterfacesRemoved,
            Properties, PropertiesPropertiesChanged,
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
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch},
    task::JoinHandle,
};

mod advertisement;
mod discovery;

pub(crate) use advertisement::{AdvertisementSpec, BluezAdvertisement};
pub(crate) use discovery::{BluezDiscovery, DiscoverySignal, DiscoveryTermination};

const BLUEZ_SERVICE: &str = "org.bluez";
const DBUS_SERVICE: &str = "org.freedesktop.DBus";
const ADAPTER_INTERFACE: &str = "org.bluez.Adapter1";
const DEVICE_INTERFACE: &str = "org.bluez.Device1";
const BLUEZ_ROOT: &str = "/org/bluez";
const METHOD_TIMEOUT: Duration = Duration::from_secs(120);
const ADAPTER_NAME_MAX_BYTES: usize = 64;
const INITIAL_DEVICE_CAPACITY: usize = 256;
const SIGNAL_CAPACITY: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BluezError {
    Unavailable,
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
    pub(crate) connected: bool,
    pub(crate) roster_data: RosterData,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum BluezSignal {
    OwnerLost,
    AdapterAdded(String),
    AdapterRemoved(String),
    AdapterChanged(String),
    DeviceAdded { adapter: String, address: Address },
    DeviceRemoved { adapter: String, address: Address },
    DeviceChanged { adapter: String, address: Address },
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
            | (Self::Controllers, BluezSignal::AdapterRemoved(_))
            | (Self::Controllers, BluezSignal::AdapterChanged(_)) => true,
            (Self::Adapter(expected), BluezSignal::AdapterRemoved(name))
            | (Self::Adapter(expected), BluezSignal::AdapterChanged(name)) => expected == name,
            (
                Self::Devices(expected),
                BluezSignal::DeviceAdded { adapter, .. }
                | BluezSignal::DeviceRemoved { adapter, .. }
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

struct BluezClientInner {
    connection: Arc<SyncConnection>,
    owner: BusName<'static>,
    valid: watch::Sender<bool>,
    io_task: JoinHandle<()>,
}

impl Drop for BluezClientInner {
    fn drop(&mut self) {
        self.io_task.abort();
    }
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
        let (resource, connection) = tokio::task::spawn_blocking(connection::new_system_sync)
            .await
            .map_err(|_| BluezError::Unavailable)?
            .map_err(|_| BluezError::Unavailable)?;
        let owner = bluez_owner(&connection).await.and_then(|name| {
            BusName::new(name)
                .map(BusName::into_static)
                .map_err(|_| BluezError::InvalidData)
        })?;
        let (valid, _) = watch::channel(true);
        let validity = valid.clone();
        let io_task = tokio::spawn(async move {
            let _ = resource.await;
            validity.send_replace(false);
        });
        Ok(Self {
            inner: Arc::new(BluezClientInner {
                connection,
                owner,
                valid,
                io_task,
            }),
        })
    }

    pub(crate) async fn subscribe(&self, scope: SignalScope) -> Result<BluezSignals, BluezError> {
        scope.validate()?;
        self.ensure_owner_current().await?;
        let (admission, mut signals) = signal_channel();
        let mut matches = Vec::with_capacity(4);

        let owner_change = MatchRule::new_signal(DBUS_SERVICE, "NameOwnerChanged")
            .with_strict_sender(DBUS_SERVICE)
            .with_path("/org/freedesktop/DBus");
        let expected_owner = self.inner.owner.clone();
        let owner_validity = self.inner.valid.clone();
        matches.push(
            self.inner
                .connection
                .add_match(owner_change)
                .await
                .map_err(classify_dbus_error)?
                .msg_cb(move |message| {
                    if !is_expected_sender_name(&message, DBUS_SERVICE) {
                        return true;
                    }
                    let Ok((name, old_owner, new_owner)) =
                        message.read3::<String, String, String>()
                    else {
                        return true;
                    };
                    if name == BLUEZ_SERVICE
                        && old_owner == expected_owner.as_ref()
                        && new_owner != expected_owner.as_ref()
                    {
                        owner_validity.send_replace(false);
                    }
                    true
                }),
        );

        matches.push(
            self.add_bluez_signal_match(
                ObjectManagerInterfacesAdded::match_rule(None, None),
                scope.clone(),
                admission.clone(),
                translate_interfaces_added,
            )
            .await?,
        );
        matches.push(
            self.add_bluez_signal_match(
                ObjectManagerInterfacesRemoved::match_rule(None, None),
                scope.clone(),
                admission.clone(),
                translate_interfaces_removed,
            )
            .await?,
        );
        matches.push(
            self.add_bluez_signal_match(
                PropertiesPropertiesChanged::match_rule(None, None),
                scope,
                admission.clone(),
                translate_properties_changed,
            )
            .await?,
        );

        let mut validity = self.inner.valid.subscribe();
        signals.validity_task = Some(tokio::spawn(async move {
            loop {
                if !*validity.borrow_and_update() || validity.changed().await.is_err() {
                    admission.terminate(BluezSignal::OwnerLost);
                    return;
                }
            }
        }));
        signals.signal_matches = matches;
        Ok(signals)
    }

    async fn add_bluez_signal_match(
        &self,
        rule: MatchRule<'static>,
        scope: SignalScope,
        admission: SignalAdmission,
        translate: fn(&Message) -> Option<BluezSignal>,
    ) -> Result<MsgMatch, BluezError> {
        let expected_owner = self.inner.owner.clone();
        self.inner
            .connection
            .add_match(rule.with_strict_sender(expected_owner.clone()))
            .await
            .map_err(classify_dbus_error)
            .map(|message_match| {
                message_match.msg_cb(move |message| {
                    route_bluez_signal(&message, &expected_owner, &scope, &admission, translate);
                    true
                })
            })
    }

    pub(crate) async fn adapter_names(&self) -> Result<Vec<String>, BluezError> {
        let objects = self.managed_objects().await?;
        let mut names = objects
            .into_iter()
            .filter_map(|(path, interfaces)| {
                if !interfaces.contains_key(ADAPTER_INTERFACE) {
                    return None;
                }
                match parse_object_path(path.as_ref()) {
                    Some(BluezObject::Adapter(name)) => Some(name),
                    _ => None,
                }
            })
            .collect::<Vec<_>>();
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
        let objects = self.managed_objects().await?;
        let mut addresses = objects
            .into_iter()
            .filter_map(|(path, interfaces)| {
                if !interfaces.contains_key(DEVICE_INTERFACE) {
                    return None;
                }
                match parse_object_path(path.as_ref()) {
                    Some(BluezObject::Device {
                        adapter: found,
                        address,
                    }) if found == adapter => Some(address),
                    _ => None,
                }
            })
            .collect::<Vec<_>>();
        addresses.sort_unstable();
        addresses.dedup();
        if addresses.len() > INITIAL_DEVICE_CAPACITY {
            return Err(BluezError::CapacityExceeded);
        }
        Ok(addresses)
    }

    pub(crate) async fn device_snapshot(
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
        let connected = self
            .property::<bool>(&path, DEVICE_INTERFACE, "Connected")
            .await?;
        let roster_data = self.roster_data(&path).await?;
        Ok(DeviceSnapshot {
            address_type,
            connected,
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

    async fn managed_objects(
        &self,
    ) -> Result<HashMap<Path<'static>, HashMap<String, dbus::arg::PropMap>>, BluezError> {
        self.ensure_owner_current().await?;
        let result = Proxy::new(
            BLUEZ_SERVICE,
            "/",
            METHOD_TIMEOUT,
            self.inner.connection.clone(),
        )
        .get_managed_objects()
        .await
        .map_err(classify_dbus_error)?;
        self.ensure_owner_current().await?;
        Ok(result)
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
            BLUEZ_SERVICE,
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
        if current == self.inner.owner.as_ref() {
            Ok(())
        } else {
            self.inner.valid.send_replace(false);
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
        self.ensure_owner_current().await?;
        let result = Proxy::new(
            BLUEZ_SERVICE,
            path,
            METHOD_TIMEOUT,
            self.inner.connection.clone(),
        )
        .method_call(interface, member, arguments)
        .await
        .map_err(classify_dbus_error)?;
        self.ensure_owner_current().await?;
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
    scope: &SignalScope,
    admission: &SignalAdmission,
    translate: fn(&Message) -> Option<BluezSignal>,
) {
    if is_expected_sender(message, expected_owner)
        && let Some(signal) = translate(message)
        && scope.accepts(&signal)
    {
        admission.admit(signal);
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
        BluezObject::Device { adapter, address }
            if removed
                .interfaces
                .iter()
                .any(|name| name == DEVICE_INTERFACE) =>
        {
            Some(BluezSignal::DeviceRemoved { adapter, address })
        }
        _ => None,
    }
}

fn translate_properties_changed(message: &Message) -> Option<BluezSignal> {
    let path = message.path()?;
    let changed = PropertiesPropertiesChanged::from_message(message)?;
    match parse_object_path(path.as_ref())? {
        BluezObject::Adapter(name) if changed.interface_name == ADAPTER_INTERFACE => {
            Some(BluezSignal::AdapterChanged(name))
        }
        BluezObject::Device { adapter, address } if changed.interface_name == DEVICE_INTERFACE => {
            Some(BluezSignal::DeviceChanged { adapter, address })
        }
        _ => None,
    }
}

struct SignalEnvelope {
    signal: BluezSignal,
    _permit: Option<OwnedSemaphorePermit>,
}

struct SignalAdmissionState {
    open: bool,
}

#[derive(Clone)]
struct SignalAdmission {
    sender: mpsc::Sender<SignalEnvelope>,
    permits: Arc<Semaphore>,
    state: Arc<Mutex<SignalAdmissionState>>,
}

impl SignalAdmission {
    fn admit(&self, signal: BluezSignal) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !state.open {
            return false;
        }
        let permit = match self.permits.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                state.open = false;
                let _ = self.sender.try_send(SignalEnvelope {
                    signal: BluezSignal::Overflow,
                    _permit: None,
                });
                return false;
            }
        };
        if self
            .sender
            .try_send(SignalEnvelope {
                signal,
                _permit: Some(permit),
            })
            .is_err()
        {
            state.open = false;
            return false;
        }
        true
    }

    fn terminate(&self, signal: BluezSignal) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.open {
            state.open = false;
            let _ = self.sender.try_send(SignalEnvelope {
                signal,
                _permit: None,
            });
        }
    }
}

fn signal_channel() -> (SignalAdmission, BluezSignals) {
    let (sender, receiver) = mpsc::channel(SIGNAL_CAPACITY + 1);
    (
        SignalAdmission {
            sender,
            permits: Arc::new(Semaphore::new(SIGNAL_CAPACITY)),
            state: Arc::new(Mutex::new(SignalAdmissionState { open: true })),
        },
        BluezSignals {
            receiver,
            signal_matches: Vec::new(),
            validity_task: None,
        },
    )
}

pub(crate) struct BluezSignals {
    receiver: mpsc::Receiver<SignalEnvelope>,
    signal_matches: Vec<MsgMatch>,
    validity_task: Option<JoinHandle<()>>,
}

impl BluezSignals {
    #[cfg(test)]
    pub(crate) async fn recv(&mut self) -> Option<BluezSignal> {
        self.receiver.recv().await.map(|envelope| envelope.signal)
    }

    #[cfg(test)]
    fn try_recv(&mut self) -> Result<BluezSignal, mpsc::error::TryRecvError> {
        self.receiver.try_recv().map(|envelope| envelope.signal)
    }
}

impl Drop for BluezSignals {
    fn drop(&mut self) {
        if let Some(task) = self.validity_task.take() {
            task.abort();
        }
    }
}

impl Stream for BluezSignals {
    type Item = BluezSignal;

    fn poll_next(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.receiver)
            .poll_recv(context)
            .map(|envelope| envelope.map(|envelope| envelope.signal))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bluer::Address;
    use dbus::{Message, strings::BusName};
    use std::str::FromStr;

    #[test]
    fn rejects_wrong_signal_sender() {
        let expected = BusName::new(":1.42").expect("test unique bus name");
        let mut message = Message::new_signal(
            "/org/bluez/hci0",
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
        )
        .expect("test signal")
        .append3(
            ADAPTER_INTERFACE,
            dbus::arg::PropMap::new(),
            Vec::<String>::new(),
        );
        let (admission, mut signals) = signal_channel();
        let scope = SignalScope::Controllers;

        message.set_sender(Some(BusName::new(":1.41").expect("test sender")));
        route_bluez_signal(
            &message,
            &expected,
            &scope,
            &admission,
            translate_properties_changed,
        );
        assert!(signals.try_recv().is_err());

        message.set_sender(Some(expected.clone()));
        route_bluez_signal(
            &message,
            &expected,
            &scope,
            &admission,
            translate_properties_changed,
        );
        assert_eq!(
            signals.try_recv(),
            Ok(BluezSignal::AdapterChanged("hci0".to_owned()))
        );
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

    #[tokio::test]
    async fn preserves_accepted_order_before_overflow() {
        let (admission, mut signals) = signal_channel();

        for index in 0..SIGNAL_CAPACITY {
            assert!(admission.admit(BluezSignal::AdapterChanged(format!("hci{index}"))));
        }
        assert!(!admission.admit(BluezSignal::AdapterChanged("hci-overflow".to_owned())));

        for index in 0..SIGNAL_CAPACITY {
            assert_eq!(
                signals.recv().await,
                Some(BluezSignal::AdapterChanged(format!("hci{index}")))
            );
        }
        assert_eq!(signals.recv().await, Some(BluezSignal::Overflow));
    }

    #[tokio::test]
    async fn accepts_no_normal_signal_after_overflow() {
        let (admission, mut signals) = signal_channel();

        for index in 0..SIGNAL_CAPACITY {
            assert!(admission.admit(BluezSignal::AdapterChanged(format!("hci{index}"))));
        }
        assert!(!admission.admit(BluezSignal::AdapterRemoved("hci0".to_owned())));
        assert!(!admission.admit(BluezSignal::AdapterAdded("hci1".to_owned())));

        for _ in 0..SIGNAL_CAPACITY {
            assert!(matches!(
                signals.recv().await,
                Some(BluezSignal::AdapterChanged(_))
            ));
        }
        assert_eq!(signals.recv().await, Some(BluezSignal::Overflow));
        assert!(signals.try_recv().is_err());
    }
}
