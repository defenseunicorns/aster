use super::{
    BluezClient, BluezError, BluezSignal, BluezSignals, DeviceSnapshot, SignalScope, adapter_path,
};
use bluer::Address;
use dbus::{
    arg::{PropMap, Variant},
    strings::Path,
};
use futures::{Stream, StreamExt};

const ADAPTER_INTERFACE: &str = "org.bluez.Adapter1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DiscoveryTermination {
    OwnerLost,
    IngressOverflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DiscoverySignal {
    Snapshot(Address),
    Removed(Address),
    Terminated(DiscoveryTermination),
}

trait DiscoveryControl {
    type Signals: Stream<Item = BluezSignal> + Send + Unpin;

    async fn subscribe(&self, scope: SignalScope) -> Result<Self::Signals, BluezError>;
    async fn set_filter(&self, path: Path<'static>, filter: PropMap) -> Result<(), BluezError>;
    async fn start_discovery(&self, path: Path<'static>) -> Result<(), BluezError>;
    async fn device_addresses(&self, adapter: &str) -> Result<Vec<Address>, BluezError>;
    async fn stop_discovery(&self, path: Path<'static>) -> Result<(), BluezError>;
}

impl DiscoveryControl for BluezClient {
    type Signals = BluezSignals;

    async fn subscribe(&self, scope: SignalScope) -> Result<Self::Signals, BluezError> {
        BluezClient::subscribe(self, scope).await
    }

    async fn set_filter(&self, path: Path<'static>, filter: PropMap) -> Result<(), BluezError> {
        self.call_method(path, ADAPTER_INTERFACE, "SetDiscoveryFilter", (filter,))
            .await
    }

    async fn start_discovery(&self, path: Path<'static>) -> Result<(), BluezError> {
        self.call_method(path, ADAPTER_INTERFACE, "StartDiscovery", ())
            .await
    }

    async fn device_addresses(&self, adapter: &str) -> Result<Vec<Address>, BluezError> {
        BluezClient::device_addresses(self, adapter).await
    }

    async fn stop_discovery(&self, path: Path<'static>) -> Result<(), BluezError> {
        self.call_method(path, ADAPTER_INTERFACE, "StopDiscovery", ())
            .await
    }
}

struct DiscoveryStart<S> {
    signals: S,
    initial_devices: Vec<Address>,
    initial_capacity_exceeded: bool,
}

async fn start_with<C>(
    control: &C,
    adapter: &str,
    service_uuid: [u8; 16],
) -> Result<DiscoveryStart<C::Signals>, BluezError>
where
    C: DiscoveryControl,
{
    let path = adapter_path(adapter)?;
    let signals = control
        .subscribe(SignalScope::Devices(adapter.to_owned()))
        .await?;
    control
        .set_filter(path.clone(), discovery_filter(service_uuid))
        .await?;
    control.start_discovery(path.clone()).await?;
    let (initial_devices, initial_capacity_exceeded) = match control.device_addresses(adapter).await
    {
        Ok(addresses) => (addresses, false),
        Err(BluezError::CapacityExceeded) => (Vec::new(), true),
        Err(error) => {
            return match control.stop_discovery(path).await {
                Ok(()) => Err(error),
                Err(cleanup_error) => Err(cleanup_error),
            };
        }
    };
    Ok(DiscoveryStart {
        signals,
        initial_devices,
        initial_capacity_exceeded,
    })
}

fn discovery_filter(service_uuid: [u8; 16]) -> PropMap {
    let mut filter = PropMap::new();
    filter.insert(
        "UUIDs".to_owned(),
        Variant(Box::new(vec![
            bluer::Uuid::from_bytes(service_uuid).to_string(),
        ])),
    );
    filter.insert("Transport".to_owned(), Variant(Box::new("le".to_owned())));
    filter.insert("DuplicateData".to_owned(), Variant(Box::new(true)));
    filter
}

fn map_signal(signal: BluezSignal) -> Option<DiscoverySignal> {
    match signal {
        BluezSignal::DeviceAdded { address, .. } | BluezSignal::DeviceChanged { address, .. } => {
            Some(DiscoverySignal::Snapshot(address))
        }
        BluezSignal::DeviceRemoved { address, .. } => Some(DiscoverySignal::Removed(address)),
        BluezSignal::OwnerLost | BluezSignal::AdapterRemoved(_) => {
            Some(DiscoverySignal::Terminated(DiscoveryTermination::OwnerLost))
        }
        BluezSignal::Overflow => Some(DiscoverySignal::Terminated(
            DiscoveryTermination::IngressOverflow,
        )),
        BluezSignal::AdapterAdded(_) | BluezSignal::AdapterChanged(_) => None,
    }
}

#[derive(Default)]
struct StopState {
    started: bool,
    result: Option<Result<(), BluezError>>,
}

async fn stop_with<C>(
    state: &mut StopState,
    control: &C,
    path: Path<'static>,
) -> Result<(), BluezError>
where
    C: DiscoveryControl,
{
    if let Some(result) = state.result {
        return result;
    }
    if state.started {
        return Err(BluezError::Unavailable);
    }
    state.started = true;
    let result = control.stop_discovery(path).await;
    state.result = Some(result);
    result
}

pub(crate) struct BluezDiscovery {
    client: BluezClient,
    adapter: String,
    signals: BluezSignals,
    initial_devices: Vec<Address>,
    initial_capacity_exceeded: bool,
    stop: StopState,
}

impl BluezDiscovery {
    pub(crate) async fn start(
        client: BluezClient,
        adapter: &str,
        service_uuid: [u8; 16],
    ) -> Result<Self, BluezError> {
        let started = start_with(&client, adapter, service_uuid).await?;
        Ok(Self {
            client,
            adapter: adapter.to_owned(),
            signals: started.signals,
            initial_devices: started.initial_devices,
            initial_capacity_exceeded: started.initial_capacity_exceeded,
            stop: StopState::default(),
        })
    }

    pub(crate) fn initial_devices(&mut self) -> Vec<Address> {
        std::mem::take(&mut self.initial_devices)
    }

    pub(crate) const fn initial_capacity_exceeded(&self) -> bool {
        self.initial_capacity_exceeded
    }

    pub(crate) async fn snapshot(&self, address: Address) -> Result<DeviceSnapshot, BluezError> {
        self.client.device_snapshot(&self.adapter, address).await
    }

    pub(crate) async fn next_signal(&mut self) -> DiscoverySignal {
        loop {
            match self.signals.next().await {
                Some(signal) => {
                    if let Some(signal) = map_signal(signal) {
                        return signal;
                    }
                }
                None => {
                    return DiscoverySignal::Terminated(DiscoveryTermination::OwnerLost);
                }
            }
        }
    }

    pub(crate) async fn stop(&mut self) -> Result<(), BluezError> {
        let path = adapter_path(&self.adapter)?;
        stop_with(&mut self.stop, &self.client, path).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ASTER_ROSTER_SERVICE_UUID;
    use futures::stream;
    use std::{
        collections::VecDeque,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        time::Duration,
    };
    use tokio::sync::Notify;

    #[derive(Clone, Debug, Eq, PartialEq)]
    struct CapturedFilter {
        uuids: Vec<String>,
        transport: String,
        duplicate_data: bool,
    }

    struct FakeControl {
        calls: Mutex<Vec<&'static str>>,
        filter: Mutex<Option<CapturedFilter>>,
        signals: Mutex<VecDeque<BluezSignal>>,
        addresses: Mutex<Option<Result<Vec<Address>, BluezError>>>,
        stop_calls: AtomicUsize,
        stop_started: Notify,
        stop_allowed: Notify,
        block_stop: AtomicBool,
    }

    impl FakeControl {
        fn new(addresses: Result<Vec<Address>, BluezError>) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                filter: Mutex::new(None),
                signals: Mutex::new(VecDeque::new()),
                addresses: Mutex::new(Some(addresses)),
                stop_calls: AtomicUsize::new(0),
                stop_started: Notify::new(),
                stop_allowed: Notify::new(),
                block_stop: AtomicBool::new(false),
            }
        }
    }

    impl DiscoveryControl for FakeControl {
        type Signals = stream::Iter<std::collections::vec_deque::IntoIter<BluezSignal>>;

        async fn subscribe(&self, _scope: SignalScope) -> Result<Self::Signals, BluezError> {
            self.calls.lock().unwrap().push("subscribe");
            Ok(stream::iter(self.signals.lock().unwrap().clone()))
        }

        async fn set_filter(
            &self,
            _path: Path<'static>,
            mut filter: PropMap,
        ) -> Result<(), BluezError> {
            self.calls.lock().unwrap().push("filter");
            let captured = CapturedFilter {
                uuids: take_property(&mut filter, "UUIDs"),
                transport: take_property(&mut filter, "Transport"),
                duplicate_data: take_property(&mut filter, "DuplicateData"),
            };
            assert!(filter.is_empty());
            *self.filter.lock().unwrap() = Some(captured);
            Ok(())
        }

        async fn start_discovery(&self, _path: Path<'static>) -> Result<(), BluezError> {
            self.calls.lock().unwrap().push("start");
            Ok(())
        }

        async fn device_addresses(&self, _adapter: &str) -> Result<Vec<Address>, BluezError> {
            self.calls.lock().unwrap().push("snapshot");
            self.addresses.lock().unwrap().take().unwrap()
        }

        async fn stop_discovery(&self, _path: Path<'static>) -> Result<(), BluezError> {
            self.calls.lock().unwrap().push("stop");
            self.stop_calls.fetch_add(1, Ordering::AcqRel);
            self.stop_started.notify_one();
            if self.block_stop.load(Ordering::Acquire) {
                self.stop_allowed.notified().await;
            }
            Ok(())
        }
    }

    fn take_property<T>(filter: &mut PropMap, name: &str) -> T
    where
        T: dbus::arg::RefArg + Clone + 'static,
    {
        let value = filter.remove(name).expect("expected discovery property");
        dbus::arg::cast::<T>(value.0.as_ref()).unwrap().clone()
    }

    fn test_address(index: usize) -> Address {
        Address::new([2, 0, 0, 0, (index >> 8) as u8, index as u8])
    }

    #[tokio::test]
    async fn subscribes_before_filter_start_and_snapshot() {
        let control = FakeControl::new(Ok(Vec::new()));

        start_with(&control, "hci0", ASTER_ROSTER_SERVICE_UUID)
            .await
            .unwrap();

        assert_eq!(
            *control.calls.lock().unwrap(),
            ["subscribe", "filter", "start", "snapshot"]
        );
        assert_eq!(
            *control.filter.lock().unwrap(),
            Some(CapturedFilter {
                uuids: vec![bluer::Uuid::from_bytes(ASTER_ROSTER_SERVICE_UUID).to_string()],
                transport: "le".to_owned(),
                duplicate_data: true,
            })
        );
    }

    #[tokio::test]
    async fn keeps_the_256_device_boundary_separate_from_other_snapshot_failures() {
        let addresses = (0..256).map(test_address).collect::<Vec<_>>();
        let control = FakeControl::new(Ok(addresses.clone()));
        let started = start_with(&control, "hci0", ASTER_ROSTER_SERVICE_UUID)
            .await
            .unwrap();
        assert_eq!(started.initial_devices, addresses);
        assert!(!started.initial_capacity_exceeded);

        let control = FakeControl::new(Err(BluezError::CapacityExceeded));
        let started = start_with(&control, "hci0", ASTER_ROSTER_SERVICE_UUID)
            .await
            .unwrap();
        assert!(started.initial_devices.is_empty());
        assert!(started.initial_capacity_exceeded);

        let control = FakeControl::new(Err(BluezError::Unavailable));
        assert!(
            start_with(&control, "hci0", ASTER_ROSTER_SERVICE_UUID)
                .await
                .is_err()
        );
        assert_eq!(
            *control.calls.lock().unwrap(),
            ["subscribe", "filter", "start", "snapshot", "stop"]
        );
    }

    #[test]
    fn device_wakes_and_terminal_signals_map_to_closed_results() {
        let address = test_address(1);
        assert_eq!(
            map_signal(BluezSignal::DeviceAdded {
                adapter: "hci0".to_owned(),
                address,
            }),
            Some(DiscoverySignal::Snapshot(address))
        );
        assert_eq!(
            map_signal(BluezSignal::DeviceChanged {
                adapter: "hci0".to_owned(),
                address,
            }),
            Some(DiscoverySignal::Snapshot(address))
        );
        assert_eq!(
            map_signal(BluezSignal::OwnerLost),
            Some(DiscoverySignal::Terminated(DiscoveryTermination::OwnerLost))
        );
        assert_eq!(
            map_signal(BluezSignal::Overflow),
            Some(DiscoverySignal::Terminated(
                DiscoveryTermination::IngressOverflow
            ))
        );
    }

    #[tokio::test]
    async fn stop_sends_once_and_waits_for_the_reply() {
        let control = Arc::new(FakeControl::new(Ok(Vec::new())));
        control.block_stop.store(true, Ordering::Release);
        let task_control = control.clone();
        let stop = tokio::spawn(async move {
            let mut state = StopState::default();
            let result = stop_with(
                &mut state,
                task_control.as_ref(),
                adapter_path("hci0").unwrap(),
            )
            .await;
            (state, result)
        });

        tokio::time::timeout(Duration::from_secs(1), control.stop_started.notified())
            .await
            .unwrap();
        assert!(!stop.is_finished());
        control.stop_allowed.notify_one();
        let (mut state, result) = stop.await.unwrap();
        assert_eq!(result, Ok(()));
        assert_eq!(
            stop_with(&mut state, control.as_ref(), adapter_path("hci0").unwrap()).await,
            Ok(())
        );
        assert_eq!(control.stop_calls.load(Ordering::Acquire), 1);
    }
}
