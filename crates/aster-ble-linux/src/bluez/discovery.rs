use super::{
    BluezClient, BluezError, BluezSignal, BluezSignals, DeviceSnapshot, SignalScope, adapter_path,
};
use bluer::Address;
use dbus::{
    arg::{PropMap, Variant},
    strings::Path,
};
use futures::StreamExt;

const ADAPTER_INTERFACE: &str = "org.bluez.Adapter1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DiscoveryTermination {
    OwnerLost,
    IngressOverflow,
    DaemonStopped,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DiscoverySignal {
    Snapshot(Address),
    Terminated(DiscoveryTermination),
}

trait DiscoveryControl {
    async fn subscribe(&self, scope: SignalScope) -> Result<BluezSignals, BluezError>;
    async fn set_filter(&self, path: Path<'static>, filter: PropMap) -> Result<(), BluezError>;
    async fn start_discovery(&self, path: Path<'static>) -> Result<(), BluezError>;
}

impl DiscoveryControl for BluezClient {
    async fn subscribe(&self, scope: SignalScope) -> Result<BluezSignals, BluezError> {
        BluezClient::subscribe(self, scope).await
    }

    async fn set_filter(&self, path: Path<'static>, filter: PropMap) -> Result<(), BluezError> {
        self.call_method(path, ADAPTER_INTERFACE, "SetDiscoveryFilter", (filter,))
            .await
    }

    async fn start_discovery(&self, path: Path<'static>) -> Result<(), BluezError> {
        self.call_owned_method(path, ADAPTER_INTERFACE, "StartDiscovery", ())
            .await
    }
}

async fn start_with<C>(
    control: &C,
    adapter: &str,
    service_uuid: [u8; 16],
) -> Result<BluezSignals, BluezError>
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
    control.start_discovery(path).await?;
    Ok(signals)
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
        BluezSignal::DiscoveryStopped { .. } => Some(DiscoverySignal::Terminated(
            DiscoveryTermination::DaemonStopped,
        )),
        BluezSignal::OwnerLost | BluezSignal::AdapterRemoved(_) => {
            Some(DiscoverySignal::Terminated(DiscoveryTermination::OwnerLost))
        }
        BluezSignal::Overflow => Some(DiscoverySignal::Terminated(
            DiscoveryTermination::IngressOverflow,
        )),
        BluezSignal::AdapterAdded(_) | BluezSignal::AdapterChanged(_) => None,
    }
}

pub(crate) struct BluezDiscovery {
    client: BluezClient,
    adapter: String,
    signals: BluezSignals,
}

impl BluezDiscovery {
    pub(crate) async fn start(
        client: BluezClient,
        adapter: &str,
        service_uuid: [u8; 16],
    ) -> Result<Self, BluezError> {
        let signals = start_with(&client, adapter, service_uuid).await?;
        Ok(Self {
            client,
            adapter: adapter.to_owned(),
            signals,
        })
    }

    pub(crate) async fn initial_devices(&self) -> Result<Vec<Address>, BluezError> {
        self.client.device_addresses(&self.adapter).await
    }

    pub(crate) async fn snapshot(&self, address: Address) -> Result<DeviceSnapshot, BluezError> {
        self.client.discovery_snapshot(&self.adapter, address).await
    }

    pub(crate) async fn next_signal(&mut self) -> Result<DiscoverySignal, BluezError> {
        loop {
            match self.signals.next().await {
                Some(signal) => {
                    if let Some(signal) = map_signal(signal) {
                        // A stop notice can predate this client's StartDiscovery reply.
                        if signal
                            == DiscoverySignal::Terminated(DiscoveryTermination::DaemonStopped)
                            && self.is_discovering().await?
                        {
                            continue;
                        }
                        return Ok(signal);
                    }
                }
                None => {
                    return Ok(DiscoverySignal::Terminated(DiscoveryTermination::OwnerLost));
                }
            }
        }
    }

    pub(crate) async fn stop(&mut self) -> Result<(), BluezError> {
        let path = adapter_path(&self.adapter)?;
        let result = self
            .client
            .call_cleanup_method(path, ADAPTER_INTERFACE, "StopDiscovery", ())
            .await;
        self.signals.close();
        result
    }

    pub(crate) fn signal_overflowed(&self) -> bool {
        self.client.signal_overflowed()
    }

    async fn is_discovering(&self) -> Result<bool, BluezError> {
        self.client
            .property(
                &adapter_path(&self.adapter)?,
                ADAPTER_INTERFACE,
                "Discovering",
            )
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ASTER_ROSTER_SERVICE_UUID;
    use std::sync::Mutex;

    #[derive(Clone, Debug, Eq, PartialEq)]
    struct CapturedFilter {
        uuids: Vec<String>,
        transport: String,
        duplicate_data: bool,
    }

    #[derive(Default)]
    struct FakeControl {
        calls: Mutex<Vec<&'static str>>,
        filter: Mutex<Option<CapturedFilter>>,
    }

    impl DiscoveryControl for FakeControl {
        async fn subscribe(&self, scope: SignalScope) -> Result<BluezSignals, BluezError> {
            assert_eq!(scope, SignalScope::Devices("hci0".to_owned()));
            self.calls.lock().unwrap().push("subscribe");
            Ok(super::super::signal_channel().1)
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
    async fn subscribes_before_filter_and_start() {
        let control = FakeControl::default();

        let _signals = start_with(&control, "hci0", ASTER_ROSTER_SERVICE_UUID)
            .await
            .unwrap();

        assert_eq!(
            *control.calls.lock().unwrap(),
            ["subscribe", "filter", "start"]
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
}
