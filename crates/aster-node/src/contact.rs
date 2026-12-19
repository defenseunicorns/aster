//! Owned selected-contact handle with explicit Iroh-only capabilities.

use aster_contact::{
    CarrierPeerEvidence, ContactError, ContactErrorKind, ContactFuture, ContactPreflight,
    ContactRequestHandler, FramedContact, FramedContactCapabilities, OrderedContact,
};
use std::{fmt, sync::Arc};

/// One owned adapter-neutral contact selected for a runtime session.
#[derive(Clone)]
pub(crate) enum SelectedContact {
    Iroh(aster_iroh::Connection),
    Ordered(Arc<dyn OrderedContact>),
}

impl SelectedContact {
    pub(crate) const fn from_iroh(connection: aster_iroh::Connection) -> Self {
        Self::Iroh(connection)
    }

    pub(crate) fn from_ordered(contact: Arc<dyn OrderedContact>) -> Self {
        Self::Ordered(contact)
    }

    /// Exposes the exact Iroh capability only to paths that require it.
    pub(crate) const fn iroh(&self) -> Option<&aster_iroh::Connection> {
        match self {
            Self::Iroh(connection) => Some(connection),
            Self::Ordered(_) => None,
        }
    }

    pub(crate) fn require_iroh(&self) -> Result<&aster_iroh::Connection, ContactError> {
        self.iroh().ok_or_else(|| {
            ContactError::new(
                ContactErrorKind::Unsupported,
                "selected contact does not provide the Iroh-only stream capability",
            )
        })
    }

    /// Consumes one capable ordered contact and activates its framed owner.
    pub(crate) fn into_framed(
        self,
    ) -> Result<
        (
            Arc<dyn FramedContact>,
            FramedContactCapabilities,
            CarrierPeerEvidence,
        ),
        ContactError,
    > {
        match self {
            Self::Iroh(_) => Err(ContactError::new(
                ContactErrorKind::Unsupported,
                "Iroh contact does not use BTLE framed mode",
            )),
            Self::Ordered(contact) => {
                let capabilities = contact.framed_capabilities().ok_or_else(|| {
                    ContactError::new(
                        ContactErrorKind::Unsupported,
                        "ordered contact does not support framed mode",
                    )
                })?;
                let peer_evidence = contact.peer_evidence();
                let framed = contact.activate_framed()?;
                Ok((framed, capabilities, peer_evidence))
            }
        }
    }
}

impl fmt::Debug for SelectedContact {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SelectedContact")
            .field(
                "kind",
                &match self {
                    Self::Iroh(_) => "iroh",
                    Self::Ordered(_) => "ordered",
                },
            )
            .field("peer", &"[REDACTED]")
            .finish()
    }
}

impl OrderedContact for SelectedContact {
    fn peer_evidence(&self) -> CarrierPeerEvidence {
        match self {
            Self::Iroh(connection) => OrderedContact::peer_evidence(connection),
            Self::Ordered(contact) => contact.peer_evidence(),
        }
    }

    fn max_frame_bytes(&self) -> usize {
        match self {
            Self::Iroh(connection) => OrderedContact::max_frame_bytes(connection),
            Self::Ordered(contact) => contact.max_frame_bytes(),
        }
    }

    fn framed_capabilities(&self) -> Option<FramedContactCapabilities> {
        match self {
            Self::Iroh(_) => None,
            Self::Ordered(contact) => contact.framed_capabilities(),
        }
    }

    fn activate_framed(self: Arc<Self>) -> Result<Arc<dyn FramedContact>, ContactError> {
        match self.as_ref() {
            Self::Iroh(_) => Err(ContactError::new(
                ContactErrorKind::Unsupported,
                "Iroh contact does not use BTLE framed mode",
            )),
            Self::Ordered(contact) => Arc::clone(contact).activate_framed(),
        }
    }

    fn request_with_total_limit<'a>(
        &'a self,
        request: &'a [u8],
        total_limit: usize,
    ) -> ContactFuture<'a, Vec<u8>> {
        match self {
            Self::Iroh(connection) => {
                OrderedContact::request_with_total_limit(connection, request, total_limit)
            }
            Self::Ordered(contact) => contact.request_with_total_limit(request, total_limit),
        }
    }

    fn request_with_total_limit_checked<'a>(
        &'a self,
        request: &'a [u8],
        total_limit: usize,
        before_write: ContactPreflight<'a>,
    ) -> ContactFuture<'a, Vec<u8>> {
        match self {
            Self::Iroh(connection) => OrderedContact::request_with_total_limit_checked(
                connection,
                request,
                total_limit,
                before_write,
            ),
            Self::Ordered(contact) => {
                contact.request_with_total_limit_checked(request, total_limit, before_write)
            }
        }
    }

    fn respond_once_with_total_limit<'a>(
        &'a self,
        total_limit: usize,
        handler: ContactRequestHandler<'a>,
    ) -> ContactFuture<'a, bool> {
        match self {
            Self::Iroh(connection) => {
                OrderedContact::respond_once_with_total_limit(connection, total_limit, handler)
            }
            Self::Ordered(contact) => contact.respond_once_with_total_limit(total_limit, handler),
        }
    }

    fn finish_as_initiator(&self) -> ContactFuture<'_, ()> {
        match self {
            Self::Iroh(connection) => OrderedContact::finish_as_initiator(connection),
            Self::Ordered(contact) => contact.finish_as_initiator(),
        }
    }

    fn finish_as_responder(&self) -> ContactFuture<'_, ()> {
        match self {
            Self::Iroh(connection) => OrderedContact::finish_as_responder(connection),
            Self::Ordered(contact) => contact.finish_as_responder(),
        }
    }

    fn close(&self) {
        match self {
            Self::Iroh(connection) => OrderedContact::close(connection),
            Self::Ordered(contact) => contact.close(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aster_ble_l2cap::BleL2capContact;
    use aster_contact::{
        ContactErrorKind, FramedContact, FramedContactCapabilities, FramedRecordHeader,
        TransientLocator,
    };
    use std::time::Duration;
    use tokio::io::duplex;

    struct CapableOrderedContact;

    impl OrderedContact for CapableOrderedContact {
        fn peer_evidence(&self) -> CarrierPeerEvidence {
            CarrierPeerEvidence::UnauthenticatedLocator {
                transient_locator: TransientLocator::new(b"capable-peer".to_vec()).unwrap(),
            }
        }

        fn max_frame_bytes(&self) -> usize {
            8192
        }

        fn request_with_total_limit<'a>(
            &'a self,
            _request: &'a [u8],
            _total_limit: usize,
        ) -> ContactFuture<'a, Vec<u8>> {
            unreachable_future()
        }

        fn request_with_total_limit_checked<'a>(
            &'a self,
            _request: &'a [u8],
            _total_limit: usize,
            _before_write: ContactPreflight<'a>,
        ) -> ContactFuture<'a, Vec<u8>> {
            unreachable_future()
        }

        fn respond_once_with_total_limit<'a>(
            &'a self,
            _total_limit: usize,
            _handler: ContactRequestHandler<'a>,
        ) -> ContactFuture<'a, bool> {
            unreachable_future()
        }

        fn finish_as_initiator(&self) -> ContactFuture<'_, ()> {
            unreachable_future()
        }

        fn finish_as_responder(&self) -> ContactFuture<'_, ()> {
            unreachable_future()
        }

        fn close(&self) {}

        fn framed_capabilities(&self) -> Option<FramedContactCapabilities> {
            Some(FramedContactCapabilities {
                offered_fragment_bytes: 4096,
            })
        }

        fn activate_framed(self: Arc<Self>) -> Result<Arc<dyn FramedContact>, ContactError> {
            Ok(Arc::new(TestFramedContact))
        }
    }

    struct TestFramedContact;

    impl FramedContact for TestFramedContact {
        fn read_header(&self) -> ContactFuture<'_, FramedRecordHeader> {
            unreachable_future()
        }

        fn read_body_exact(&self, _declared_length: u32) -> ContactFuture<'_, Vec<u8>> {
            unreachable_future()
        }

        fn write_record<'a>(&'a self, _tag: u8, _body: &'a [u8]) -> ContactFuture<'a, ()> {
            unreachable_future()
        }

        fn max_frame_bytes(&self) -> usize {
            8192
        }

        fn operation_timeout(&self) -> Duration {
            Duration::from_secs(3)
        }

        fn close(&self) {}
    }

    fn unreachable_future<'a, T>() -> ContactFuture<'a, T> {
        Box::pin(async {
            Err(ContactError::new(
                ContactErrorKind::Invariant,
                "test operation must not run",
            ))
        })
    }

    #[test]
    fn neutral_contact_has_no_implicit_iroh_fallback() {
        let (stream, _) = duplex(32);
        let contact = BleL2capContact::new(
            stream,
            TransientLocator::new(b"peer".to_vec()).unwrap(),
            1024,
            Duration::from_secs(1),
        )
        .unwrap();
        let selected = SelectedContact::from_ordered(Arc::new(contact));

        assert!(selected.iroh().is_none());
        let Err(error) = selected.require_iroh() else {
            panic!("neutral contact must not expose Iroh");
        };
        assert_eq!(error.kind(), ContactErrorKind::Unsupported);
        assert!(matches!(
            selected.peer_evidence(),
            CarrierPeerEvidence::UnauthenticatedLocator { .. }
        ));
    }

    #[test]
    fn selected_ordered_contact_forwards_framed_capability_and_activation() {
        // Mutation caught: if SelectedContact drops either method, the runtime
        // cannot authenticate or activate a capable BTLE contact.
        let selected = Arc::new(SelectedContact::from_ordered(Arc::new(
            CapableOrderedContact,
        )));

        assert_eq!(
            selected.framed_capabilities(),
            Some(FramedContactCapabilities {
                offered_fragment_bytes: 4096,
            })
        );
        let framed = selected.activate_framed().expect("forwarded activation");
        assert_eq!(framed.max_frame_bytes(), 8192);
        assert_eq!(framed.operation_timeout(), Duration::from_secs(3));
    }

    #[test]
    fn selected_ordered_contact_moves_once_into_framed_owner() {
        let selected = SelectedContact::from_ordered(Arc::new(CapableOrderedContact));
        let (framed, capabilities, peer_evidence) =
            selected.into_framed().expect("owned framed activation");

        assert_eq!(capabilities.offered_fragment_bytes, 4096);
        assert!(matches!(
            peer_evidence,
            CarrierPeerEvidence::UnauthenticatedLocator { .. }
        ));
        assert_eq!(framed.max_frame_bytes(), 8192);
    }
}
