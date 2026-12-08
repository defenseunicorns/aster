use std::{future::Future, pin::Pin, sync::Arc};

use aster_contact::OrderedContact;

use crate::FixedRole;

/// Concrete operation requested after one Linux carrier contact.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinuxBtleCarrierContactOperation {
    /// The carrier contact completed; resume at the configured cadence.
    Complete,
    /// Open another carrier contact after platform backoff.
    ReopenAfterBackoff,
    /// Re-run carrier selection without resetting platform ownership.
    ReopenImmediately,
    /// Suspend this carrier owner until its authority is recreated.
    SuspendOwner,
    /// Stop this carrier owner.
    StopOwner,
}

pub type LinuxBtleCarrierContactFuture =
    Pin<Box<dyn Future<Output = LinuxBtleCarrierContactOperation> + Send>>;

/// Consumer of one opened Linux BTLE carrier contact.
pub trait LinuxBtleCarrierContact: Send + Sync {
    fn run(
        &self,
        role: FixedRole,
        contact: Arc<dyn OrderedContact>,
    ) -> LinuxBtleCarrierContactFuture;
}
