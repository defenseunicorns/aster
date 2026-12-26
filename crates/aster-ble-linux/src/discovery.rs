use crate::{DiscoveryGeneration, LeasedDiscoveryCredentialSet};
use aster_contact::TransientLocator;
use bluer::{Address, AddressType};
use std::{fmt, time::Instant};

pub use aster_ble::{
    AttemptKind, ObservationOutcome, ObservationRejection, ScanSchedule, ScanStartOutcome,
    ScanState, ScanStopReason, ScanWindowCounters,
};

/// Exact transient Linux Bluetooth address and LE address type.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub struct CanonicalLocator {
    address: Address,
    address_type: AddressType,
}

impl CanonicalLocator {
    /// Constructs a locator without aliasing or address-type coercion.
    pub fn new(address: Address, address_type: AddressType) -> Result<Self, CanonicalLocatorError> {
        if !matches!(address_type, AddressType::LePublic | AddressType::LeRandom) {
            return Err(CanonicalLocatorError::NonLeAddress);
        }
        Ok(Self {
            address,
            address_type,
        })
    }

    /// Exact transient Bluetooth address bytes.
    pub const fn address(self) -> Address {
        self.address
    }

    /// Exact observed LE address type.
    pub const fn address_type(self) -> AddressType {
        self.address_type
    }

    /// Encodes the exact Linux address and LE address type as bounded carrier evidence.
    pub(crate) fn to_transient(self) -> TransientLocator {
        let address_type = match self.address_type {
            AddressType::LePublic => 0,
            AddressType::LeRandom => 1,
            _ => unreachable!("canonical locators contain only LE address types"),
        };
        let mut encoded = Vec::with_capacity(7);
        encoded.extend_from_slice(&self.address.0);
        encoded.push(address_type);
        TransientLocator::new(encoded).expect("canonical Linux locator has fixed bounded length")
    }

    /// Decodes one exact Linux BTLE locator from bounded carrier evidence.
    pub(crate) fn from_transient(locator: &TransientLocator) -> Option<Self> {
        let [address @ .., address_type] = locator.as_bytes() else {
            return None;
        };
        let address: [u8; 6] = address.try_into().ok()?;
        let address_type = match address_type {
            0 => AddressType::LePublic,
            1 => AddressType::LeRandom,
            _ => return None,
        };
        Self::new(Address::new(address), address_type).ok()
    }
}

impl fmt::Debug for CanonicalLocator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CanonicalLocator([REDACTED])")
    }
}

/// Canonical-locator construction failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CanonicalLocatorError {
    /// BR/EDR addresses cannot identify an LE discovery observation.
    NonLeAddress,
}

/// Authenticated transient candidate retained for bounded connection work.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct DiscoveryCandidate {
    locator: CanonicalLocator,
    listener_psm: u16,
    generation: DiscoveryGeneration,
    nonce: [u8; 16],
}

impl DiscoveryCandidate {
    fn from_portable(candidate: aster_ble::DiscoveryCandidate) -> Self {
        Self {
            locator: CanonicalLocator::from_transient(candidate.locator())
                .expect("portable candidate originated from a canonical Linux locator"),
            listener_psm: candidate.listener_psm(),
            generation: candidate.generation(),
            nonce: candidate.nonce(),
        }
    }

    /// Exact transient locator observed in the current controller epoch.
    pub const fn locator(self) -> CanonicalLocator {
        self.locator
    }

    /// Authenticated dynamic LE CoC PSM.
    pub const fn listener_psm(self) -> u16 {
        self.listener_psm
    }

    /// Authenticated credential generation.
    pub const fn generation(self) -> DiscoveryGeneration {
        self.generation
    }

    /// Authenticated replay nonce.
    pub const fn nonce(self) -> [u8; 16] {
        self.nonce
    }
}

impl fmt::Debug for DiscoveryCandidate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DiscoveryCandidate")
            .field("generation", &self.generation)
            .field("transient", &"[REDACTED]")
            .finish()
    }
}

/// Linux compatibility facade over the portable discovery policy.
pub struct DiscoveryAdmission {
    inner: Option<aster_ble::DiscoveryAdmission>,
}

impl DiscoveryAdmission {
    /// Constructs empty state for one controller-availability epoch.
    pub const fn new() -> Self {
        Self { inner: None }
    }

    fn inner_mut(&mut self) -> &mut aster_ble::DiscoveryAdmission {
        self.inner
            .get_or_insert_with(aster_ble::DiscoveryAdmission::new)
    }

    /// Starts a window only after the fixed idle policy permits it.
    pub fn start_scan(&mut self, now: Instant) -> ScanStartOutcome {
        self.inner_mut().start_scan(now)
    }

    /// Stops an owned window and starts the mandatory idle interval.
    pub fn stop_scan(&mut self, now: Instant) {
        self.inner_mut().stop_scan(now);
    }

    /// Ends the current window when the platform callback queue overflows.
    pub fn callback_queue_overflow(&mut self, now: Instant) -> ObservationOutcome {
        self.inner_mut().callback_queue_overflow(now)
    }

    /// Suppresses scanning while an authenticated contact is active.
    pub fn enter_authenticated_contact(&mut self, now: Instant) {
        self.inner_mut().enter_authenticated_contact(now);
    }

    /// Starts the full idle interval after an authenticated contact closes.
    pub fn contact_closed(&mut self, now: Instant) {
        self.inner_mut().contact_closed(now);
    }

    /// Reports scan policy from injected monotonic time without sleeping.
    pub fn scan_state(&self, now: Instant) -> ScanState {
        self.inner
            .as_ref()
            .map_or(ScanState::Ready, |admission| admission.scan_state(now))
    }

    /// Reports scan state with its next policy-owned transition deadline.
    pub fn scan_schedule(&self, now: Instant) -> ScanSchedule {
        self.inner.as_ref().map_or_else(
            || aster_ble::DiscoveryAdmission::new().scan_schedule(now),
            |admission| admission.scan_schedule(now),
        )
    }

    /// Returns exact bounded counters for the current or last window.
    pub const fn window_counters(&self) -> ScanWindowCounters {
        match &self.inner {
            Some(admission) => admission.window_counters(),
            None => ScanWindowCounters::empty(),
        }
    }

    /// Parses, authenticates, and admits one canonical-locator observation.
    pub fn observe(
        &mut self,
        locator: CanonicalLocator,
        record: &[u8],
        credentials: &LeasedDiscoveryCredentialSet,
        now: Instant,
    ) -> ObservationOutcome {
        self.inner_mut()
            .observe(locator.to_transient(), record, credentials, now)
    }

    /// Returns the exact current candidate for a transient locator.
    pub fn candidate(
        &mut self,
        locator: CanonicalLocator,
        now: Instant,
    ) -> Option<DiscoveryCandidate> {
        self.inner_mut()
            .candidate(&locator.to_transient(), now)
            .map(DiscoveryCandidate::from_portable)
    }

    /// Selects newest proof-valid non-negative candidate, then lowest locator.
    pub fn selected_candidate(&mut self, now: Instant) -> Option<DiscoveryCandidate> {
        self.inner_mut()
            .selected_candidate(now)
            .map(DiscoveryCandidate::from_portable)
    }

    /// Number of currently fresh retained candidates.
    pub fn candidate_count(&mut self, now: Instant) -> usize {
        self.inner_mut().candidate_count(now)
    }

    /// Number of currently live replay bindings.
    pub fn replay_count(&mut self, now: Instant) -> usize {
        self.inner_mut().replay_count(now)
    }

    /// Removes a failed current candidate and records its exact locator/PSM.
    pub fn invalidate_after_open_failure(&mut self, candidate: DiscoveryCandidate, now: Instant) {
        let locator = candidate.locator.to_transient();
        if let Some(current) = self.inner_mut().candidate(&locator, now)
            && current.listener_psm() == candidate.listener_psm
            && current.generation() == candidate.generation
            && current.nonce() == candidate.nonce
        {
            self.inner_mut().invalidate_after_open_failure(current, now);
        }
    }

    /// Reports whether one exact locator/PSM is still in retry suppression.
    pub fn is_negative(
        &mut self,
        locator: CanonicalLocator,
        listener_psm: u16,
        now: Instant,
    ) -> bool {
        self.inner_mut()
            .is_negative(&locator.to_transient(), listener_psm, now)
    }

    /// Number of live exact retry-suppression entries.
    pub fn negative_count(&mut self, now: Instant) -> usize {
        self.inner_mut().negative_count(now)
    }

    /// Consumes one token from an independent fixed-capacity attempt bucket.
    pub fn try_consume_attempt(&mut self, kind: AttemptKind, now: Instant) -> bool {
        self.inner_mut().try_consume_attempt(kind, now)
    }

    /// Earliest time at which the attempt bucket can provide a token.
    pub fn attempt_retry_at(&mut self, kind: AttemptKind, now: Instant) -> Instant {
        self.inner_mut().attempt_retry_at(kind, now)
    }

    /// Empties one attempt bucket and starts its refill interval now.
    pub fn begin_attempt_cooldown(&mut self, kind: AttemptKind, now: Instant) -> Instant {
        self.inner_mut().begin_attempt_cooldown(kind, now)
    }

    /// Admits an inbound pre-authentication contact only for a recent locator.
    pub fn admit_inbound(&mut self, locator: CanonicalLocator, now: Instant) -> bool {
        self.inner_mut()
            .admit_inbound(&locator.to_transient(), now)
            .is_some()
    }
}

impl Default for DiscoveryAdmission {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::{CanonicalLocator, CanonicalLocatorError};
    use bluer::{Address, AddressType};

    #[test]
    fn canonical_locator_accepts_exact_le_types_and_rejects_bredr() {
        let address = Address::new([2, 0, 0, 0, 0, 9]);
        assert!(CanonicalLocator::new(address, AddressType::LePublic).is_ok());
        assert!(CanonicalLocator::new(address, AddressType::LeRandom).is_ok());
        assert_eq!(
            CanonicalLocator::new(address, AddressType::BrEdr),
            Err(CanonicalLocatorError::NonLeAddress)
        );
    }

    #[test]
    fn canonical_locator_round_trips_through_bounded_transient_locator() {
        let address = Address::new([2, 0, 0, 0, 0, 9]);
        let public = CanonicalLocator::new(address, AddressType::LePublic).unwrap();
        let random = CanonicalLocator::new(address, AddressType::LeRandom).unwrap();

        assert_eq!(
            CanonicalLocator::from_transient(&public.to_transient()),
            Some(public)
        );
        assert_eq!(
            CanonicalLocator::from_transient(&random.to_transient()),
            Some(random)
        );
        assert_ne!(public.to_transient(), random.to_transient());
        assert_eq!(
            public.cmp(&random),
            public
                .to_transient()
                .as_bytes()
                .cmp(random.to_transient().as_bytes())
        );

        let higher_address =
            CanonicalLocator::new(Address::new([3, 0, 0, 0, 0, 0]), AddressType::LePublic).unwrap();
        assert_eq!(
            random.cmp(&higher_address),
            random
                .to_transient()
                .as_bytes()
                .cmp(higher_address.to_transient().as_bytes())
        );
    }
}
