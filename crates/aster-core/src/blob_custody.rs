//! Shared Blob custody errors, direction and exact transfer identity.

use core::error::Error;
use core::fmt::{self, Display, Formatter};

/// Sanitized Blob custody claim failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlobCustodyError {
    /// The fixed-width encoding or one of its closed values is invalid.
    InvalidClaim,
    /// Checked cumulative-age arithmetic overflowed.
    AgeOverflow,
    /// A decoded claim does not match fresh authenticated context.
    ContextMismatch,
}

impl Display for BlobCustodyError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidClaim => "invalid Blob custody claim",
            Self::AgeOverflow => "Blob custody age overflow",
            Self::ContextMismatch => "Blob custody claim context mismatch",
        })
    }
}

impl Error for BlobCustodyError {}

/// Receiver of one Blob source transfer.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum BlobCustodyDirectionV1 {
    /// The authenticated session initiator receives the source.
    ToSessionInitiator = 1,
    /// The authenticated session responder receives the source.
    ToSessionResponder = 2,
}

/// Typed identity of exact stable source-sealed Blob bytes.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct BlobCustodyTransferId([u8; 32]);

impl BlobCustodyTransferId {
    /// Wraps the SHA-256 identity of exact stable source-sealed Blob bytes.
    pub const fn from_exact_hash(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrows the exact transfer digest.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}
