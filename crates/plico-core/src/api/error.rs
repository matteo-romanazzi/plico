use std::{fmt, io};

use crate::crypto::help_argon::Argon2HelperError;
use crate::crypto::help_random::RandomError;
use crate::record::key_envelope::KeyEnvelopeError;
use crate::record::metadata::MetadataError;
use crate::record::payload::PayloadError;

/// Every way a record operation can fail.
#[derive(Debug)]
pub enum RecordError {
    Io(io::Error),
    /// The caller supplied a value the format cannot hold.
    InvalidInput(&'static str),
    /// The bytes are not a well-formed Plico container.
    InvalidFormat(&'static str),
    /// The container uses a protocol or section version this library does not know.
    UnsupportedVersion,
    /// Wrong password, or encrypted data that has been modified.
    AuthenticationFailed,
    /// The recovered payload does not match the size or hash in the metadata.
    IntegrityMismatch,
    /// A timestamp request, response or token was rejected.
    Timestamp(&'static str),
    /// The random source, key derivation or encryption failed.
    Crypto(&'static str),
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::InvalidInput(reason) => write!(f, "invalid input: {reason}"),
            Self::InvalidFormat(reason) => write!(f, "invalid record: {reason}"),
            Self::UnsupportedVersion => write!(f, "unsupported record version"),
            Self::AuthenticationFailed => {
                write!(
                    f,
                    "authentication failed: wrong password or modified record"
                )
            }
            Self::IntegrityMismatch => write!(f, "payload does not match record metadata"),
            Self::Timestamp(reason) => write!(f, "timestamp rejected: {reason}"),
            Self::Crypto(reason) => write!(f, "cryptographic operation failed: {reason}"),
        }
    }
}

impl std::error::Error for RecordError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for RecordError {
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            Self::InvalidFormat("record is truncated")
        } else {
            Self::Io(error)
        }
    }
}

impl From<RandomError> for RecordError {
    fn from(_: RandomError) -> Self {
        Self::Crypto("random source")
    }
}

impl From<Argon2HelperError> for RecordError {
    fn from(_: Argon2HelperError) -> Self {
        Self::Crypto("key derivation")
    }
}

impl From<KeyEnvelopeError> for RecordError {
    fn from(error: KeyEnvelopeError) -> Self {
        match error {
            KeyEnvelopeError::RandomGeneration(e) => e.into(),
            KeyEnvelopeError::Encryption => Self::Crypto("key wrapping"),
            KeyEnvelopeError::Decryption => Self::AuthenticationFailed,
            KeyEnvelopeError::InvalidSectionHeader => Self::InvalidFormat("key envelope header"),
        }
    }
}

impl From<MetadataError> for RecordError {
    fn from(error: MetadataError) -> Self {
        match error {
            MetadataError::Random(e) => e.into(),
            MetadataError::Crypto => Self::AuthenticationFailed,
            MetadataError::StringTooLong(reason) => Self::InvalidInput(reason),
            MetadataError::InvalidSectionHeader
            | MetadataError::InvalidBodyLength
            | MetadataError::LengthOverflow => Self::InvalidFormat("metadata section"),
            MetadataError::Cbor
            | MetadataError::InvalidIdentifierLength
            | MetadataError::InvalidHashLength
            | MetadataError::NonCanonicalCbor => Self::InvalidFormat("metadata encoding"),
        }
    }
}

impl From<PayloadError> for RecordError {
    fn from(error: PayloadError) -> Self {
        match error {
            PayloadError::Io(e) => e.into(),
            PayloadError::Random(e) => e.into(),
            PayloadError::Crypto => Self::AuthenticationFailed,
            PayloadError::InvalidSectionHeader
            | PayloadError::InvalidBodyLength
            | PayloadError::InvalidChunkLength
            | PayloadError::ChunkIndexOverflow
            | PayloadError::LengthOverflow => Self::InvalidFormat("payload section"),
        }
    }
}
