//! Plico: a portable, password-protected, tamper-evident record container.

mod api;
mod crypto;
mod record;
mod timestamp;

pub use api::{
    Attachment, AttachmentKind, AttachmentState, CreateInput, OpenRecord, PendingTimestamp,
    RecordError, create, open,
};
pub use record::domain::{FileMetadata, RecordMetadata};
pub use timestamp::{PackageTimestamp, TimestampRequest, TimestampToken, evidence};
