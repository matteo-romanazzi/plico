//! Plico: a portable, password-protected, tamper-evident record container.

mod api;
mod crypto;
mod record;
mod timestamp;

pub use api::{CreateInput, OpenRecord, RecordError, create, open};
pub use record::domain::{FileMetadata, RecordMetadata};
pub use timestamp::{Evidence, TimestampRequest, TimestampToken, append_timestamp, evidence};
