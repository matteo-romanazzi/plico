use crate::crypto::help_random::RandomError;
use crate::crypto::{help_cipher, help_random};
use crate::record::section_header::{SectionHeader, SectionType};

use crate::record::domain::{FileMetadata, RecordMetadata};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use serde_cbor::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MetadataSection {
    metadata_nonce: [u8; 24],
    encrypted_metadata: Vec<u8>,
}

#[derive(Debug)]
pub(crate) enum MetadataError {
    Random(RandomError),
    Crypto,
    Cbor,
    InvalidSectionHeader,
    InvalidBodyLength,
    InvalidIdentifierLength,
    InvalidHashLength,
    NonCanonicalCbor,
    StringTooLong(&'static str),
    LengthOverflow,
}

impl MetadataSection {
    const NONCE_LEN: usize = 24;
    const TAG_LEN: usize = 16;

    pub fn create(
        metadata: &RecordMetadata,
        dek: &[u8; 32],
    ) -> Result<(SectionHeader, Self), MetadataError> {
        // Validate and deterministically encode the metadata.
        let mut encrypted_metadata = encode_metadata(metadata)?;

        let metadata_nonce = help_random::generate::<24>().map_err(MetadataError::Random)?;

        let body_length = u64::try_from(encrypted_metadata.len())
            .ok()
            .and_then(|n| n.checked_add(40))
            .ok_or(MetadataError::LengthOverflow)?;

        let header = SectionHeader {
            section_type: SectionType::Metadata,
            section_version: 1,
            body_length,
        };

        // Encrypt CBOR bytes in place.
        let tag = help_cipher::encrypt_in_place(
            dek,
            &metadata_nonce,
            &header.to_bytes(),
            &mut encrypted_metadata,
        )
        .map_err(|_| MetadataError::Crypto)?;

        // Store ciphertext followed by the detached tag.
        encrypted_metadata.extend_from_slice(&tag);

        let section = Self {
            metadata_nonce,
            encrypted_metadata,
        };

        Ok((header, section))
    }

    pub fn decrypt(
        &self,
        header: &SectionHeader,
        dek: &[u8; 32],
    ) -> Result<RecordMetadata, MetadataError> {
        if header.section_type != SectionType::Metadata || header.section_version != 1 {
            return Err(MetadataError::InvalidSectionHeader);
        }

        let expected_length = u64::try_from(self.encrypted_metadata.len())
            .ok()
            .and_then(|n| n.checked_add(Self::NONCE_LEN as u64))
            .ok_or(MetadataError::LengthOverflow)?;

        if self.encrypted_metadata.len() < Self::TAG_LEN || header.body_length != expected_length {
            return Err(MetadataError::InvalidBodyLength);
        }

        let ciphertext_len = self.encrypted_metadata.len() - Self::TAG_LEN;

        let mut plaintext = self.encrypted_metadata[..ciphertext_len].to_vec();

        let mut tag = [0u8; Self::TAG_LEN];
        tag.copy_from_slice(&self.encrypted_metadata[ciphertext_len..]);

        help_cipher::decrypt_in_place(
            dek,
            &self.metadata_nonce,
            &header.to_bytes(),
            &mut plaintext,
            &tag,
        )
        .map_err(|_| MetadataError::Crypto)?;

        decode_metadata(&plaintext)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::NONCE_LEN + self.encrypted_metadata.len());

        out.extend_from_slice(&self.metadata_nonce);
        out.extend_from_slice(&self.encrypted_metadata);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MetadataError> {
        if bytes.len() < Self::NONCE_LEN + Self::TAG_LEN {
            return Err(MetadataError::InvalidBodyLength);
        }

        let metadata_nonce = bytes[..Self::NONCE_LEN]
            .try_into()
            .expect("Slice length validated");

        Ok(Self {
            metadata_nonce,
            encrypted_metadata: bytes[Self::NONCE_LEN..].to_vec(),
        })
    }
}

// Private CBOR representation.
// Domain types remain independent of serialization libraries.

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordMetadataWire {
    user: String,
    record_id: ByteBuf,
    operation_time: i64,
    file_metadata: FileMetadataWire,
    payload_hash: ByteBuf,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileMetadataWire {
    filename: String,
    media_type: String,
    file_instance_id: ByteBuf,
    file_size: u64,
    file_hash: ByteBuf,
}

fn validate(metadata: &RecordMetadata) -> Result<(), MetadataError> {
    check_lengths(
        &metadata.user,
        &metadata.file_metadata.filename,
        &metadata.file_metadata.media_type,
    )
}

/// String limits, in UTF-8 bytes.
pub(crate) fn check_lengths(
    user: &str,
    filename: &str,
    media_type: &str,
) -> Result<(), MetadataError> {
    fn check(value: &str, limit: usize, name: &'static str) -> Result<(), MetadataError> {
        if value.len() > limit {
            return Err(MetadataError::StringTooLong(name));
        }
        Ok(())
    }

    check(user, 1024, "user is too long")?;
    check(filename, 4096, "filename is too long")?;
    check(media_type, 256, "media type is too long")?;

    Ok(())
}

fn encode_metadata(metadata: &RecordMetadata) -> Result<Vec<u8>, MetadataError> {
    validate(metadata)?;

    let wire = RecordMetadataWire {
        payload_hash: ByteBuf::from(metadata.payload_hash.to_vec()),
        user: metadata.user.clone(),
        record_id: ByteBuf::from(metadata.record_id.to_be_bytes().to_vec()),
        operation_time: metadata.operation_time,
        file_metadata: FileMetadataWire {
            filename: metadata.file_metadata.filename.clone(),
            media_type: metadata.file_metadata.media_type.clone(),
            file_instance_id: ByteBuf::from(
                metadata
                    .file_metadata
                    .file_instance_id
                    .to_be_bytes()
                    .to_vec(),
            ),
            file_size: metadata.file_metadata.file_size,
            file_hash: ByteBuf::from(metadata.file_metadata.file_hash.to_vec()),
        },
    };

    // Value maps have deterministic key ordering.
    let value = serde_cbor::value::to_value(wire).map_err(|_| MetadataError::Cbor)?;

    serde_cbor::to_vec(&value).map_err(|_| MetadataError::Cbor)
}

fn decode_metadata(bytes: &[u8]) -> Result<RecordMetadata, MetadataError> {
    let value: Value = serde_cbor::from_slice(bytes).map_err(|_| MetadataError::Cbor)?;

    // Reject CBOR representations that do not match
    // the chosen deterministic encoding.
    let canonical = serde_cbor::to_vec(&value).map_err(|_| MetadataError::Cbor)?;

    if canonical != bytes {
        return Err(MetadataError::NonCanonicalCbor);
    }

    let wire: RecordMetadataWire =
        serde_cbor::value::from_value(value).map_err(|_| MetadataError::Cbor)?;

    let record_id_bytes: [u8; 16] = wire
        .record_id
        .as_ref()
        .try_into()
        .map_err(|_| MetadataError::InvalidIdentifierLength)?;

    let instance_id_bytes: [u8; 16] = wire
        .file_metadata
        .file_instance_id
        .as_ref()
        .try_into()
        .map_err(|_| MetadataError::InvalidIdentifierLength)?;

    let file_hash: [u8; 32] = wire
        .file_metadata
        .file_hash
        .as_ref()
        .try_into()
        .map_err(|_| MetadataError::InvalidHashLength)?;

    let payload_hash: [u8; 32] = wire
        .payload_hash
        .as_ref()
        .try_into()
        .map_err(|_| MetadataError::InvalidHashLength)?;

    let metadata = RecordMetadata {
        payload_hash,
        user: wire.user,
        record_id: u128::from_be_bytes(record_id_bytes),
        operation_time: wire.operation_time,
        file_metadata: FileMetadata {
            filename: wire.file_metadata.filename,
            media_type: wire.file_metadata.media_type,
            file_instance_id: u128::from_be_bytes(instance_id_bytes),
            file_size: wire.file_metadata.file_size,
            file_hash,
        },
    };

    validate(&metadata)?;

    Ok(metadata)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_metadata() -> RecordMetadata {
        RecordMetadata {
            payload_hash: [7u8; 32],
            user: "alice".into(),
            record_id: 12345,
            operation_time: 1_760_000_000_000,
            file_metadata: FileMetadata {
                filename: "document.pdf".into(),
                media_type: "application/pdf".into(),
                file_instance_id: 67890,
                file_size: 1024,
                file_hash: [42u8; 32],
            },
        }
    }

    #[test]
    fn metadata_round_trip() {
        let original = sample_metadata();
        let dek = [42u8; 32];

        let (header, section) = MetadataSection::create(&original, &dek).unwrap();

        let bytes = section.to_bytes();
        let parsed = MetadataSection::from_bytes(&bytes).unwrap();

        let recovered = parsed.decrypt(&header, &dek).unwrap();

        assert_eq!(original, recovered);
    }

    #[test]
    fn metadata_detects_corruption() {
        let dek = [42u8; 32];

        let (header, mut section) = MetadataSection::create(&sample_metadata(), &dek).unwrap();

        section.encrypted_metadata[0] ^= 0x01;

        assert!(section.decrypt(&header, &dek).is_err());
    }

    #[test]
    fn metadata_cbor_schema() {
        let bytes = encode_metadata(&sample_metadata()).unwrap();
        let Value::Map(record) = serde_cbor::from_slice(&bytes).unwrap() else {
            panic!("expected a CBOR map");
        };
        let field = |name: &str| record[&Value::Text(name.into())].clone();

        assert_eq!(record.len(), 5);
        assert_eq!(field("payload_hash"), Value::Bytes(vec![7; 32]));
        assert_eq!(field("user"), Value::Text("alice".into()));
        assert_eq!(
            field("record_id"),
            Value::Bytes(12345u128.to_be_bytes().to_vec())
        );
        assert_eq!(field("operation_time"), Value::Integer(1_760_000_000_000));

        let Value::Map(file) = field("file_metadata") else {
            panic!("expected a CBOR map");
        };
        let field = |name: &str| file[&Value::Text(name.into())].clone();

        assert_eq!(file.len(), 5);
        assert_eq!(field("filename"), Value::Text("document.pdf".into()));
        assert_eq!(field("media_type"), Value::Text("application/pdf".into()));
        assert_eq!(
            field("file_instance_id"),
            Value::Bytes(67890u128.to_be_bytes().to_vec())
        );
        assert_eq!(field("file_size"), Value::Integer(1024));
        assert_eq!(field("file_hash"), Value::Bytes(vec![42; 32]));
    }

    #[test]
    fn metadata_encoding_is_deterministic() {
        let metadata = sample_metadata();

        let a = encode_metadata(&metadata).unwrap();
        let b = encode_metadata(&metadata).unwrap();

        assert_eq!(a, b);
    }
}
