use crate::crypto::help_random::RandomError;
use crate::crypto::{help_cipher, help_random};
use crate::record::section_header::{SectionHeader, SectionType};

use crate::record::domain::{FileMetadata, RecordMetadata};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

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
//
// Fields are written in declaration order. Keep them in canonical CBOR order:
// shorter names first, then alphabetically.

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordMetadataWire {
    user: String,
    record_id: ByteBuf,
    payload_hash: ByteBuf,
    file_metadata: FileMetadataWire,
    operation_time: i64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileMetadataWire {
    filename: String,
    file_hash: ByteBuf,
    file_size: u64,
    media_type: String,
    file_instance_id: ByteBuf,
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

    to_cbor(&wire)
}

fn to_cbor(wire: &RecordMetadataWire) -> Result<Vec<u8>, MetadataError> {
    cbor4ii::serde::to_vec(Vec::new(), wire).map_err(|_| MetadataError::Cbor)
}

fn decode_metadata(bytes: &[u8]) -> Result<RecordMetadata, MetadataError> {
    let wire: RecordMetadataWire =
        cbor4ii::serde::from_slice(bytes).map_err(|_| MetadataError::Cbor)?;

    // Reject CBOR representations that do not match
    // the chosen deterministic encoding.
    if to_cbor(&wire)? != bytes {
        return Err(MetadataError::NonCanonicalCbor);
    }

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

    /// Pins the exact bytes: names, types, order and integer widths.
    #[test]
    fn metadata_cbor_encoding() {
        let expected = [
            "a5",                                 // map of 5
            "6475736572",                         // "user"
            "65616c696365",                       // "alice"
            "697265636f72645f6964",               // "record_id"
            "5000000000000000000000000000003039", // 16 bytes
            "6c7061796c6f61645f68617368",         // "payload_hash"
            "5820",                               // 32 bytes
            &"07".repeat(32),
            "6d66696c655f6d65746164617461", // "file_metadata"
            "a5",                           // map of 5
            "6866696c656e616d65",           // "filename"
            "6c646f63756d656e742e706466",   // "document.pdf"
            "6966696c655f68617368",         // "file_hash"
            "5820",                         // 32 bytes
            &"2a".repeat(32),
            "6966696c655f73697a65",               // "file_size"
            "190400",                             // 1024
            "6a6d656469615f74797065",             // "media_type"
            "6f6170706c69636174696f6e2f706466",   // "application/pdf"
            "7066696c655f696e7374616e63655f6964", // "file_instance_id"
            "5000000000000000000000000000010932", // 16 bytes
            "6e6f7065726174696f6e5f74696d65",     // "operation_time"
            "1b00000199c82cc000",                 // 1760000000000
        ]
        .concat();

        let bytes = encode_metadata(&sample_metadata()).unwrap();
        let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();

        assert_eq!(hex, expected);
    }

    #[test]
    fn non_canonical_metadata_is_rejected() {
        let bytes = encode_metadata(&sample_metadata()).unwrap();

        // The map length written in two bytes instead of one.
        let mut long_length = vec![0xb8, 0x05];
        long_length.extend_from_slice(&bytes[1..]);
        assert!(matches!(
            decode_metadata(&long_length),
            Err(MetadataError::NonCanonicalCbor)
        ));

        let mut trailing = bytes;
        trailing.push(0);
        assert!(decode_metadata(&trailing).is_err());
    }

    #[test]
    fn metadata_encoding_is_deterministic() {
        let metadata = sample_metadata();

        let a = encode_metadata(&metadata).unwrap();
        let b = encode_metadata(&metadata).unwrap();

        assert_eq!(a, b);
    }
}
