//! Reads a whole container's structure without needing the password.
//!
//! Order: header, ROOT_KEY_DERIVATION, KEY_ENVELOPE, PAYLOAD, METADATA, then
//! zero or more attachments (CONTENT_EVIDENCE and EVIDENCE), then MANIFEST,
//! then end of file.

use std::io::{Read, Seek, SeekFrom};
use std::ops::RangeInclusive;

use crate::api::RecordError;
use crate::crypto::help_sha256::{self, Sha256Hasher};
use crate::record::container_header::ContainerHeader;
use crate::record::content_evidence;
use crate::record::key_envelope::KeyEnvelopeSection;
use crate::record::manifest;
use crate::record::metadata::MetadataSection;
use crate::record::payload::PayloadSection;
use crate::record::root_key_derivation::RootKeyDerivationSection;
use crate::record::section_header::{SectionHeader, SectionType};

/// Largest accepted METADATA body.
const MAX_METADATA_BODY: u64 = 8 * 1024;
/// Largest accepted body of an attachment.
pub(crate) const MAX_ATTACHMENT_BODY: u64 = 64 * 1024;
pub(crate) const EVIDENCE_RFC3161: u16 = 1;
/// Length of the id that starts every attachment body.
pub(crate) const ID_LEN: usize = 16;
/// EVIDENCE body bytes before the token: id and evidence type.
const EVIDENCE_PREFIX: usize = ID_LEN + 2;

/// One attachment section as stored.
pub(crate) struct Section {
    /// Where the section header starts.
    pub offset: u64,
    pub header: SectionHeader,
    /// The whole body, starting with the id.
    pub body: Vec<u8>,
}

impl Section {
    pub(crate) fn id(&self) -> [u8; ID_LEN] {
        let mut id = [0u8; ID_LEN];
        id.copy_from_slice(&self.body[..ID_LEN]);
        id
    }

    /// The token of an EVIDENCE section.
    pub(crate) fn package_token(&self) -> &[u8] {
        &self.body[EVIDENCE_PREFIX..]
    }

    /// SHA-256 of the section header and body, as listed in the manifest.
    pub(crate) fn digest(&self) -> [u8; 32] {
        digest(&self.header, &self.body)
    }
}

pub(crate) fn digest(header: &SectionHeader, body: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256Hasher::new();
    hasher.update(&header.to_bytes());
    hasher.update(body);
    hasher.finalize()
}

pub(crate) struct Layout {
    pub root: RootKeyDerivationSection,
    pub envelope_header: SectionHeader,
    pub envelope: KeyEnvelopeSection,
    /// Where the PAYLOAD section header starts.
    pub payload_offset: u64,
    pub payload_header: SectionHeader,
    pub payload: PayloadSection,
    /// Where the METADATA section header starts.
    pub metadata_offset: u64,
    pub metadata_header: SectionHeader,
    pub metadata: MetadataSection,
    /// Attachments in file order.
    pub attachments: Vec<Section>,
    /// Where the MANIFEST section header starts.
    pub manifest_offset: u64,
    pub manifest_header: SectionHeader,
    pub manifest: Vec<u8>,
}

impl Layout {
    pub(crate) fn scan<R: Read + Seek>(reader: &mut R) -> Result<Self, RecordError> {
        let file_length = reader.seek(SeekFrom::End(0))?;
        reader.seek(SeekFrom::Start(0))?;

        let container = ContainerHeader::from_bytes(&read_array(reader)?);
        if !container.has_magic() {
            return Err(RecordError::InvalidFormat("not a Plico record"));
        }
        if !container.is_supported_version() {
            return Err(RecordError::UnsupportedVersion);
        }

        expect_header(reader, SectionType::RootKeyDerivation, 32..=32)?;
        let root = RootKeyDerivationSection::from_bytes(&read_array(reader)?);

        let envelope_header = expect_header(reader, SectionType::KeyEnvelope, 72..=72)?;
        let envelope = KeyEnvelopeSection::from_bytes(&read_array(reader)?);

        let payload_offset = reader.stream_position()?;
        let payload_header = expect_header(reader, SectionType::Payload, 32..=u64::MAX)?;
        let remaining = file_length.saturating_sub(reader.stream_position()?);
        if payload_header.body_length > remaining {
            return Err(RecordError::InvalidFormat("record is truncated"));
        }
        let payload = PayloadSection::parse(reader, &payload_header)?;

        let metadata_offset = reader.stream_position()?;
        let metadata_header = expect_header(reader, SectionType::Metadata, 40..=MAX_METADATA_BODY)?;
        let metadata = MetadataSection::from_bytes(&read_body(reader, &metadata_header)?)?;

        let mut attachments = Vec::new();
        let (manifest_offset, manifest_header) = loop {
            let offset = reader.stream_position()?;
            if offset == file_length {
                return Err(RecordError::InvalidFormat("manifest is missing"));
            }
            let header = read_header(reader)?;
            let lengths = match header.section_type {
                SectionType::Manifest => break (offset, header),
                SectionType::Evidence => EVIDENCE_PREFIX as u64 + 1..=MAX_ATTACHMENT_BODY,
                SectionType::ContentEvidence => {
                    content_evidence::OVERHEAD as u64 + 1..=MAX_ATTACHMENT_BODY
                }
                _ => return Err(RecordError::InvalidFormat("unexpected section")),
            };
            if attachments.len() == manifest::MAX_ENTRIES {
                return Err(RecordError::InvalidFormat("too many attachments"));
            }
            check_header(&header, lengths)?;
            let body = read_body(reader, &header)?;
            if header.section_type == SectionType::Evidence
                && body[ID_LEN..EVIDENCE_PREFIX] != EVIDENCE_RFC3161.to_be_bytes()
            {
                return Err(RecordError::InvalidFormat("unknown evidence type"));
            }
            attachments.push(Section {
                offset,
                header,
                body,
            });
        };

        check_header(&manifest_header, manifest::MIN_BODY..=manifest::MAX_BODY)?;
        let manifest = read_body(reader, &manifest_header)?;
        if reader.stream_position()? != file_length {
            return Err(RecordError::InvalidFormat("data after the manifest"));
        }

        Ok(Self {
            root,
            envelope_header,
            envelope,
            payload_offset,
            payload_header,
            payload,
            metadata_offset,
            metadata_header,
            metadata,
            attachments,
            manifest_offset,
            manifest_header,
            manifest,
        })
    }

    /// The hash a package timestamp placed at `end` covers: the container
    /// header, the PAYLOAD section header, the SHA-256 of the payload body, then
    /// everything from METADATA up to `end`, followed by `extra`. The key
    /// sections are left out, so replacing them does not change it.
    ///
    /// The payload itself is not read: the caller supplies its hash.
    pub(crate) fn package_hash<R: Read + Seek>(
        &self,
        reader: &mut R,
        payload_hash: &[u8; 32],
        end: u64,
        extra: &[u8],
    ) -> Result<[u8; 32], RecordError> {
        reader.seek(SeekFrom::Start(0))?;
        let header: [u8; ContainerHeader::SIZE] = read_array(reader)?;
        let payload_header = self.payload_header.to_bytes();
        reader.seek(SeekFrom::Start(self.metadata_offset))?;

        let covered = reader.by_ref().take(end - self.metadata_offset);
        let mut all = header
            .as_slice()
            .chain(payload_header.as_slice())
            .chain(payload_hash.as_slice())
            .chain(covered)
            .chain(extra);
        Ok(help_sha256::hash_reader(&mut all)?)
    }

    /// Reads the whole payload body to compute its hash, for callers without the
    /// password, who cannot take it from the metadata.
    pub(crate) fn read_payload_hash<R: Read + Seek>(
        &self,
        reader: &mut R,
    ) -> Result<[u8; 32], RecordError> {
        let body = self.payload_offset + SectionHeader::SIZE as u64;
        reader.seek(SeekFrom::Start(body))?;
        let mut payload = reader.by_ref().take(self.payload_header.body_length);
        Ok(help_sha256::hash_reader(&mut payload)?)
    }
}

fn read_array<R: Read, const N: usize>(reader: &mut R) -> Result<[u8; N], RecordError> {
    let mut bytes = [0u8; N];
    reader.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn read_header<R: Read>(reader: &mut R) -> Result<SectionHeader, RecordError> {
    let bytes: [u8; SectionHeader::SIZE] = read_array(reader)?;
    SectionHeader::from_bytes(&bytes)
        .map_err(|_| RecordError::InvalidFormat("unknown section type"))
}

fn check_header(header: &SectionHeader, lengths: RangeInclusive<u64>) -> Result<(), RecordError> {
    if header.section_version != 1 {
        return Err(RecordError::UnsupportedVersion);
    }
    if !lengths.contains(&header.body_length) {
        return Err(RecordError::InvalidFormat("invalid section length"));
    }
    Ok(())
}

fn expect_header<R: Read>(
    reader: &mut R,
    section_type: SectionType,
    lengths: RangeInclusive<u64>,
) -> Result<SectionHeader, RecordError> {
    let header = read_header(reader)?;
    if header.section_type != section_type {
        return Err(RecordError::InvalidFormat("unexpected section"));
    }
    check_header(&header, lengths)?;
    Ok(header)
}

/// Callers must have bounded `body_length` with [`check_header`] first.
fn read_body<R: Read>(reader: &mut R, header: &SectionHeader) -> Result<Vec<u8>, RecordError> {
    let length = usize::try_from(header.body_length)
        .map_err(|_| RecordError::InvalidFormat("invalid section length"))?;
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body)?;
    Ok(body)
}
