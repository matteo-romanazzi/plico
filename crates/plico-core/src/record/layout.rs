//! Reads a whole container's structure without needing the password.
//!
//! Order: header, ROOT_KEY_DERIVATION, KEY_ENVELOPE, PAYLOAD, METADATA,
//! then zero or more EVIDENCE and CONTENT_EVIDENCE sections in any order, then
//! end of file.

use std::io::{Read, Seek, SeekFrom};
use std::ops::RangeInclusive;

use crate::api::RecordError;
use crate::record::container_header::ContainerHeader;
use crate::record::content_evidence;
use crate::record::key_envelope::KeyEnvelopeSection;
use crate::record::metadata::MetadataSection;
use crate::record::payload::PayloadSection;
use crate::record::root_key_derivation::RootKeyDerivationSection;
use crate::record::section_header::{SectionHeader, SectionType};

/// Largest accepted METADATA body.
const MAX_METADATA_BODY: u64 = 8 * 1024;
/// Largest accepted body of either evidence section.
pub(crate) const MAX_EVIDENCE_BODY: u64 = 64 * 1024;
/// Limit on both kinds of evidence section combined.
pub(crate) const MAX_EVIDENCE_SECTIONS: usize = 64;
pub(crate) const EVIDENCE_RFC3161: u16 = 1;

pub(crate) struct Layout {
    pub root: RootKeyDerivationSection,
    pub envelope_header: SectionHeader,
    pub envelope: KeyEnvelopeSection,
    pub payload_header: SectionHeader,
    pub payload: PayloadSection,
    pub metadata_header: SectionHeader,
    pub metadata: MetadataSection,
    /// Offset just past METADATA: the bytes a timestamp commits to.
    pub core_length: u64,
    /// DER timestamp tokens over the record commitment, in file order.
    pub evidence: Vec<Vec<u8>>,
    /// Still encrypted CONTENT_EVIDENCE sections, in file order.
    pub content_evidence: Vec<(SectionHeader, Vec<u8>)>,
}

impl Layout {
    pub(crate) fn evidence_sections(&self) -> usize {
        self.evidence.len() + self.content_evidence.len()
    }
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

        let payload_header = expect_header(reader, SectionType::Payload, 32..=u64::MAX)?;
        let remaining = file_length.saturating_sub(reader.stream_position()?);
        if payload_header.body_length > remaining {
            return Err(RecordError::InvalidFormat("record is truncated"));
        }
        let payload = PayloadSection::parse(reader, &payload_header)?;

        let metadata_header = expect_header(reader, SectionType::Metadata, 40..=MAX_METADATA_BODY)?;
        let metadata = MetadataSection::from_bytes(&read_body(reader, &metadata_header)?)?;

        let core_length = reader.stream_position()?;

        let mut evidence = Vec::new();
        let mut content_evidence = Vec::new();
        while reader.stream_position()? < file_length {
            if evidence.len() + content_evidence.len() == MAX_EVIDENCE_SECTIONS {
                return Err(RecordError::InvalidFormat("too many evidence sections"));
            }
            let header = read_header(reader)?;
            match header.section_type {
                SectionType::Evidence => {
                    check_header(&header, 3..=MAX_EVIDENCE_BODY)?;
                    let mut body = read_body(reader, &header)?;
                    if u16::from_be_bytes([body[0], body[1]]) != EVIDENCE_RFC3161 {
                        return Err(RecordError::InvalidFormat("unknown evidence type"));
                    }
                    evidence.push(body.split_off(2));
                }
                SectionType::ContentEvidence => {
                    let smallest = content_evidence::OVERHEAD as u64 + 1;
                    check_header(&header, smallest..=MAX_EVIDENCE_BODY)?;
                    content_evidence.push((header, read_body(reader, &header)?));
                }
                _ => return Err(RecordError::InvalidFormat("unexpected section")),
            }
        }

        Ok(Self {
            root,
            envelope_header,
            envelope,
            payload_header,
            payload,
            metadata_header,
            metadata,
            core_length,
            evidence,
            content_evidence,
        })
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
