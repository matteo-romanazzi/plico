//! MANIFEST: the encrypted list of a record's attachments, always the last
//! section. It is what makes a removed or altered attachment detectable.
//!
//! Body: nonce | ciphertext of the entries | tag.
//! Entry: id (16) | section type (2) | SHA-256 of the whole section (32).

use crate::api::RecordError;
use crate::crypto::{help_cipher, help_random};
use crate::record::section_header::{SectionHeader, SectionType};

const NONCE_LEN: usize = help_cipher::NONCE_LEN;
const TAG_LEN: usize = help_cipher::TAG_LEN;
const ENTRY_LEN: usize = 16 + 2 + 32;

pub(crate) const MAX_ENTRIES: usize = 64;
pub(crate) const MIN_BODY: u64 = (NONCE_LEN + TAG_LEN) as u64;
pub(crate) const MAX_BODY: u64 = MIN_BODY + (MAX_ENTRIES * ENTRY_LEN) as u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Entry {
    pub id: [u8; 16],
    pub section_type: SectionType,
    pub digest: [u8; 32],
}

/// Encrypts the entries into a section header and body.
pub(crate) fn seal(
    entries: &[Entry],
    dek: &[u8; 32],
) -> Result<(SectionHeader, Vec<u8>), RecordError> {
    if entries.len() > MAX_ENTRIES {
        return Err(RecordError::Timestamp("record holds too many attachments"));
    }

    let mut plaintext = Vec::with_capacity(entries.len() * ENTRY_LEN);
    for entry in entries {
        plaintext.extend_from_slice(&entry.id);
        plaintext.extend_from_slice(&(entry.section_type as u16).to_be_bytes());
        plaintext.extend_from_slice(&entry.digest);
    }

    let header = SectionHeader {
        section_type: SectionType::Manifest,
        section_version: 1,
        body_length: MIN_BODY + plaintext.len() as u64,
    };

    let nonce = help_random::generate::<NONCE_LEN>()?;
    let tag = help_cipher::encrypt_in_place(dek, &nonce, &header.to_bytes(), &mut plaintext)
        .map_err(|_| RecordError::Crypto("manifest"))?;

    let mut body = nonce.to_vec();
    body.extend_from_slice(&plaintext);
    body.extend_from_slice(&tag);

    Ok((header, body))
}

/// Authenticates and decrypts a manifest body.
pub(crate) fn open(
    header: &SectionHeader,
    body: &[u8],
    dek: &[u8; 32],
) -> Result<Vec<Entry>, RecordError> {
    let invalid = || RecordError::InvalidFormat("manifest section");

    if body.len() < NONCE_LEN + TAG_LEN || header.body_length != body.len() as u64 {
        return Err(invalid());
    }

    let (nonce, rest) = body.split_at(NONCE_LEN);
    let (ciphertext, tag) = rest.split_at(rest.len() - TAG_LEN);
    let nonce: &[u8; NONCE_LEN] = nonce.try_into().map_err(|_| invalid())?;
    let tag: &[u8; TAG_LEN] = tag.try_into().map_err(|_| invalid())?;

    let mut plaintext = ciphertext.to_vec();
    help_cipher::decrypt_in_place(dek, nonce, &header.to_bytes(), &mut plaintext, tag)
        .map_err(|_| RecordError::AuthenticationFailed)?;

    let (entries, rest) = plaintext.as_chunks::<ENTRY_LEN>();
    if !rest.is_empty() {
        return Err(invalid());
    }

    entries
        .iter()
        .map(|bytes| {
            let section_type = match u16::from_be_bytes([bytes[16], bytes[17]]) {
                value if value == SectionType::Evidence as u16 => SectionType::Evidence,
                value if value == SectionType::ContentEvidence as u16 => {
                    SectionType::ContentEvidence
                }
                _ => return Err(invalid()),
            };
            Ok(Entry {
                id: bytes[..16].try_into().map_err(|_| invalid())?,
                section_type,
                digest: bytes[18..].try_into().map_err(|_| invalid())?,
            })
        })
        .collect()
}
