//! CONTENT_EVIDENCE: a timestamp token over the plaintext, encrypted because
//! the token contains the plaintext's hash.
//!
//! Body: id | nonce | ciphertext of (evidence type, token) | tag.

use crate::api::RecordError;
use crate::crypto::{help_cipher, help_random};
use crate::record::layout::{EVIDENCE_RFC3161, ID_LEN};
use crate::record::section_header::{SectionHeader, SectionType};

const NONCE_LEN: usize = help_cipher::NONCE_LEN;
const TAG_LEN: usize = help_cipher::TAG_LEN;
const TYPE_LEN: usize = 2;

/// Bytes a body holds besides the token.
pub(crate) const OVERHEAD: usize = ID_LEN + NONCE_LEN + TYPE_LEN + TAG_LEN;

/// The section header and the attachment id are authenticated with the token.
fn associated_data(header: &SectionHeader, id: &[u8]) -> Vec<u8> {
    let mut data = header.to_bytes().to_vec();
    data.extend_from_slice(id);
    data
}

/// Encrypts a token into a section header and body.
pub(crate) fn seal(
    id: &[u8; ID_LEN],
    token: &[u8],
    dek: &[u8; 32],
) -> Result<(SectionHeader, Vec<u8>), RecordError> {
    let header = SectionHeader {
        section_type: SectionType::ContentEvidence,
        section_version: 1,
        body_length: (token.len() + OVERHEAD) as u64,
    };

    let mut plaintext = EVIDENCE_RFC3161.to_be_bytes().to_vec();
    plaintext.extend_from_slice(token);

    let nonce = help_random::generate::<NONCE_LEN>()?;
    let aad = associated_data(&header, id);
    let tag = help_cipher::encrypt_in_place(dek, &nonce, &aad, &mut plaintext)
        .map_err(|_| RecordError::Crypto("content evidence"))?;

    let mut body = id.to_vec();
    body.extend_from_slice(&nonce);
    body.extend_from_slice(&plaintext);
    body.extend_from_slice(&tag);

    Ok((header, body))
}

/// Authenticates and decrypts a body, returning the token.
pub(crate) fn open(
    header: &SectionHeader,
    body: &[u8],
    dek: &[u8; 32],
) -> Result<Vec<u8>, RecordError> {
    let invalid = || RecordError::InvalidFormat("content evidence section");

    if body.len() <= OVERHEAD || header.body_length != body.len() as u64 {
        return Err(invalid());
    }

    let (id, rest) = body.split_at(ID_LEN);
    let (nonce, rest) = rest.split_at(NONCE_LEN);
    let (ciphertext, tag) = rest.split_at(rest.len() - TAG_LEN);
    let nonce: &[u8; NONCE_LEN] = nonce.try_into().map_err(|_| invalid())?;
    let tag: &[u8; TAG_LEN] = tag.try_into().map_err(|_| invalid())?;

    let mut plaintext = ciphertext.to_vec();
    let aad = associated_data(header, id);
    help_cipher::decrypt_in_place(dek, nonce, &aad, &mut plaintext, tag)
        .map_err(|_| RecordError::AuthenticationFailed)?;

    if plaintext[..TYPE_LEN] != EVIDENCE_RFC3161.to_be_bytes() {
        return Err(RecordError::InvalidFormat("unknown evidence type"));
    }

    Ok(plaintext.split_off(TYPE_LEN))
}
