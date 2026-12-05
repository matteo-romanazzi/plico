#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KeyEnvelopeSection {
    dek_nonce: [u8; 24],
    wrapped_dek: [u8; 48],
}

use crate::crypto::help_random::{self, RandomError};

use crate::crypto::help_cipher;
use crate::record::section_header::{SectionHeader, SectionType};

#[derive(Debug)]
pub(crate) enum KeyEnvelopeError {
    RandomGeneration(RandomError),
    Encryption,
    Decryption,
    InvalidSectionHeader,
}

impl KeyEnvelopeSection {
    const BODY_LENGTH: usize = 72;

    pub(crate) fn to_bytes(self) -> [u8; Self::BODY_LENGTH] {
        let mut out = [0u8; Self::BODY_LENGTH];

        out[0..24].copy_from_slice(&self.dek_nonce);
        out[24..].copy_from_slice(&self.wrapped_dek);

        out
    }

    pub(crate) fn from_bytes(bytes: &[u8; Self::BODY_LENGTH]) -> Self {
        let dek_nonce = bytes[0..24].try_into().unwrap();

        let wrapped_dek = bytes[24..].try_into().unwrap();

        Self {
            dek_nonce,
            wrapped_dek,
        }
    }

    pub(crate) fn unwrap(
        &self,
        header: &SectionHeader,
        root_key: &[u8; 32],
    ) -> Result<[u8; 32], KeyEnvelopeError> {
        // Validate the section header.
        if header.section_type != SectionType::KeyEnvelope
            || header.section_version != 1
            || header.body_length != Self::BODY_LENGTH as u64
        {
            return Err(KeyEnvelopeError::InvalidSectionHeader);
        }

        // Extract the encrypted 32-byte DEK.
        let mut dek = [0u8; 32];
        dek.copy_from_slice(&self.wrapped_dek[..32]);

        // Extract the detached 16-byte authentication tag.
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&self.wrapped_dek[32..]);

        // Decrypt in place and verify authentication.
        help_cipher::decrypt_in_place(
            root_key,
            &self.dek_nonce,
            &header.to_bytes(),
            &mut dek,
            &tag,
        )
        .map_err(|_| KeyEnvelopeError::Decryption)?;

        Ok(dek)
    }

    pub(crate) fn create(
        root_key: &[u8; 32],
    ) -> Result<(SectionHeader, Self, [u8; 32]), KeyEnvelopeError> {
        let dek = help_random::generate::<32>().map_err(KeyEnvelopeError::RandomGeneration)?;

        let dek_nonce =
            help_random::generate::<24>().map_err(KeyEnvelopeError::RandomGeneration)?;

        // Construct the section header.
        let header = SectionHeader {
            section_type: SectionType::KeyEnvelope,
            section_version: 1,
            body_length: Self::BODY_LENGTH as u64,
        };

        let mut encrypted_dek = dek;

        let tag = help_cipher::encrypt_in_place(
            root_key,
            &dek_nonce,
            &header.to_bytes(),
            &mut encrypted_dek,
        )
        .map_err(|_| KeyEnvelopeError::Encryption)?;

        // Combine 32-byte ciphertext + 16-byte authentication tag.
        let mut wrapped_dek = [0u8; 48];

        wrapped_dek[..32].copy_from_slice(&encrypted_dek);
        wrapped_dek[32..].copy_from_slice(&tag);

        let section = Self {
            dek_nonce,
            wrapped_dek,
        };

        Ok((header, section, dek))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_envelope_round_trip() {
        let root_key = [42u8; 32];

        let (header, section, original_dek) = KeyEnvelopeSection::create(&root_key).unwrap();

        // Reconstruct the section from serialized bytes.
        let encoded = section.to_bytes();
        let parsed = KeyEnvelopeSection::from_bytes(&encoded);

        // Recover the original DEK.
        let recovered_dek = parsed.unwrap(&header, &root_key).unwrap();

        assert_eq!(original_dek, recovered_dek);
    }

    #[test]
    fn key_envelope_rejects_wrong_key() {
        let root_key = [42u8; 32];
        let wrong_key = [43u8; 32];

        let (header, section, _) = KeyEnvelopeSection::create(&root_key).unwrap();

        assert!(section.unwrap(&header, &wrong_key).is_err());
    }

    #[test]
    fn key_envelope_detects_corruption() {
        let root_key = [42u8; 32];

        let (header, mut section, _) = KeyEnvelopeSection::create(&root_key).unwrap();

        section.wrapped_dek[0] ^= 0x01;

        assert!(section.unwrap(&header, &root_key).is_err());
    }
}
