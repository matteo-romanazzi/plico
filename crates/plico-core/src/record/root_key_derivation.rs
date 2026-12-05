use crate::api::RecordError;
use crate::crypto::help_argon::{Argon2HelperError, derive_root_key};
use crate::crypto::help_random;
use crate::record::section_header::{SectionHeader, SectionType};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RootKeyDerivationSection {
    root_salt: [u8; 32],
}

impl RootKeyDerivationSection {
    const BODY_LENGTH: usize = 32;

    pub(crate) fn to_bytes(self) -> [u8; Self::BODY_LENGTH] {
        self.root_salt
    }

    pub(crate) fn from_bytes(bytes: &[u8; Self::BODY_LENGTH]) -> Self {
        Self { root_salt: *bytes }
    }

    /// Generates a fresh salt and derives the root key for it.
    pub(crate) fn create(password: &[u8]) -> Result<(SectionHeader, Self, [u8; 32]), RecordError> {
        let section = Self {
            root_salt: help_random::generate::<32>()?,
        };
        let root_key = section.derive(password)?;

        let header = SectionHeader {
            section_type: SectionType::RootKeyDerivation,
            section_version: 1,
            body_length: Self::BODY_LENGTH as u64,
        };

        Ok((header, section, root_key))
    }

    pub(crate) fn derive(&self, password: &[u8]) -> Result<[u8; 32], Argon2HelperError> {
        derive_root_key(password, &self.root_salt)
    }
}
