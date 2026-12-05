#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SectionType {
    RootKeyDerivation = 1,
    KeyEnvelope = 2,
    Metadata = 3,
    Payload = 4,
    Evidence = 5,
    ContentEvidence = 6,
    Manifest = 7,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SectionHeader {
    pub section_type: SectionType,
    pub section_version: u16,
    pub body_length: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct UnknownSectionType(pub u16);

impl SectionHeader {
    pub(crate) const SIZE: usize = 12;

    pub(crate) fn to_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];

        out[0..2].copy_from_slice(&(self.section_type as u16).to_be_bytes());
        out[2..4].copy_from_slice(&self.section_version.to_be_bytes());
        out[4..12].copy_from_slice(&self.body_length.to_be_bytes());

        out
    }

    pub(crate) fn from_bytes(bytes: &[u8; Self::SIZE]) -> Result<Self, UnknownSectionType> {
        let section_type = match u16::from_be_bytes([bytes[0], bytes[1]]) {
            1 => SectionType::RootKeyDerivation,
            2 => SectionType::KeyEnvelope,
            3 => SectionType::Metadata,
            4 => SectionType::Payload,
            5 => SectionType::Evidence,
            6 => SectionType::ContentEvidence,
            7 => SectionType::Manifest,
            value => return Err(UnknownSectionType(value)),
        };

        let mut length = [0u8; 8];
        length.copy_from_slice(&bytes[4..]);

        Ok(Self {
            section_type,
            section_version: u16::from_be_bytes([bytes[2], bytes[3]]),
            body_length: u64::from_be_bytes(length),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_section_type_is_rejected() {
        let mut bytes = [0u8; SectionHeader::SIZE];
        bytes[0..2].copy_from_slice(&999u16.to_be_bytes());

        assert_eq!(
            SectionHeader::from_bytes(&bytes),
            Err(UnknownSectionType(999))
        );
    }
}
