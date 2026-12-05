const MAGIC: [u8; 8] = *b"PLICO\0\0\0";
const PROTOCOL_VERSION: u16 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ContainerHeader {
    magic: [u8; 8],
    protocol_version: u16,
}

impl ContainerHeader {
    pub(crate) const SIZE: usize = 10;

    pub(crate) const fn new() -> Self {
        Self {
            magic: MAGIC,
            protocol_version: PROTOCOL_VERSION,
        }
    }

    pub(crate) fn to_bytes(self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];

        out[0..8].copy_from_slice(&self.magic);
        out[8..10].copy_from_slice(&self.protocol_version.to_be_bytes());

        out
    }

    pub(crate) fn from_bytes(bytes: &[u8; Self::SIZE]) -> Self {
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&bytes[..8]);

        Self {
            magic,
            protocol_version: u16::from_be_bytes([bytes[8], bytes[9]]),
        }
    }

    pub(crate) fn has_magic(self) -> bool {
        self.magic == MAGIC
    }

    pub(crate) fn is_supported_version(self) -> bool {
        self.protocol_version == PROTOCOL_VERSION
    }
}
