use sha2::{Digest, Sha256};
use std::io::{self, Read};

pub const SHA256_DIGEST_LEN: usize = 32;
const BUFFER_SIZE: usize = 64 * 1024;

/// Incremental SHA-256 hasher.
pub struct Sha256Hasher {
    hasher: Sha256,
}

#[allow(clippy::new_without_default)]
impl Sha256Hasher {
    pub fn new() -> Self {
        Self {
            hasher: Sha256::new(),
        }
    }

    /// Append bytes to the current hash computation.
    pub fn update(&mut self, bytes: &[u8]) {
        self.hasher.update(bytes);
    }

    /// Consume the hasher and return the 32-byte digest.
    pub fn finalize(self) -> [u8; SHA256_DIGEST_LEN] {
        self.hasher.finalize().into()
    }
}

/// Hash a byte slice.
#[cfg(test)]
pub fn hash_bytes(bytes: &[u8]) -> [u8; SHA256_DIGEST_LEN] {
    let mut hasher = Sha256Hasher::new();
    hasher.update(bytes);
    hasher.finalize()
}

/// Hash a reader incrementally until EOF.
pub fn hash_reader<R: Read>(reader: &mut R) -> io::Result<[u8; SHA256_DIGEST_LEN]> {
    let mut hasher = Sha256Hasher::new();
    let mut buffer = [0u8; BUFFER_SIZE];

    loop {
        let bytes_read = reader.read(&mut buffer)?;

        if bytes_read == 0 {
            break;
        }

        hasher.update(&buffer[..bytes_read]);
    }

    Ok(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incremental_hash_matches_single_pass() {
        let data = b"Hello Plico!";

        let expected = hash_bytes(data);

        let mut hasher = Sha256Hasher::new();
        hasher.update(b"Hello ");
        hasher.update(b"Plico!");

        assert_eq!(hasher.finalize(), expected);
    }
}
