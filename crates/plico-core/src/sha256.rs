use sha2::{Digest, Sha256};

/// Hashes a byte slice.
pub fn hash_bytes(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
