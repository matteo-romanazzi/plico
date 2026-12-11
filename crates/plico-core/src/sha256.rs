use std::io::{self, Write};

use sha2::{Digest, Sha256};

/// Hashes a byte slice. For tests, which hash small fixtures.
#[cfg(test)]
pub fn hash_bytes(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Passes bytes on to `inner` and hashes them on the way.
pub struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
}

impl<W: Write> HashingWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
        }
    }

    /// The hash of everything written so far.
    pub fn finish(self) -> [u8; 32] {
        self.hasher.finalize().into()
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(bytes)?;
        self.hasher.update(&bytes[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_what_passes_through() {
        let mut copy = Vec::new();
        let mut writer = HashingWriter::new(&mut copy);
        writer.write_all(b"ab").unwrap();
        writer.write_all(b"c").unwrap();
        let hash = writer.finish();
        assert_eq!(copy, b"abc");
        assert_eq!(hash, <[u8; 32]>::from(Sha256::digest(b"abc")));
    }
}
