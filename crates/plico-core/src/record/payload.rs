#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PayloadSection {
    pub nonce_prefix: [u8; 16],
    pub ciphertext_offset: u64,
}

use crate::crypto::help_random;
use crate::crypto::help_sha256::Sha256Hasher;
use crate::record::section_header::{SectionHeader, SectionType};
use std::io::{self, Read, Seek, SeekFrom, Write};

const CHUNK_SIZE: usize = 256 * 1024;
const TAG_SIZE: usize = 16;

/// Result of writing a PAYLOAD section.
#[derive(Debug)]
pub(crate) struct WrittenPayload {
    #[cfg(test)]
    pub header: SectionHeader,
    #[cfg(test)]
    pub section: PayloadSection,
    pub plaintext_hash: [u8; 32],
    pub plaintext_size: u64,
    /// SHA-256 of the section body as written.
    pub body_hash: [u8; 32],
}

impl PayloadSection {
    pub(crate) fn create<R: Read, W: Write + Seek>(
        source: &mut R,
        destination: &mut W,
        dek: &[u8; 32],
    ) -> Result<WrittenPayload, PayloadError> {
        // Generate a fresh nonce prefix.
        let nonce_prefix = help_random::generate::<16>().map_err(PayloadError::Random)?;

        // Write a provisional section header.
        let header_offset = destination.stream_position().map_err(PayloadError::Io)?;

        let mut header = SectionHeader {
            section_type: SectionType::Payload,
            section_version: 1,
            body_length: 0,
        };

        destination
            .write_all(&header.to_bytes())
            .map_err(PayloadError::Io)?;

        let body_offset = destination.stream_position().map_err(PayloadError::Io)?;

        destination
            .write_all(&nonce_prefix)
            .map_err(PayloadError::Io)?;
        let mut body_hasher = Sha256Hasher::new();
        body_hasher.update(&nonce_prefix);

        #[cfg(test)]
        let ciphertext_offset = destination.stream_position().map_err(PayloadError::Io)?;

        let mut buffer = vec![0u8; CHUNK_SIZE];
        let mut chunk_index = 0u64;

        let mut hasher = Sha256Hasher::new();
        let mut plaintext_size = 0u64;

        loop {
            // Fill the chunk, unless the source reaches EOF.
            let mut filled = 0;

            while filled < CHUNK_SIZE {
                match source.read(&mut buffer[filled..]) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(PayloadError::Io(e)),
                }
            }

            if filled == 0 {
                break;
            }

            // Hash the plaintext before encrypting it.
            hasher.update(&buffer[..filled]);
            plaintext_size = plaintext_size
                .checked_add(filled as u64)
                .ok_or(PayloadError::LengthOverflow)?;

            // Nonce = prefix || chunk_index (big-endian).
            let mut nonce = [0u8; 24];
            nonce[..16].copy_from_slice(&nonce_prefix);
            nonce[16..].copy_from_slice(&chunk_index.to_be_bytes());

            // AAD = section_type || section_version || chunk_index.
            let mut aad = [0u8; 12];
            aad[..2].copy_from_slice(&(SectionType::Payload as u16).to_be_bytes());
            aad[2..4].copy_from_slice(&header.section_version.to_be_bytes());
            aad[4..].copy_from_slice(&chunk_index.to_be_bytes());

            let tag =
                crypto::help_cipher::encrypt_in_place(dek, &nonce, &aad, &mut buffer[..filled])
                    .map_err(|_| PayloadError::Crypto)?;

            // Write ciphertext first, then its 16-byte authentication tag.
            destination
                .write_all(&buffer[..filled])
                .map_err(PayloadError::Io)?;
            destination.write_all(&tag).map_err(PayloadError::Io)?;
            body_hasher.update(&buffer[..filled]);
            body_hasher.update(&tag);

            chunk_index = chunk_index
                .checked_add(1)
                .ok_or(PayloadError::ChunkIndexOverflow)?;
        }

        // Compute the final body length, including the end marker.
        let marker_offset = destination.stream_position().map_err(PayloadError::Io)?;

        header.body_length = marker_offset
            .checked_sub(body_offset)
            .and_then(|n| n.checked_add(TAG_SIZE as u64))
            .ok_or_else(|| io::Error::other("Payload length overflow"))
            .map_err(PayloadError::Io)?;

        // Authenticate the end of the stream.
        let mut nonce = [0u8; 24];
        nonce[..16].copy_from_slice(&nonce_prefix);
        nonce[16..].copy_from_slice(&chunk_index.to_be_bytes());

        let mut aad = [0u8; 20];
        aad[..2].copy_from_slice(&(SectionType::Payload as u16).to_be_bytes());
        aad[2..4].copy_from_slice(&header.section_version.to_be_bytes());
        aad[4..12].copy_from_slice(&header.body_length.to_be_bytes());
        aad[12..].copy_from_slice(&chunk_index.to_be_bytes());

        let end_marker_tag = crypto::help_cipher::encrypt_in_place(dek, &nonce, &aad, &mut [])
            .map_err(|_| PayloadError::Crypto)?;

        destination
            .write_all(&end_marker_tag)
            .map_err(PayloadError::Io)?;
        body_hasher.update(&end_marker_tag);

        // Backpatch the common section header.
        let end_offset = destination.stream_position().map_err(PayloadError::Io)?;

        destination
            .seek(SeekFrom::Start(header_offset))
            .map_err(PayloadError::Io)?;
        destination
            .write_all(&header.to_bytes())
            .map_err(PayloadError::Io)?;
        destination
            .seek(SeekFrom::Start(end_offset))
            .map_err(PayloadError::Io)?;

        Ok(WrittenPayload {
            #[cfg(test)]
            header,
            #[cfg(test)]
            section: Self {
                nonce_prefix,
                ciphertext_offset,
            },
            plaintext_hash: hasher.finalize(),
            plaintext_size,
            body_hash: body_hasher.finalize(),
        })
    }

    pub(crate) fn extract<R: Read + Seek, W: Write>(
        &self,
        source: &mut R,
        header: &SectionHeader,
        dek: &[u8; 32],
        destination: &mut W,
    ) -> Result<(), PayloadError> {
        // Validate the section header.
        if header.section_type != SectionType::Payload || header.section_version != 1 {
            return Err(PayloadError::InvalidSectionHeader);
        }

        // 16-byte nonce prefix + 16-byte end marker.
        if header.body_length < 32 {
            return Err(PayloadError::InvalidBodyLength);
        }

        source
            .seek(SeekFrom::Start(self.ciphertext_offset))
            .map_err(PayloadError::Io)?;

        let mut remaining = header.body_length - 32;
        let mut chunk_index = 0u64;
        let mut buffer = vec![0u8; CHUNK_SIZE + TAG_SIZE];

        while remaining > 0 {
            let encoded_len = remaining.min((CHUNK_SIZE + TAG_SIZE) as u64) as usize;

            if encoded_len <= TAG_SIZE {
                return Err(PayloadError::InvalidChunkLength);
            }

            source
                .read_exact(&mut buffer[..encoded_len])
                .map_err(PayloadError::Io)?;

            // Nonce = 16-byte prefix || 8-byte chunk index.
            let mut nonce = [0u8; 24];
            nonce[..16].copy_from_slice(&self.nonce_prefix);
            nonce[16..].copy_from_slice(&chunk_index.to_be_bytes());

            // AAD = section type || section version || chunk index.
            let mut aad = [0u8; 12];
            aad[..2].copy_from_slice(&(SectionType::Payload as u16).to_be_bytes());
            aad[2..4].copy_from_slice(&header.section_version.to_be_bytes());
            aad[4..].copy_from_slice(&chunk_index.to_be_bytes());

            // Separate ciphertext from its authentication tag.
            let ciphertext_len = encoded_len - TAG_SIZE;

            let (ciphertext, tag_bytes) = buffer[..encoded_len].split_at_mut(ciphertext_len);

            let mut tag = [0u8; TAG_SIZE];
            tag.copy_from_slice(tag_bytes);

            // Authenticate and decrypt directly in the buffer.
            crypto::help_cipher::decrypt_in_place(dek, &nonce, &aad, ciphertext, &tag)
                .map_err(|_| PayloadError::Crypto)?;

            // Write plaintext only after successful authentication.
            destination
                .write_all(ciphertext)
                .map_err(PayloadError::Io)?;

            remaining -= encoded_len as u64;

            chunk_index = chunk_index
                .checked_add(1)
                .ok_or(PayloadError::ChunkIndexOverflow)?;
        }

        // Authenticate the end-of-stream marker.
        let mut end_tag = [0u8; TAG_SIZE];
        source.read_exact(&mut end_tag).map_err(PayloadError::Io)?;

        let mut nonce = [0u8; 24];
        nonce[..16].copy_from_slice(&self.nonce_prefix);
        nonce[16..].copy_from_slice(&chunk_index.to_be_bytes());

        // End marker AAD includes the final body length.
        let mut aad = [0u8; 20];
        aad[..2].copy_from_slice(&(SectionType::Payload as u16).to_be_bytes());
        aad[2..4].copy_from_slice(&header.section_version.to_be_bytes());
        aad[4..12].copy_from_slice(&header.body_length.to_be_bytes());
        aad[12..].copy_from_slice(&chunk_index.to_be_bytes());

        // Empty ciphertext; verify only the authentication tag.
        crypto::help_cipher::decrypt_in_place(dek, &nonce, &aad, &mut [], &end_tag)
            .map_err(|_| PayloadError::Crypto)?;

        Ok(())
    }

    pub(crate) fn parse<R: Read + Seek>(
        source: &mut R,
        header: &SectionHeader,
    ) -> Result<Self, PayloadError> {
        if header.section_type != SectionType::Payload || header.section_version != 1 {
            return Err(PayloadError::InvalidSectionHeader);
        }

        if header.body_length < 32 {
            return Err(PayloadError::InvalidBodyLength);
        }

        let body_offset = source.stream_position().map_err(PayloadError::Io)?;

        let mut nonce_prefix = [0u8; 16];
        source
            .read_exact(&mut nonce_prefix)
            .map_err(PayloadError::Io)?;

        let ciphertext_offset = source.stream_position().map_err(PayloadError::Io)?;

        let section_end = body_offset
            .checked_add(header.body_length)
            .ok_or(PayloadError::LengthOverflow)?;

        // Skip encrypted bytes so the parser can read subsequent sections.
        source
            .seek(SeekFrom::Start(section_end))
            .map_err(PayloadError::Io)?;

        Ok(Self {
            nonce_prefix,
            ciphertext_offset,
        })
    }
}

use crate::crypto;
use crate::crypto::help_random::RandomError;

#[derive(Debug)]
pub(crate) enum PayloadError {
    Io(io::Error),
    Random(RandomError),
    Crypto,

    InvalidSectionHeader,
    InvalidBodyLength,
    InvalidChunkLength,
    ChunkIndexOverflow,
    LengthOverflow,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn payload_round_trip() {
        let mut orig_hasher = crypto::help_sha256::Sha256Hasher::new();

        // More than two chunks to test streaming boundaries.
        let original = vec![0xAB; CHUNK_SIZE * 2 + 37];
        let dek = [42u8; 32]; // Fixed test key.
        orig_hasher.update(original.as_slice());
        let expected_hash = orig_hasher.finalize();

        let mut input = Cursor::new(original.clone());
        let mut encrypted = Cursor::new(Vec::new());

        // Encrypt.
        let written = PayloadSection::create(&mut input, &mut encrypted, &dek).unwrap();
        let (header, payload) = (written.header, written.section);

        // Decrypt.
        let mut recovered = Vec::new();

        payload
            .extract(&mut encrypted, &header, &dek, &mut recovered)
            .unwrap();

        // Verify.
        assert_eq!(written.plaintext_hash, expected_hash);
        assert_eq!(written.plaintext_size, original.len() as u64);
        assert_eq!(original, recovered);
    }

    #[test]
    fn payload_corruption_detection() {
        let original = vec![0xAB; CHUNK_SIZE * 2 + 37];
        let dek = [42u8; 32];

        let mut input = Cursor::new(original);
        let mut encrypted = Cursor::new(Vec::new());

        let written = PayloadSection::create(&mut input, &mut encrypted, &dek).unwrap();
        let (header, payload) = (written.header, written.section);

        // Corrupt one bit in the first ciphertext chunk.
        let offset = payload.ciphertext_offset as usize;
        encrypted.get_mut()[offset] ^= 0x01;

        // Attempt decryption.
        let mut recovered = Vec::new();

        let result = payload.extract(&mut encrypted, &header, &dek, &mut recovered);

        // Authentication must reject the corrupted ciphertext.
        assert!(result.is_err());
        assert!(recovered.is_empty());
    }
}
