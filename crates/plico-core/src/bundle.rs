//! The outer zip: the encrypted ASiC-S plus a plaintext copy of its token, so
//! the token can be checked without the password.
//!
//! The copy reveals the file's SHA-256 to anyone holding the bundle.

use std::io::{Cursor, Read, Write};

use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::Error;

const TOKEN_PATH: &str = "timestamp.tst";
const SEALED_PATH: &str = "container.asics.age";
const MAX_TOKEN: u64 = 128 * 1024;

pub struct Parts {
    pub token: Vec<u8>,
    pub sealed: Vec<u8>,
}

pub fn write(token: &[u8], sealed: &[u8]) -> Result<Vec<u8>, Error> {
    let failed = |_| Error::Container("cannot write the bundle");
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);

    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    for (path, bytes) in [(TOKEN_PATH, token), (SEALED_PATH, sealed)] {
        zip.start_file(path, options).map_err(failed)?;
        zip.write_all(bytes)
            .map_err(|_| Error::Container("cannot write the bundle"))?;
    }
    Ok(zip.finish().map_err(failed)?.into_inner())
}

pub fn read(bytes: &[u8], max_sealed: u64) -> Result<Parts, Error> {
    let mut zip = ZipArchive::new(Cursor::new(bytes))
        .map_err(|_| Error::Container("not a Plico bundle (zip expected)"))?;
    if zip.len() != 2 {
        return Err(Error::Container("expected exactly two entries"));
    }
    let token = entry(&mut zip, 0, TOKEN_PATH, MAX_TOKEN)?;
    let sealed = entry(&mut zip, 1, SEALED_PATH, max_sealed)?;
    Ok(Parts { token, sealed })
}

fn entry(
    zip: &mut ZipArchive<Cursor<&[u8]>>,
    index: usize,
    expected: &str,
    limit: u64,
) -> Result<Vec<u8>, Error> {
    let file = zip
        .by_index(index)
        .map_err(|_| Error::Container("unreadable bundle entry"))?;
    if file.name().ok().as_deref() != Some(expected) {
        return Err(Error::Container("unexpected bundle entry"));
    }
    let mut data = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut data)
        .map_err(|_| Error::Container("unreadable bundle entry"))?;
    if data.len() as u64 > limit {
        return Err(Error::Container("bundle entry too large"));
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_limits() {
        let bytes = write(b"token", b"sealed").unwrap();
        let parts = read(&bytes, 100).unwrap();
        assert_eq!(parts.token, b"token");
        assert_eq!(parts.sealed, b"sealed");
        assert!(read(&bytes, 3).is_err());
        assert!(read(b"junk", 100).is_err());
    }
}
