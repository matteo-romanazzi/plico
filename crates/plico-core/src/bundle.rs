//! The outer zip: a plaintext copy of the token, optionally an OCSP response
//! for the signer certificate, and the encrypted ASiC-S. The token and the
//! response can be checked without the password.
//!
//! The token copy reveals the SHA-256 of the salted package, which cannot be
//! used to confirm a guess about the file. The OCSP response says nothing about
//! the file.

use std::io::{Cursor, Read, Seek, Write};

use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::Error;

const TOKEN_PATH: &str = "timestamp.tst";
const OCSP_PATH: &str = "ocsp.der";
const MAX_OCSP: u64 = 256 * 1024;
const SEALED_PATH: &str = "container.asics.age";
const MAX_TOKEN: u64 = 128 * 1024;

pub struct Parts {
    pub token: Vec<u8>,
    pub ocsp: Option<Vec<u8>>,
    pub sealed: Vec<u8>,
}

pub fn write(token: &[u8], ocsp: Option<&[u8]>, sealed: &[u8]) -> Result<Vec<u8>, Error> {
    let failed = |_| Error::Container("cannot write the bundle");
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);

    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let entries = [
        Some((TOKEN_PATH, token)),
        ocsp.map(|ocsp| (OCSP_PATH, ocsp)),
        Some((SEALED_PATH, sealed)),
    ];
    for (path, bytes) in entries.into_iter().flatten() {
        zip.start_file(path, options).map_err(failed)?;
        zip.write_all(bytes)
            .map_err(|_| Error::Container("cannot write the bundle"))?;
    }
    Ok(zip.finish().map_err(failed)?.into_inner())
}

/// The parts outside the encryption.
pub struct Clear {
    pub token: Vec<u8>,
    pub ocsp: Option<Vec<u8>>,
}

/// Reads only the clear parts. The sealed entry is never read, so this costs
/// the same however large the file inside is.
pub fn read_clear<R: Read + Seek>(bundle: R) -> Result<Clear, Error> {
    clear(&mut open(bundle)?)
}

fn open<R: Read + Seek>(bundle: R) -> Result<ZipArchive<R>, Error> {
    let zip = ZipArchive::new(bundle)
        .map_err(|_| Error::Container("not a Plico bundle (zip expected)"))?;
    if !(2..=3).contains(&zip.len()) {
        return Err(Error::Container("expected two or three entries"));
    }
    Ok(zip)
}

fn clear<R: Read + Seek>(zip: &mut ZipArchive<R>) -> Result<Clear, Error> {
    let token = entry(zip, 0, TOKEN_PATH, MAX_TOKEN)?;
    let ocsp = if zip.len() == 3 {
        Some(entry(zip, 1, OCSP_PATH, MAX_OCSP)?)
    } else {
        None
    };
    Ok(Clear { token, ocsp })
}

pub fn read(bytes: &[u8], max_sealed: u64) -> Result<Parts, Error> {
    let mut zip = open(Cursor::new(bytes))?;
    let Clear { token, ocsp } = clear(&mut zip)?;
    let last = zip.len() - 1;
    let sealed = entry(&mut zip, last, SEALED_PATH, max_sealed)?;
    Ok(Parts {
        token,
        ocsp,
        sealed,
    })
}

fn entry<R: Read + Seek>(
    zip: &mut ZipArchive<R>,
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
        let bytes = write(b"token", None, b"sealed").unwrap();
        let parts = read(&bytes, 100).unwrap();
        assert_eq!(parts.token, b"token");
        assert_eq!(parts.ocsp, None);
        assert_eq!(parts.sealed, b"sealed");

        let bytes = write(b"token", Some(b"ocsp"), b"sealed").unwrap();
        let parts = read(&bytes, 100).unwrap();
        assert_eq!(parts.ocsp.as_deref(), Some(&b"ocsp"[..]));
        assert_eq!(parts.sealed, b"sealed");
        assert!(read(&bytes, 3).is_err());
        assert!(read(b"junk", 100).is_err());
    }
}
