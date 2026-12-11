//! The outer zip: a plaintext copy of the token, any OCSP responses about the
//! certificates behind it, and the encrypted ASiC-S. The token and the
//! responses can be checked without the password.
//!
//! The token copy reveals the SHA-256 of the salted package, which cannot be
//! used to confirm a guess about the file. The OCSP responses say nothing about
//! the file.

use std::io::{Cursor, Read, Seek, Write};

use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::Error;

const TOKEN_PATH: &str = "timestamp.tst";
const MAX_OCSP: u64 = 256 * 1024;
/// More than the longest chain `webpki` accepts.
pub const MAX_ANSWERS: usize = 8;
const SEALED_PATH: &str = "container.asics.age";
const MAX_TOKEN: u64 = 128 * 1024;

/// The name of the `index`th OCSP response. The number does not say which
/// certificate it is about; the response itself does.
fn ocsp_path(index: usize) -> String {
    format!("ocsp-{index}.der")
}

pub struct Parts {
    pub token: Vec<u8>,
    pub ocsp: Vec<Vec<u8>>,
    pub sealed: Vec<u8>,
}

pub fn write(token: &[u8], ocsp: &[Vec<u8>], sealed: &[u8]) -> Result<Vec<u8>, Error> {
    let failed = |_| Error::Container("cannot write the bundle");
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    if ocsp.len() > MAX_ANSWERS {
        return Err(Error::Container("too many revocation answers"));
    }

    let answers = ocsp
        .iter()
        .enumerate()
        .map(|(index, answer)| (ocsp_path(index), answer.as_slice()));
    let entries = std::iter::once((TOKEN_PATH.to_owned(), token))
        .chain(answers)
        .chain(std::iter::once((SEALED_PATH.to_owned(), sealed)));

    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    for (path, bytes) in entries {
        zip.start_file(path, options).map_err(failed)?;
        zip.write_all(bytes)
            .map_err(|_| Error::Container("cannot write the bundle"))?;
    }
    Ok(zip.finish().map_err(failed)?.into_inner())
}

/// The parts outside the encryption.
pub struct Clear {
    pub token: Vec<u8>,
    pub ocsp: Vec<Vec<u8>>,
}

/// Reads only the clear parts. The sealed entry is never read, so this costs
/// the same however large the file inside is.
pub fn read_clear<R: Read + Seek>(bundle: R) -> Result<Clear, Error> {
    clear(&mut open(bundle)?)
}

fn open<R: Read + Seek>(bundle: R) -> Result<ZipArchive<R>, Error> {
    let zip = ZipArchive::new(bundle)
        .map_err(|_| Error::Container("not a Plico bundle (zip expected)"))?;
    if !(2..=2 + MAX_ANSWERS).contains(&zip.len()) {
        return Err(Error::Container("unexpected number of entries"));
    }
    Ok(zip)
}

fn clear<R: Read + Seek>(zip: &mut ZipArchive<R>) -> Result<Clear, Error> {
    let token = entry(zip, 0, TOKEN_PATH, MAX_TOKEN)?;
    let ocsp = (0..zip.len() - 2)
        .map(|index| entry(zip, index + 1, &ocsp_path(index), MAX_OCSP))
        .collect::<Result<_, _>>()?;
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
        let bytes = write(b"token", &[], b"sealed").unwrap();
        let parts = read(&bytes, 100).unwrap();
        assert_eq!(parts.token, b"token");
        assert!(parts.ocsp.is_empty());
        assert_eq!(parts.sealed, b"sealed");

        let answers = [b"first".to_vec(), b"second".to_vec()];
        let bytes = write(b"token", &answers, b"sealed").unwrap();
        let parts = read(&bytes, 100).unwrap();
        assert_eq!(parts.ocsp, answers);
        assert_eq!(parts.sealed, b"sealed");
        assert!(read(&bytes, 3).is_err());
        assert!(read(b"junk", 100).is_err());
        assert!(write(b"token", &vec![Vec::new(); MAX_ANSWERS + 1], b"sealed").is_err());
    }
}
