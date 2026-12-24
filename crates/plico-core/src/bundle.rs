//! The outer zip: the encrypted ASiC-S, the bundle's own name if it is hidden
//! (`names.rs`), any OCSP responses about the certificates behind the token, and
//! a plaintext copy of the token. The token and the responses can be checked
//! without the password.
//!
//! The token comes last, because it is only known once the encrypted part has
//! been written. The index at the end of a zip lets a reader find any entry
//! without reading the others, so `check` never touches the encrypted part.
//!
//! The token copy reveals the SHA-256 of the salted package, which cannot be
//! used to confirm a guess about the files. The OCSP responses say nothing about
//! the files.

use std::io::{Read, Seek, Write};

use zip::read::ZipFileSeek;
use zip::write::StreamWriter;
use zip::{ZipArchive, ZipWriter};

use crate::Error;
use crate::asic::{large, small, write_error};

const SEALED_PATH: &str = "container.asics.age";
const TOKEN_PATH: &str = "timestamp.tst";
const MAX_TOKEN: u64 = 128 * 1024;
const MAX_OCSP: u64 = 256 * 1024;
const NAME_PATH: &str = "name.enc";
const MAX_NAME: u64 = 512;
/// More than the longest chain `webpki` accepts.
pub const MAX_ANSWERS: usize = 8;

/// The name of the `index`th OCSP response. The number does not say which
/// certificate it is about; the response itself does.
fn ocsp_path(index: usize) -> String {
    format!("ocsp-{index}.der")
}

/// Writes a bundle. Write the encrypted container into [`Writer::sealed`],
/// then call [`Writer::finish`].
pub struct Writer<W: Write> {
    zip: ZipWriter<StreamWriter<W>>,
    /// The sealed name to keep, if the bundle's name is hidden.
    pub name: Option<Vec<u8>>,
}

impl<W: Write> Writer<W> {
    pub fn new(output: W) -> Result<Self, Error> {
        let mut zip = ZipWriter::new_stream(output);
        zip.start_file(SEALED_PATH, large()).map_err(write_error)?;
        Ok(Self { zip, name: None })
    }

    /// Where the encrypted container goes.
    pub fn sealed(&mut self) -> &mut ZipWriter<StreamWriter<W>> {
        &mut self.zip
    }

    /// Adds the sealed name, the OCSP responses and the token, and ends the
    /// bundle.
    pub fn finish(mut self, token: &[u8], ocsp: &[Vec<u8>]) -> Result<W, Error> {
        if ocsp.len() > MAX_ANSWERS {
            return Err(Error::Container("too many revocation answers"));
        }
        let answers = ocsp
            .iter()
            .enumerate()
            .map(|(index, answer)| (ocsp_path(index), answer.as_slice()));
        let name = self.name.as_deref();
        let entries = name
            .map(|sealed| (NAME_PATH.to_owned(), sealed))
            .into_iter()
            .chain(answers)
            .chain([(TOKEN_PATH.to_owned(), token)]);
        for (path, bytes) in entries {
            self.zip.start_file(path, small()).map_err(write_error)?;
            self.zip.write_all(bytes).map_err(write_error)?;
        }
        Ok(self.zip.finish().map_err(write_error)?.into_inner())
    }
}

/// An opened bundle: the clear parts are read, the encrypted part is not.
pub struct Bundle<R: Read + Seek> {
    archive: ZipArchive<R>,
    pub token: Vec<u8>,
    pub ocsp: Vec<Vec<u8>>,
    /// The sealed name, if the bundle's name is hidden.
    pub name: Option<Vec<u8>>,
}

impl<R: Read + Seek> Bundle<R> {
    /// Reads only the clear parts, so this costs the same however large the
    /// files inside are.
    pub fn open(input: R) -> Result<Self, Error> {
        let mut archive = ZipArchive::new(input)
            .map_err(|_| Error::Container("not a Plico bundle (zip expected)"))?;
        let count = archive.len();
        if !(2..=3 + MAX_ANSWERS).contains(&count) {
            return Err(Error::Container("unexpected number of entries"));
        }
        let sealed = archive
            .by_index_raw(0)
            .map_err(|_| Error::Container("unreadable bundle entry"))?;
        if sealed.name().ok().as_deref() != Some(SEALED_PATH) {
            return Err(Error::Container("unexpected bundle entry"));
        }
        drop(sealed);

        let second = archive
            .by_index_raw(1)
            .map_err(|_| Error::Container("unreadable bundle entry"))?;
        let named = count > 2 && second.name().ok().as_deref() == Some(NAME_PATH);
        drop(second);
        let name = named
            .then(|| entry(&mut archive, 1, NAME_PATH, MAX_NAME))
            .transpose()?;
        let first = 1 + usize::from(named);
        if count - 1 - first > MAX_ANSWERS {
            return Err(Error::Container("too many revocation answers"));
        }
        let ocsp = (first..count - 1)
            .map(|index| entry(&mut archive, index, &ocsp_path(index - first), MAX_OCSP))
            .collect::<Result<_, _>>()?;
        let token = entry(&mut archive, count - 1, TOKEN_PATH, MAX_TOKEN)?;
        Ok(Self {
            archive,
            token,
            ocsp,
            name,
        })
    }

    /// The encrypted container, which can be read and seeked without loading it.
    pub fn sealed(&mut self) -> Result<ZipFileSeek<'_, R>, Error> {
        self.archive
            .by_index_seek(0)
            .map_err(|_| Error::Container("unreadable encrypted part (compressed?)"))
    }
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
    use std::io::Cursor;

    use super::*;

    fn build(token: &[u8], ocsp: &[Vec<u8>], sealed: &[u8]) -> Result<Vec<u8>, Error> {
        let mut writer = Writer::new(Vec::new())?;
        writer.sealed().write_all(sealed).unwrap();
        writer.finish(token, ocsp)
    }

    fn open(bytes: Vec<u8>) -> Result<Bundle<Cursor<Vec<u8>>>, Error> {
        Bundle::open(Cursor::new(bytes))
    }

    #[test]
    fn round_trip_and_limits() {
        let mut bundle = open(build(b"token", &[], b"sealed").unwrap()).unwrap();
        assert_eq!(bundle.token, b"token");
        assert!(bundle.ocsp.is_empty());
        let mut sealed = Vec::new();
        bundle.sealed().unwrap().read_to_end(&mut sealed).unwrap();
        assert_eq!(sealed, b"sealed");

        let answers = [b"first".to_vec(), b"second".to_vec()];
        let bundle = open(build(b"token", &answers, b"sealed").unwrap()).unwrap();
        assert_eq!(bundle.ocsp, answers);
        assert!(open(b"junk".to_vec()).is_err());
        assert!(build(b"token", &vec![Vec::new(); MAX_ANSWERS + 1], b"sealed").is_err());
    }

    #[test]
    fn a_sealed_name_goes_before_the_answers() {
        let mut writer = Writer::new(Vec::new()).unwrap();
        writer.sealed().write_all(b"sealed").unwrap();
        writer.name = Some(b"name".to_vec());
        let answers = vec![b"answer".to_vec(); MAX_ANSWERS];
        let bytes = writer.finish(b"token", &answers).unwrap();
        let bundle = open(bytes).unwrap();
        assert_eq!(bundle.name.as_deref(), Some(&b"name"[..]));
        assert_eq!(bundle.ocsp, answers);
        assert_eq!(bundle.token, b"token");
        let plain = open(build(b"token", &[], b"sealed").unwrap()).unwrap();
        assert_eq!(plain.name, None);
    }

    #[test]
    fn the_clear_parts_are_found_by_name() {
        let bytes = build(b"token", &[b"answer".to_vec()], b"sealed").unwrap();
        let mut zip = ZipArchive::new(Cursor::new(bytes)).unwrap();
        let names: Vec<_> = (0..zip.len())
            .map(|index| {
                let entry = zip.by_index_raw(index).unwrap();
                entry.name().unwrap().into_owned()
            })
            .collect();
        assert_eq!(
            names,
            ["container.asics.age", "ocsp-0.der", "timestamp.tst"]
        );
        let mut token = String::new();
        zip.by_name("timestamp.tst")
            .unwrap()
            .read_to_string(&mut token)
            .unwrap();
        assert_eq!(token, "token");
    }
}
