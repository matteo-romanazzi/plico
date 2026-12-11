//! ASiC-S (ETSI EN 319 162) container: one data object and one RFC 3161
//! timestamp token over it.
//!
//! Layout: `mimetype` first and stored, the data object at the root, then
//! `META-INF/timestamp.tst`. The data object is stored byte for byte.

use std::io::{Cursor, Read, Write};

use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::Error;

const MIME_TYPE: &[u8] = b"application/vnd.etsi.asic-s+zip";
const TOKEN_PATH: &str = "META-INF/timestamp.tst";
const MAX_TOKEN: u64 = 128 * 1024;

/// What an ASiC-S container holds.
pub struct Contents {
    pub name: String,
    pub data: Vec<u8>,
    pub token: Vec<u8>,
}

pub fn write(name: &str, data: &[u8], token: &[u8]) -> Result<Vec<u8>, Error> {
    check_name(name)?;
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    let failed = |_| Error::Container("cannot write the zip");

    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    for (path, bytes) in [("mimetype", MIME_TYPE), (name, data), (TOKEN_PATH, token)] {
        zip.start_file(path, options).map_err(failed)?;
        zip.write_all(bytes)
            .map_err(|_| Error::Container("cannot write the zip"))?;
    }
    Ok(zip.finish().map_err(failed)?.into_inner())
}

pub fn read(bytes: &[u8], max_data: u64) -> Result<Contents, Error> {
    let bad = |_| Error::Container("not a valid zip");
    let mut zip = ZipArchive::new(Cursor::new(bytes)).map_err(bad)?;
    if zip.len() != 3 {
        return Err(Error::Container("expected exactly three entries"));
    }

    let mimetype = read_entry(&mut zip, 0, 64)?;
    if mimetype.0 != "mimetype" || mimetype.1 != MIME_TYPE {
        return Err(Error::Container("not an ASiC-S container"));
    }
    let (name, data) = read_entry(&mut zip, 1, max_data)?;
    check_name(&name)?;
    let (token_path, token) = read_entry(&mut zip, 2, MAX_TOKEN)?;
    if token_path != TOKEN_PATH {
        return Err(Error::Container("missing META-INF/timestamp.tst"));
    }
    Ok(Contents { name, data, token })
}

pub(crate) fn read_entry(
    zip: &mut ZipArchive<Cursor<&[u8]>>,
    index: usize,
    limit: u64,
) -> Result<(String, Vec<u8>), Error> {
    let entry = zip
        .by_index(index)
        .map_err(|_| Error::Container("unreadable entry (compressed or encrypted?)"))?;
    let name = entry
        .name()
        .map_err(|_| Error::Container("unreadable entry name"))?
        .into_owned();
    let mut data = Vec::new();
    entry
        .take(limit + 1)
        .read_to_end(&mut data)
        .map_err(|_| Error::Container("unreadable entry"))?;
    if data.len() as u64 > limit {
        return Err(Error::Container("entry too large"));
    }
    Ok((name, data))
}

/// The data object sits at the root and must not shadow the fixed entries.
pub(crate) fn check_name(name: &str) -> Result<(), Error> {
    let bad = name.is_empty()
        || name == "mimetype"
        || name.starts_with("META-INF")
        || name.contains(['/', '\\'])
        || name.contains(char::is_control)
        || name == "."
        || name == "..";
    if bad {
        return Err(Error::Container("unusable file name"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_with_fixed_layout() {
        let bytes = write("note.txt", b"data", b"token").unwrap();
        // `mimetype` is the first entry, stored, so the type is readable at
        // a fixed offset (30 byte header + 8 byte name).
        assert_eq!(&bytes[..4], b"PK\x03\x04");
        assert_eq!(&bytes[30..38], b"mimetype");
        assert_eq!(&bytes[38..38 + MIME_TYPE.len()], MIME_TYPE);

        let contents = read(&bytes, 1024).unwrap();
        assert_eq!(contents.name, "note.txt");
        assert_eq!(contents.data, b"data");
        assert_eq!(contents.token, b"token");
    }

    #[test]
    fn rejects_bad_names_and_oversize() {
        for name in ["", "a/b", "..", "mimetype", "META-INF", "a\\b"] {
            assert!(write(name, b"", b"").is_err(), "{name}");
        }
        let bytes = write("n", b"12345", b"t").unwrap();
        assert!(read(&bytes, 4).is_err());
    }
}
