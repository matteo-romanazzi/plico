//! ASiC-S (ETSI EN 319 162) container: one data object and one RFC 3161
//! timestamp token over it.
//!
//! Layout: `mimetype` first and stored, the data object at the root, then
//! `META-INF/timestamp.tst`. The data object is stored byte for byte, and is
//! written as it arrives: the token comes after it, so it can be asked for once
//! the data object is complete.

use std::io::{self, Read, Seek, Write};

use zip::read::ZipFileSeek;
use zip::write::{SimpleFileOptions, StreamWriter};
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::Error;

const MIME_TYPE: &[u8] = b"application/vnd.etsi.asic-s+zip";
const TOKEN_PATH: &str = "META-INF/timestamp.tst";
const MAX_TOKEN: u64 = 128 * 1024;

/// Options for an entry of known small size.
pub(crate) fn small() -> SimpleFileOptions {
    SimpleFileOptions::default().compression_method(CompressionMethod::Stored)
}

/// Options for an entry of unknown size, which may pass 4 GiB (ZIP64).
pub(crate) fn large() -> SimpleFileOptions {
    small().large_file(true)
}

/// A zip write failure, keeping the reason when the disk or pipe was at fault.
pub(crate) fn write_error(error: impl std::fmt::Display) -> Error {
    Error::Io(format!("cannot write the bundle: {error}"))
}

/// Writes an ASiC-S container. Write the data object into it, then call
/// [`Writer::finish`] with the token.
pub struct Writer<W: Write> {
    zip: ZipWriter<StreamWriter<W>>,
}

impl<W: Write> Writer<W> {
    pub fn new(output: W, name: &str) -> Result<Self, Error> {
        check_name(name)?;
        let mut zip = ZipWriter::new_stream(output);
        zip.start_file("mimetype", small()).map_err(write_error)?;
        zip.write_all(MIME_TYPE).map_err(write_error)?;
        zip.start_file(name, large()).map_err(write_error)?;
        Ok(Self { zip })
    }

    /// Adds the token and ends the container. Returns the output.
    pub fn finish(mut self, token: &[u8]) -> Result<W, Error> {
        self.zip
            .start_file(TOKEN_PATH, small())
            .map_err(write_error)?;
        self.zip.write_all(token).map_err(write_error)?;
        Ok(self.zip.finish().map_err(write_error)?.into_inner())
    }
}

impl<W: Write> Write for Writer<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.zip.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.zip.flush()
    }
}

/// An opened ASiC-S container. The data object is read on demand.
pub struct Reader<R: Read + Seek> {
    archive: ZipArchive<R>,
    pub token: Vec<u8>,
}

impl<R: Read + Seek> Reader<R> {
    /// Checks the layout and reads the token. `name` is the data object's name.
    pub fn open(input: R, name: &str) -> Result<Self, Error> {
        let mut archive =
            ZipArchive::new(input).map_err(|_| Error::Container("not a valid zip"))?;
        if archive.len() != 3 {
            return Err(Error::Container("expected exactly three entries"));
        }
        let mimetype = read_entry(&mut archive, 0, 64)?;
        if mimetype.0 != "mimetype" || mimetype.1 != MIME_TYPE {
            return Err(Error::Container("not an ASiC-S container"));
        }
        let data_name = archive
            .by_index_raw(1)
            .map_err(|_| Error::Container("unreadable entry"))?
            .name()
            .map_err(|_| Error::Container("unreadable entry name"))?
            .into_owned();
        if data_name != name {
            return Err(Error::Container("unexpected data object"));
        }
        let (token_path, token) = read_entry(&mut archive, 2, MAX_TOKEN)?;
        if token_path != TOKEN_PATH {
            return Err(Error::Container("missing META-INF/timestamp.tst"));
        }
        Ok(Self { archive, token })
    }

    /// The data object, which can be read and seeked without loading it.
    pub fn data(&mut self) -> Result<ZipFileSeek<'_, R>, Error> {
        self.archive
            .by_index_seek(1)
            .map_err(|_| Error::Container("unreadable data object (compressed?)"))
    }
}

/// Reads a small entry whole: its name and at most `limit` bytes.
pub(crate) fn read_entry<R: Read + Seek>(
    zip: &mut ZipArchive<R>,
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

/// Whether `c` changes the direction text is shown in, which can make a
/// program's name look like a document's.
fn reorders_text(c: char) -> bool {
    matches!(
        c,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

/// The data object sits at the root and must not shadow the fixed entries.
pub(crate) fn check_name(name: &str) -> Result<(), Error> {
    let bad = name.is_empty()
        || name == "mimetype"
        || name.starts_with("META-INF")
        || name.contains(['/', '\\'])
        || name.contains(char::is_control)
        || name.contains(reorders_text)
        || name == "."
        || name == "..";
    if bad {
        return Err(Error::Container("unusable file name"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn build(name: &str, data: &[u8], token: &[u8]) -> Result<Vec<u8>, Error> {
        let mut writer = Writer::new(Vec::new(), name)?;
        writer.write_all(data).unwrap();
        writer.finish(token)
    }

    #[test]
    fn names_that_could_be_shown_backwards_are_refused() {
        // Shown as "invoice_exe.pdf" where the direction is obeyed.
        assert!(check_name("invoice_\u{202e}fdp.exe").is_err());
        assert!(check_name("a\u{2066}b").is_err());
        // Right-to-left letters need no such characters.
        check_name("\u{5de}\u{5e1}\u{5de}\u{5da}.pdf").unwrap();
    }

    #[test]
    fn round_trip_with_fixed_layout() {
        let bytes = build("package.zip", b"data", b"token").unwrap();
        // `mimetype` is the first entry, stored, so the type is readable at
        // a fixed offset (30 byte header + 8 byte name).
        assert_eq!(&bytes[..4], b"PK\x03\x04");
        assert_eq!(&bytes[30..38], b"mimetype");
        assert_eq!(&bytes[38..38 + MIME_TYPE.len()], MIME_TYPE);

        let mut reader = Reader::open(Cursor::new(bytes), "package.zip").unwrap();
        assert_eq!(reader.token, b"token");
        let mut data = Vec::new();
        reader.data().unwrap().read_to_end(&mut data).unwrap();
        assert_eq!(data, b"data");
    }

    #[test]
    fn refuses_bad_names_and_other_layouts() {
        for name in ["", "a/b", "..", "mimetype", "META-INF", "a\\b"] {
            assert!(Writer::new(Vec::new(), name).is_err(), "{name}");
        }
        let bytes = build("package.zip", b"12345", b"t").unwrap();
        assert!(Reader::open(Cursor::new(bytes.clone()), "other.zip").is_err());
        assert!(Reader::open(Cursor::new(&bytes[..bytes.len() / 2]), "package.zip").is_err());
    }
}
