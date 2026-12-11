//! The data object that gets timestamped: a zip holding the files and a random
//! timestamp salt, which hides the files in what the authority is sent.
//!
//! The authority, and anyone holding the bundle, sees the SHA-256 of this zip.
//! Because of the salt they cannot use it to confirm a guess about the files.
//! The salt has to be inside the stamped bytes: ASiC-S timestamps only the data
//! object, not anything in `META-INF/`.
//!
//! Layout: `data/<file name>` for each file, then `timestamp-salt.txt` (64 hex
//! digits and a newline). All entries are stored, so each file's bytes sit
//! unchanged in the package.
//!
//! Nothing here holds a file in memory. Writing copies each reader through;
//! reading ([`scan`]) makes one sequential pass over the package, hashing every
//! byte and handing the files' bytes to a [`Sink`].

use std::collections::HashSet;
use std::io::{self, Read, Seek, SeekFrom, Write};

use sha2::{Digest, Sha256};
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::asic::{large, small, write_error};
use crate::{Error, asic, random};

/// The package's name inside the ASiC-S container.
pub const NAME: &str = "package.zip";

const FOLDER: &str = "data/";
const SALT_PATH: &str = "timestamp-salt.txt";
const SALT_TEXT: u64 = 65;
/// Most files one stamp can cover. Keeps the zip's own overhead small.
const MAX_FILES: usize = 256;
const CHUNK: usize = 64 * 1024;

/// A file to stamp, read as it is packed.
pub struct InputFile<'a> {
    /// A plain file name, without folders.
    pub name: &'a str,
    pub data: &'a mut dyn Read,
}

/// A file inside a bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileInfo {
    /// The name as stored: no folders, but do not trust it further.
    pub name: String,
    pub size: u64,
}

pub trait ReadSeek: Read + Seek {}
impl<T: Read + Seek + ?Sized> ReadSeek for T {}

/// Fails if the files cannot be packed: how many, and their names.
pub fn check(files: &[InputFile]) -> Result<(), Error> {
    if !(1..=MAX_FILES).contains(&files.len()) {
        return Err(Error::Container("a stamp covers 1 to 256 files"));
    }
    check_names(files.iter().map(|file| file.name))
}

fn check_names<'a>(names: impl Iterator<Item = &'a str>) -> Result<(), Error> {
    let mut seen = HashSet::new();
    for name in names {
        asic::check_name(name)?;
        // Names differing only in case would collide when extracted on
        // Windows or macOS.
        if !seen.insert(name.to_lowercase()) {
            return Err(Error::Container("two files have the same name"));
        }
    }
    Ok(())
}

/// Packs the files with a fresh salt, reading each as it goes.
pub fn write<W: Write>(files: &mut [InputFile], output: W) -> Result<(), Error> {
    check(files)?;
    let salt: String = random::generate::<32>()?
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .chain(["\n".to_owned()])
        .collect();

    let mut zip = ZipWriter::new_stream(output);
    for file in files.iter_mut() {
        zip.start_file(format!("{FOLDER}{}", file.name), large())
            .map_err(write_error)?;
        io::copy(&mut *file.data, &mut zip)
            .map_err(|e| Error::Io(format!("cannot read or write {:?}: {e}", file.name)))?;
    }
    zip.start_file(SALT_PATH, small()).map_err(write_error)?;
    zip.write_all(salt.as_bytes()).map_err(write_error)?;
    zip.finish().map_err(write_error)?;
    Ok(())
}

/// Receives the files of a package as [`scan`] reads it. What it gets is not
/// trustworthy until `scan` returns: the hash is only known at the end.
pub trait Sink {
    /// The files, before any bytes.
    fn begin(&mut self, files: &[FileInfo]) -> Result<(), Error>;
    /// The next bytes of file number `index`.
    fn data(&mut self, index: usize, bytes: &[u8]) -> Result<(), Error>;
}

/// A sink that keeps nothing.
pub struct Discard;

impl Sink for Discard {
    fn begin(&mut self, _: &[FileInfo]) -> Result<(), Error> {
        Ok(())
    }

    fn data(&mut self, _: usize, _: &[u8]) -> Result<(), Error> {
        Ok(())
    }
}

/// What a pass over a package found.
#[derive(Debug)]
pub struct Scan {
    /// The hash of the whole package.
    pub sha256: [u8; 32],
    pub files: Vec<FileInfo>,
}

fn damaged(_: io::Error) -> Error {
    Error::Container("the encrypted part is damaged or truncated")
}

/// Reads the package once, front to back, hashing all of it and passing the
/// files to `sink`.
///
/// The zip's index says where each file's bytes are, so the files can be handed
/// over from the same pass that hashes them: what the sink gets is exactly what
/// was hashed.
pub fn scan(package: &mut dyn ReadSeek, sink: &mut dyn Sink) -> Result<Scan, Error> {
    let length = package.seek(SeekFrom::End(0)).map_err(damaged)?;
    let layout = || Error::Container("unexpected layout of the package");

    let mut files = Vec::new();
    let mut ranges = Vec::new();
    {
        let mut archive = ZipArchive::new(&mut *package)
            .map_err(|_| Error::Container("the package is not a valid zip"))?;
        let count = archive.len();
        if !(2..=MAX_FILES + 1).contains(&count) {
            return Err(Error::Container("the package must hold files and a salt"));
        }
        let mut end = 0;
        for index in 0..count {
            let entry = archive
                .by_index(index)
                .map_err(|_| Error::Container("unreadable entry in the package"))?;
            let start = entry.data_start().ok_or_else(layout)?;
            let size = entry.size();
            // Entries must be stored, in order and inside the package.
            if entry.compression() != CompressionMethod::Stored
                || start < end
                || start.saturating_add(size) > length
            {
                return Err(layout());
            }
            end = start + size;
            let name = entry
                .name()
                .map_err(|_| Error::Container("unreadable entry name"))?
                .into_owned();
            if index + 1 == count {
                if name != SALT_PATH || size > SALT_TEXT {
                    return Err(Error::Container("the package has no salt"));
                }
            } else {
                let name = name.strip_prefix(FOLDER).ok_or_else(layout)?;
                files.push(FileInfo {
                    name: name.to_owned(),
                    size,
                });
                ranges.push((start, size));
            }
        }
    }
    check_names(files.iter().map(|file| file.name.as_str()))?;
    sink.begin(&files)?;

    package.seek(SeekFrom::Start(0)).map_err(damaged)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; CHUNK];
    let mut position = 0;
    for (index, &(start, size)) in ranges.iter().enumerate() {
        pass(package, &mut hasher, &mut buffer, start - position, None)?;
        pass(
            package,
            &mut hasher,
            &mut buffer,
            size,
            Some((&mut *sink, index)),
        )?;
        position = start + size;
    }
    pass(package, &mut hasher, &mut buffer, length - position, None)?;
    Ok(Scan {
        sha256: hasher.finalize().into(),
        files,
    })
}

/// Reads `count` bytes, hashing them and giving them to `to` if there is one.
fn pass(
    package: &mut dyn ReadSeek,
    hasher: &mut Sha256,
    buffer: &mut [u8],
    mut count: u64,
    mut to: Option<(&mut dyn Sink, usize)>,
) -> Result<(), Error> {
    while count > 0 {
        let size = buffer
            .len()
            .min(usize::try_from(count).unwrap_or(usize::MAX));
        let chunk = &mut buffer[..size];
        package.read_exact(chunk).map_err(damaged)?;
        hasher.update(&*chunk);
        if let Some((sink, index)) = to.as_mut() {
            sink.data(*index, chunk)?;
        }
        count -= size as u64;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn pack(files: &[(&str, &[u8])]) -> Result<Vec<u8>, Error> {
        let mut readers: Vec<&[u8]> = files.iter().map(|(_, data)| *data).collect();
        let mut input: Vec<InputFile> = files
            .iter()
            .zip(readers.iter_mut())
            .map(|((name, _), data)| InputFile { name, data })
            .collect();
        let mut package = Vec::new();
        write(&mut input, &mut package)?;
        Ok(package)
    }

    /// Keeps what a scan hands over.
    #[derive(Default)]
    struct Keep(Vec<Vec<u8>>);

    impl Sink for Keep {
        fn begin(&mut self, files: &[FileInfo]) -> Result<(), Error> {
            self.0 = vec![Vec::new(); files.len()];
            Ok(())
        }

        fn data(&mut self, index: usize, bytes: &[u8]) -> Result<(), Error> {
            self.0[index].extend_from_slice(bytes);
            Ok(())
        }
    }

    fn read(package: &[u8]) -> Result<(Scan, Vec<Vec<u8>>), Error> {
        let mut keep = Keep::default();
        let scan = scan(&mut Cursor::new(package), &mut keep)?;
        Ok((scan, keep.0))
    }

    #[test]
    fn round_trip() {
        let package = pack(&[("note.txt", b"data")]).unwrap();
        let (scan, data) = read(&package).unwrap();
        assert_eq!(
            scan.files,
            [FileInfo {
                name: "note.txt".into(),
                size: 4
            }]
        );
        assert_eq!(data, [b"data"]);
        assert_eq!(scan.sha256, <[u8; 32]>::from(Sha256::digest(&package)));
    }

    #[test]
    fn keeps_several_files_in_order_even_empty_ones() {
        let package = pack(&[("b.txt", b"second"), ("empty", b""), ("a.txt", b"first")]).unwrap();
        let (scan, data) = read(&package).unwrap();
        let names: Vec<_> = scan.files.iter().map(|file| file.name.as_str()).collect();
        assert_eq!(names, ["b.txt", "empty", "a.txt"]);
        assert_eq!(data, [&b"second"[..], b"", b"first"]);
    }

    #[test]
    fn files_larger_than_a_chunk_come_through_whole() {
        let big: Vec<u8> = (0..CHUNK * 3 + 17).map(|n| (n % 251) as u8).collect();
        let package = pack(&[("big", &big), ("small", b"x")]).unwrap();
        let (_, data) = read(&package).unwrap();
        assert_eq!(data[0], big);
        assert_eq!(data[1], b"x");
    }

    #[test]
    fn a_changed_byte_changes_the_hash() {
        let package = pack(&[("note.txt", b"data")]).unwrap();
        let mut changed = package.clone();
        let at = changed.windows(4).position(|w| w == b"data").unwrap();
        changed[at] ^= 1;
        assert_ne!(
            read(&package).unwrap().0.sha256,
            read(&changed).unwrap().0.sha256
        );
    }

    #[test]
    fn refuses_no_files_too_many_and_repeated_names() {
        assert!(pack(&[]).is_err());
        assert!(pack(&[("a", b""), ("a", b"")]).is_err());
        assert!(pack(&[("a", b""), ("A", b"")]).is_err());
        let names: Vec<String> = (0..=MAX_FILES).map(|n| n.to_string()).collect();
        let many: Vec<(&str, &[u8])> = names.iter().map(|name| (name.as_str(), &b""[..])).collect();
        assert!(pack(&many).is_err());
        assert!(pack(&many[..MAX_FILES]).is_ok());
    }

    #[test]
    fn the_same_file_never_gives_the_same_hash() {
        let first = pack(&[("note.txt", b"data")]).unwrap();
        let second = pack(&[("note.txt", b"data")]).unwrap();
        assert_ne!(first, second);
    }

    #[test]
    fn a_file_may_be_called_like_the_salt() {
        let package = pack(&[("timestamp-salt.txt", b"mine")]).unwrap();
        assert_eq!(read(&package).unwrap().1, [b"mine"]);
    }

    #[test]
    fn refuses_bad_names_and_other_zips() {
        assert!(pack(&[("a/b", b"")]).is_err());
        let mut other = asic::Writer::new(Vec::new(), "note.txt").unwrap();
        other.write_all(b"data").unwrap();
        let other = other.finish(b"token").unwrap();
        assert!(read(&other).is_err());
        assert!(read(b"junk").is_err());
    }

    #[test]
    fn a_truncated_package_is_refused() {
        let package = pack(&[("note.txt", b"data")]).unwrap();
        assert!(read(&package[..package.len() - 10]).is_err());
    }
}
