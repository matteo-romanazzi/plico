//! The data object that gets timestamped: a zip holding the files and a random
//! timestamp salt, which hides the files in what the authority is sent.
//!
//! The authority, and anyone holding the bundle, sees the SHA-256 of this zip.
//! Because of the salt they cannot use it to confirm a guess about the files.
//! The salt has to be inside the stamped bytes: ASiC-S timestamps only the data
//! object, not anything in `META-INF/`.
//!
//! Layout: `data/<file name>` for each file, then `timestamp-salt.txt` (64 hex
//! digits and a newline).

use std::collections::HashSet;
use std::io::{Cursor, Write};

use zeroize::Zeroizing;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::{Error, asic, random};

/// The package's name inside the ASiC-S container.
pub const NAME: &str = "package.zip";

const FOLDER: &str = "data/";
const SALT_PATH: &str = "timestamp-salt.txt";
const SALT_TEXT: u64 = 65;
/// Most files one stamp can cover. Keeps the zip's own overhead small.
const MAX_FILES: usize = 256;

/// A file to stamp.
#[derive(Clone, Copy)]
pub struct InputFile<'a> {
    /// A plain file name, without folders.
    pub name: &'a str,
    pub data: &'a [u8],
}

/// A file taken out of a bundle.
pub struct File {
    /// The name as stored: no folders, but do not trust it further.
    pub name: String,
    pub data: Zeroizing<Vec<u8>>,
}

/// Packs the files with a fresh salt. `max_data` limits their total size.
pub fn write(files: &[InputFile], max_data: u64) -> Result<Zeroizing<Vec<u8>>, Error> {
    if !(1..=MAX_FILES).contains(&files.len()) {
        return Err(Error::Container("a stamp covers 1 to 256 files"));
    }
    let mut names = HashSet::new();
    let mut total = 0u64;
    for file in files {
        asic::check_name(file.name)?;
        // Names differing only in case would collide when extracted on
        // Windows or macOS.
        if !names.insert(file.name.to_lowercase()) {
            return Err(Error::Container("two files have the same name"));
        }
        total += file.data.len() as u64;
    }
    if total > max_data {
        return Err(Error::Container("the files are too large"));
    }

    let salt: String = random::generate::<32>()?
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .chain(["\n".to_owned()])
        .collect();
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    let failed = || Error::Container("cannot write the zip");

    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let entries = files
        .iter()
        .map(|file| (format!("{FOLDER}{}", file.name), file.data))
        .chain([(SALT_PATH.to_owned(), salt.as_bytes())]);
    for (path, bytes) in entries {
        zip.start_file(path, options).map_err(|_| failed())?;
        zip.write_all(bytes).map_err(|_| failed())?;
    }
    Ok(Zeroizing::new(
        zip.finish().map_err(|_| failed())?.into_inner(),
    ))
}

/// The files, in the order they were packed.
pub fn read(package: &[u8], max_data: u64) -> Result<Vec<File>, Error> {
    let mut zip = ZipArchive::new(Cursor::new(package))
        .map_err(|_| Error::Container("the package is not a valid zip"))?;
    if !(2..=MAX_FILES + 1).contains(&zip.len()) {
        return Err(Error::Container("the package must hold files and a salt"));
    }
    let salt = zip.len() - 1;
    let mut left = max_data;
    let mut files = Vec::with_capacity(salt);
    for index in 0..salt {
        let (path, data) = asic::read_entry(&mut zip, index, left)?;
        let data = Zeroizing::new(data);
        left -= data.len() as u64;
        let name = path
            .strip_prefix(FOLDER)
            .ok_or(Error::Container("unexpected entry in the package"))?;
        asic::check_name(name)?;
        files.push(File {
            name: name.to_owned(),
            data,
        });
    }
    if asic::read_entry(&mut zip, salt, SALT_TEXT)?.0 != SALT_PATH {
        return Err(Error::Container("the package has no salt"));
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one<'a>(name: &'a str, data: &'a [u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        write(&[InputFile { name, data }], 1024)
    }

    #[test]
    fn round_trip() {
        let package = one("note.txt", b"data").unwrap();
        let files = read(&package, 1024).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].name, "note.txt");
        assert_eq!(&**files[0].data, b"data");
        assert!(read(&package, 3).is_err());
    }

    #[test]
    fn keeps_several_files_in_order() {
        let input = [
            InputFile {
                name: "b.txt",
                data: b"second",
            },
            InputFile {
                name: "a.txt",
                data: b"first",
            },
        ];
        let package = write(&input, 11).unwrap();
        let files = read(&package, 11).unwrap();
        let names: Vec<_> = files.iter().map(|file| file.name.as_str()).collect();
        assert_eq!(names, ["b.txt", "a.txt"]);
        assert_eq!(&**files[1].data, b"first");
        // The limit is on the total, both ways.
        assert!(write(&input, 10).is_err());
        assert!(read(&package, 10).is_err());
    }

    #[test]
    fn refuses_no_files_too_many_and_repeated_names() {
        assert!(write(&[], 1024).is_err());
        let file = |name| InputFile { name, data: b"" };
        assert!(write(&[file("a"), file("a")], 1024).is_err());
        assert!(write(&[file("a"), file("A")], 1024).is_err());
        let names: Vec<String> = (0..=MAX_FILES).map(|n| n.to_string()).collect();
        let many: Vec<_> = names.iter().map(|name| file(name)).collect();
        assert!(write(&many, 1024).is_err());
        assert!(write(&many[..MAX_FILES], 1024).is_ok());
    }

    #[test]
    fn the_same_file_never_gives_the_same_hash() {
        let first = one("note.txt", b"data").unwrap();
        let second = one("note.txt", b"data").unwrap();
        assert_ne!(crate::sha256(&first), crate::sha256(&second));
    }

    #[test]
    fn a_file_may_be_called_like_the_salt() {
        let package = one("timestamp-salt.txt", b"mine").unwrap();
        assert_eq!(&**read(&package, 1024).unwrap()[0].data, b"mine");
    }

    #[test]
    fn refuses_bad_names_and_other_zips() {
        assert!(one("a/b", b"").is_err());
        let other = asic::write("note.txt", b"data", b"token").unwrap();
        assert!(read(&other, 1024).is_err());
    }
}
