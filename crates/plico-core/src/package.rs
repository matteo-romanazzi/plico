//! The data object that gets timestamped: a zip holding the file and a random
//! timestamp salt, which hides the file in what the authority is sent.
//!
//! The authority, and anyone holding the bundle, sees the SHA-256 of this zip.
//! Because of the salt they cannot use it to confirm a guess about the file.
//! The salt has to be inside the stamped bytes: ASiC-S timestamps only the data
//! object, not anything in `META-INF/`.
//!
//! Layout: `data/<file name>`, then `timestamp-salt.txt` (64 hex digits and a
//! newline).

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

/// Packs `data` with a fresh salt.
pub fn write(name: &str, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    asic::check_name(name)?;
    let salt: String = random::generate::<32>()?
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .chain(["\n".to_owned()])
        .collect();
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    let failed = || Error::Container("cannot write the zip");

    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let path = format!("{FOLDER}{name}");
    for (path, bytes) in [(path.as_str(), data), (SALT_PATH, salt.as_bytes())] {
        zip.start_file(path, options).map_err(|_| failed())?;
        zip.write_all(bytes).map_err(|_| failed())?;
    }
    Ok(Zeroizing::new(
        zip.finish().map_err(|_| failed())?.into_inner(),
    ))
}

/// The file's name and bytes.
pub fn read(package: &[u8], max_data: u64) -> Result<(String, Zeroizing<Vec<u8>>), Error> {
    let mut zip = ZipArchive::new(Cursor::new(package))
        .map_err(|_| Error::Container("the package is not a valid zip"))?;
    if zip.len() != 2 {
        return Err(Error::Container("the package must hold a file and a salt"));
    }
    let (path, data) = asic::read_entry(&mut zip, 0, max_data)?;
    let data = Zeroizing::new(data);
    let name = path
        .strip_prefix(FOLDER)
        .ok_or(Error::Container("the package has no file"))?;
    asic::check_name(name)?;
    if asic::read_entry(&mut zip, 1, SALT_TEXT)?.0 != SALT_PATH {
        return Err(Error::Container("the package has no salt"));
    }
    Ok((name.to_owned(), data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let package = write("note.txt", b"data").unwrap();
        let (name, data) = read(&package, 1024).unwrap();
        assert_eq!(name, "note.txt");
        assert_eq!(&**data, b"data");
        assert!(read(&package, 3).is_err());
    }

    #[test]
    fn the_same_file_never_gives_the_same_hash() {
        let first = write("note.txt", b"data").unwrap();
        let second = write("note.txt", b"data").unwrap();
        assert_ne!(crate::sha256(&first), crate::sha256(&second));
    }

    #[test]
    fn a_file_may_be_called_like_the_salt() {
        let package = write("timestamp-salt.txt", b"mine").unwrap();
        assert_eq!(&**read(&package, 1024).unwrap().1, b"mine");
    }

    #[test]
    fn refuses_bad_names_and_other_zips() {
        assert!(write("a/b", b"").is_err());
        let other = asic::write("note.txt", b"data", b"token").unwrap();
        assert!(read(&other, 1024).is_err());
    }
}
