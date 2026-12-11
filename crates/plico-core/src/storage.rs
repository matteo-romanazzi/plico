//! Saving to disk, for clients that have file paths. Writes go through a
//! temporary file beside the target, so a failure leaves no half-written file.

use std::io::Write;
use std::path::{Component, Path, PathBuf};

use tempfile::NamedTempFile;

use crate::{Error, File};

/// Fails if something is already at `path`. For checking early, before asking
/// the user for anything; [`save_new`] refuses to overwrite either way.
pub fn ensure_absent(path: &Path) -> Result<(), Error> {
    if path.exists() {
        return Err(Error::Io(format!("{} already exists", path.display())));
    }
    Ok(())
}

/// Writes a new file. Never overwrites.
pub fn save_new(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    write(path, bytes, false)
}

/// Writes a file, replacing what is there.
pub fn replace(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    write(path, bytes, true)
}

/// Writes the files into `folder`, creating it if needed, and returns their
/// paths. Never overwrites: nothing is written if any of them already exists.
pub fn extract(files: &[File], folder: &Path) -> Result<Vec<PathBuf>, Error> {
    let paths = files
        .iter()
        .map(|file| inside(folder, &file.name))
        .collect::<Result<Vec<_>, _>>()?;
    paths.iter().try_for_each(|path| ensure_absent(path))?;
    std::fs::create_dir_all(folder)
        .map_err(|e| Error::Io(format!("cannot create {}: {e}", folder.display())))?;
    for (file, path) in files.iter().zip(&paths) {
        save_new(path, &file.data)?;
    }
    Ok(paths)
}

/// The path of a stored name inside `folder`. Names come from the bundle, so
/// anything that could land elsewhere is refused.
fn inside(folder: &Path, name: &str) -> Result<PathBuf, Error> {
    let mut parts = Path::new(name).components();
    let plain = matches!(
        (parts.next(), parts.next()),
        (Some(Component::Normal(part)), None) if part == name
    );
    // On Windows a colon names a drive or a hidden stream of another file.
    if !plain || (cfg!(windows) && name.contains(':')) {
        return Err(Error::Io(format!("unsafe file name {name:?}")));
    }
    Ok(folder.join(name))
}

fn write(target: &Path, bytes: &[u8], overwrite: bool) -> Result<(), Error> {
    let failed = |e: std::io::Error| Error::Io(format!("cannot write {}: {e}", target.display()));
    let directory = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let mut temporary = NamedTempFile::new_in(directory).map_err(failed)?;
    temporary.write_all(bytes).map_err(failed)?;
    temporary.as_file().sync_all().map_err(failed)?;
    let persisted = if overwrite {
        temporary.persist(target)
    } else {
        temporary.persist_noclobber(target)
    };
    persisted.map_err(|e| failed(e.error))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str, data: &[u8]) -> File {
        File {
            name: name.into(),
            data: zeroize::Zeroizing::new(data.to_vec()),
        }
    }

    #[test]
    fn extracts_into_a_new_folder_all_or_nothing() {
        let directory = tempfile::tempdir().unwrap();
        let folder = directory.path().join("out");
        extract(&[file("a", b"1"), file("b", b"2")], &folder).unwrap();
        assert_eq!(std::fs::read(folder.join("b")).unwrap(), b"2");
        // "b" exists, so "c" is not written either.
        assert!(extract(&[file("c", b"3"), file("b", b"4")], &folder).is_err());
        assert!(!folder.join("c").exists());
    }

    #[test]
    fn refuses_names_that_leave_the_folder() {
        let directory = tempfile::tempdir().unwrap();
        for name in ["..", ".", "", "a/b", "/etc", "a/"] {
            assert!(
                extract(&[file(name, b"")], directory.path()).is_err(),
                "{name}"
            );
        }
        if cfg!(windows) {
            for name in ["C:x", "a:stream", "..\\x"] {
                assert!(
                    extract(&[file(name, b"")], directory.path()).is_err(),
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn save_new_never_overwrites() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("a");
        save_new(&path, b"first").unwrap();
        assert!(ensure_absent(&path).is_err());
        assert!(save_new(&path, b"second").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        replace(&path, b"second").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
    }
}
