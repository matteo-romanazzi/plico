//! Saving to disk, for clients that have file paths. Writes go through a
//! temporary file beside the target, so a failure leaves no half-written file.

use std::io::Write;
use std::path::Path;

use tempfile::NamedTempFile;

use crate::Error;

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
