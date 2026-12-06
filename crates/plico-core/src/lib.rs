//! Plico: timestamps a file with RFC 3161, packs it as an ASiC-S container
//! and encrypts it with age. Every artifact is an existing standard format.
//!
//! The functions here do no network or file I/O. Send
//! [`TimestampRequest::to_der`] to an authority and hand the reply to
//! [`TimestampRequest::accept`].
//!
//! **The authority's signature and certificates are not verified.**

mod asic;
mod error;
mod random;
mod seal;
mod sha256;
mod timestamp;

pub use error::Error;
pub use timestamp::{TimestampRequest, TimestampToken};

/// Largest data object `open` accepts.
const MAX_DATA: u64 = 1 << 30;

/// SHA-256 of the file's exact bytes, which is what the authority stamps.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    sha256::hash_bytes(bytes)
}

/// An opened container.
pub struct Opened {
    /// The data object's name, as stored. Do not trust it as a path.
    pub name: String,
    pub data: zeroize::Zeroizing<Vec<u8>>,
    /// The token, checked to cover `data`, with its signature unverified.
    pub token: TimestampToken,
}

/// Packs `data` and its token as an ASiC-S container and encrypts it.
pub fn seal(
    name: &str,
    data: &[u8],
    token: &TimestampToken,
    password: &str,
) -> Result<Vec<u8>, Error> {
    if sha256::hash_bytes(data) != *token.hash() {
        return Err(Error::Timestamp("token covers a different file"));
    }
    let container = zeroize::Zeroizing::new(asic::write(name, data, token.der())?);
    seal::encrypt(&container, password)
}

/// Decrypts a container and checks that its token covers its data.
pub fn open(sealed: &[u8], password: &str) -> Result<Opened, Error> {
    let container = seal::decrypt(sealed, password)?;
    let contents = asic::read(&container, MAX_DATA)?;
    let hash = sha256::hash_bytes(&contents.data);
    Ok(Opened {
        name: contents.name,
        data: zeroize::Zeroizing::new(contents.data),
        token: TimestampToken::from_der(&contents.token, hash)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::timestamp::tests::{NOTE, NOTE_REPLY, recorded_request};

    #[test]
    fn seal_and_open_round_trip() {
        let token = recorded_request().accept(NOTE_REPLY).unwrap();
        let sealed = seal("note.txt", NOTE, &token, "pw").unwrap();
        let opened = open(&sealed, "pw").unwrap();

        assert_eq!(opened.name, "note.txt");
        assert_eq!(&**opened.data, NOTE);
        assert_eq!(opened.token.der(), token.der());
        assert!(matches!(open(&sealed, "no"), Err(Error::Decrypt)));
    }

    #[test]
    fn refuses_a_token_for_other_data() {
        let token = recorded_request().accept(NOTE_REPLY).unwrap();
        assert!(seal("note.txt", b"changed", &token, "pw").is_err());
    }
}
