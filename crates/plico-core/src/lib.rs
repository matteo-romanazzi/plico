//! Plico: timestamps a file with RFC 3161, packs it as an ASiC-S container,
//! encrypts it with age and bundles it with a plaintext copy of the token. Every part is an existing
//! standard format.
//!
//! The functions here do no network or file I/O. Send
//! [`TimestampRequest::to_der`] to an authority and hand the reply to
//! [`TimestampRequest::accept`].
//!
//! [`verify`] checks the authority's signature and certificate chain.
//! [`Verified::check_revocation`] checks an OCSP answer for the signer
//! certificate; it may predate the stamp, see [`Revocation::covers_stamp`].

mod asic;
mod bundle;
mod error;
mod ocsp;
mod random;
mod seal;
mod sha256;
mod timestamp;
mod verify;

pub use error::Error;
pub use ocsp::{OcspQuery, Revocation};
pub use timestamp::{TimestampRequest, TimestampToken};
pub use verify::{Verified, verify};

/// Largest data object `open` accepts.
const MAX_DATA: u64 = 1 << 30;
/// Largest sealed container `open` accepts: the data plus encryption and zip overhead.
const MAX_SEALED: u64 = MAX_DATA + (1 << 20);

/// SHA-256 of the file's exact bytes, which is what the authority stamps.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    sha256::hash_bytes(bytes)
}

/// An opened container.
pub struct Opened {
    /// The data object's name, as stored. Do not trust it as a path.
    pub name: String,
    pub data: zeroize::Zeroizing<Vec<u8>>,
    /// The token, checked to cover `data`, with its signature not yet checked: call [`verify`].
    pub token: TimestampToken,
    /// The stored OCSP response for the signer certificate, if any. Not checked
    /// here: see [`Verified::check_revocation`].
    pub ocsp: Option<Vec<u8>>,
}

/// Packs `data` and its token as an ASiC-S container, encrypts it, and bundles
/// it with a plaintext copy of the token. Anyone holding the bundle can read
/// the token, and so the file's SHA-256, without the password.
pub fn seal(
    name: &str,
    data: &[u8],
    token: &TimestampToken,
    ocsp: Option<&[u8]>,
    password: &str,
) -> Result<Vec<u8>, Error> {
    if sha256::hash_bytes(data) != *token.hash() {
        return Err(Error::Timestamp("token covers a different file"));
    }
    let container = zeroize::Zeroizing::new(asic::write(name, data, token.der())?);
    let sealed = seal::encrypt(&container, password)?;
    bundle::write(token.der(), ocsp, &sealed)
}

/// What a bundle holds in the clear, readable without the password.
pub struct BundleEvidence {
    /// The token. Its hash is not compared with any file here, and its
    /// signature is unchecked: call [`verify`].
    pub token: Vec<u8>,
    pub ocsp: Option<Vec<u8>>,
}

pub fn bundled_evidence(bundle: &[u8]) -> Result<BundleEvidence, Error> {
    let parts = bundle::read(bundle, MAX_SEALED)?;
    Ok(BundleEvidence {
        token: parts.token,
        ocsp: parts.ocsp,
    })
}

/// A copy of the bundle with its OCSP response replaced. The encrypted part is
/// not touched, so no password is needed.
pub fn replace_ocsp(bundle: &[u8], ocsp: &[u8]) -> Result<Vec<u8>, Error> {
    let parts = bundle::read(bundle, MAX_SEALED)?;
    bundle::write(&parts.token, Some(ocsp), &parts.sealed)
}

/// Decrypts a bundle and checks that its token covers its data and equals the
/// plaintext copy.
pub fn open(bundle: &[u8], password: &str) -> Result<Opened, Error> {
    let parts = bundle::read(bundle, MAX_SEALED)?;
    let container = seal::decrypt(&parts.sealed, password)?;
    let contents = asic::read(&container, MAX_DATA)?;
    if contents.token != parts.token {
        return Err(Error::Container(
            "the plaintext token differs from the sealed one",
        ));
    }
    let hash = sha256::hash_bytes(&contents.data);
    Ok(Opened {
        name: contents.name,
        data: zeroize::Zeroizing::new(contents.data),
        token: TimestampToken::from_der(&contents.token, hash)?,
        ocsp: parts.ocsp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::timestamp::tests::{NOTE, NOTE_REPLY, recorded_request};

    #[test]
    fn seal_and_open_round_trip() {
        let token = recorded_request().accept(NOTE_REPLY).unwrap();
        let sealed = seal("note.txt", NOTE, &token, Some(b"ocsp"), "pw").unwrap();
        let opened = open(&sealed, "pw").unwrap();

        assert_eq!(opened.name, "note.txt");
        assert_eq!(&**opened.data, NOTE);
        assert_eq!(opened.token.der(), token.der());
        assert!(matches!(open(&sealed, "no"), Err(Error::Decrypt)));
        let evidence = bundled_evidence(&sealed).unwrap();
        assert_eq!(evidence.token, token.der());
        assert_eq!(evidence.ocsp.as_deref(), Some(&b"ocsp"[..]));
        assert_eq!(opened.ocsp.as_deref(), Some(&b"ocsp"[..]));

        let replaced = replace_ocsp(&sealed, b"newer").unwrap();
        assert_eq!(
            bundled_evidence(&replaced).unwrap().ocsp.as_deref(),
            Some(&b"newer"[..])
        );
        assert_eq!(&**open(&replaced, "pw").unwrap().data, NOTE);
    }

    #[test]
    fn rejects_a_swapped_plaintext_token() {
        let token = recorded_request().accept(NOTE_REPLY).unwrap();
        let container = asic::write("note.txt", NOTE, token.der()).unwrap();
        let sealed = seal::encrypt(&container, "pw").unwrap();
        let bundle = bundle::write(b"other token", None, &sealed).unwrap();
        assert!(matches!(open(&bundle, "pw"), Err(Error::Container(_))));
    }

    #[test]
    fn refuses_a_token_for_other_data() {
        let token = recorded_request().accept(NOTE_REPLY).unwrap();
        assert!(seal("note.txt", b"changed", &token, None, "pw").is_err());
    }
}
