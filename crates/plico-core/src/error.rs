use std::fmt;

/// Everything that can go wrong, without leaking secrets.
#[derive(Debug)]
pub enum Error {
    /// The system random generator failed.
    Random,
    /// The timestamp request, reply or token is unusable.
    Timestamp(&'static str),
    /// The authority's signature or certificate chain does not check out.
    Signature(&'static str),
    /// An issuer says a certificate in the chain is revoked.
    Revoked,
    /// The revocation answer is missing, invalid or says the certificate is bad.
    Revocation(&'static str),
    /// The ASiC-S container is malformed or unsupported.
    Container(&'static str),
    /// A new bundle must not be sealed with an empty password.
    EmptyPassword,
    /// Encryption failed.
    Encrypt,
    /// The password is wrong or the file is not a valid age file.
    Decrypt,
    /// The file asks for more password-hashing work than is accepted.
    ExcessiveWork,
    /// A request to the authority or responder failed.
    Network(String),
    /// A file could not be written.
    Io(String),
    /// The trusted roots cannot be loaded.
    Trust(&'static str),
    /// The authority replied with a token that does not check out.
    Refused(Box<Error>),
    /// No certificate in the chain names an OCSP responder.
    NoResponder,
    /// A note with nothing in it.
    EmptyNote,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Random => f.write_str("the system random generator failed"),
            Error::Timestamp(why) => write!(f, "timestamp: {why}"),
            Error::Signature(why) => write!(f, "signature: {why}"),
            Error::Revoked => f.write_str("a certificate in the chain is REVOKED"),
            Error::Revocation(why) => write!(f, "revocation: {why}"),
            Error::Container(why) => write!(f, "container: {why}"),
            Error::EmptyPassword => f.write_str("the password is empty"),
            Error::Encrypt => f.write_str("encryption failed"),
            Error::Decrypt => f.write_str("wrong password, or not an age file"),
            Error::ExcessiveWork => {
                f.write_str("this file needs more password-hashing work than is allowed")
            }
            Error::Network(why) | Error::Io(why) => f.write_str(why),
            Error::Trust(why) => write!(f, "trust: {why}"),
            Error::Refused(why) => write!(f, "the authority's reply was refused: {why}"),
            Error::NoResponder => {
                f.write_str("no certificate in the chain names an OCSP responder")
            }
            Error::EmptyNote => f.write_str("nothing was written, so nothing was stamped"),
        }
    }
}

impl std::error::Error for Error {}

/// The reason inside a signature or revocation error, for tests.
#[cfg(test)]
pub(crate) fn why<T: fmt::Debug>(result: Result<T, Error>) -> &'static str {
    match result {
        Err(Error::Signature(why) | Error::Revocation(why)) => why,
        other => panic!("expected a signature or revocation error, got {other:?}"),
    }
}
