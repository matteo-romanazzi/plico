//! The operations a client calls: stamp, check, verify and upgrade.

use std::io::{Read, Seek};
use std::path::Path;

use zeroize::Zeroizing;

use crate::ocsp::Revocation;
use crate::trust::Trust;
use crate::{Error, bundle, net, package, timestamp, verify as signature};

/// How to stamp.
pub struct StampConfig {
    /// Address of an RFC 3161 timestamp authority.
    pub tsa_url: String,
    pub trust: Trust,
    /// Whether to ask the OCSP responder about the signer certificate.
    pub ocsp: bool,
}

/// A finished stamp. `Display` gives the standard summary.
pub struct Stamped {
    /// The bundle, ready to be saved.
    pub bundle: Vec<u8>,
    /// The time the authority claims.
    pub time: String,
    /// The signer certificate's subject. It comes from a certificate, so escape
    /// it before showing it.
    pub signer: String,
    pub revocation: StampRevocation,
}

/// What happened about revocation evidence while stamping.
pub enum StampRevocation {
    Stored(Revocation),
    /// Not asked for.
    Skipped,
    /// The certificate names no responder.
    NoResponder,
    /// The stamp is valid, but no answer could be stored.
    Failed(Error),
}

/// An opened and checked bundle. `Display` gives the standard summary.
///
/// The file is handed over even when the authority cannot be trusted: check
/// [`Checked::problem`].
pub struct Checked {
    /// The file's name, as stored. Do not trust it as a path.
    pub name: String,
    pub data: Zeroizing<Vec<u8>>,
    /// The hash the token covers: that of the file packed with its salt.
    pub sha256: [u8; 32],
    /// The time the authority claims.
    pub time: String,
    /// The signer's subject if the signature and chain check out.
    pub signature: Result<String, Error>,
    /// The check of the stored OCSP answer. `None` if there is none, or if the
    /// signature failed.
    pub revocation: Option<Result<Revocation, Error>>,
}

impl Checked {
    /// Why the bundle must not be trusted, or `None` if everything checks out.
    pub fn problem(&self) -> Option<String> {
        problem(&self.signature, &self.revocation)
    }
}

fn problem(
    signature: &Result<String, Error>,
    revocation: &Option<Result<Revocation, Error>>,
) -> Option<String> {
    match (signature, revocation) {
        (Err(error), _) => Some(error.to_string()),
        (Ok(_), Some(Err(_))) => Some("the stored revocation answer did not check out".into()),
        _ => None,
    }
}

/// What is visible on the outside of a bundle, checked without the password.
/// `Display` gives the standard summary.
///
/// It does **not** show that the sealed file is the one that was stamped: only
/// [`verify`] can, with the password.
pub struct Postmark {
    /// The hash the token covers.
    pub sha256: [u8; 32],
    /// The time the authority claims.
    pub time: String,
    /// The signer's subject if the signature and chain check out.
    pub signature: Result<String, Error>,
    /// The check of the stored OCSP answer. `None` if there is none, or if the
    /// signature failed.
    pub revocation: Option<Result<Revocation, Error>>,
}

impl Postmark {
    /// Why the postmark must not be trusted, or `None` if it checks out.
    pub fn problem(&self) -> Option<String> {
        problem(&self.signature, &self.revocation)
    }
}

/// The outcome of [`upgrade`]. `Display` gives the standard summary.
pub enum Upgrade {
    /// A newer answer was found; save `bundle` over the old one.
    Updated {
        signer: String,
        bundle: Vec<u8>,
        revocation: Revocation,
    },
    /// The responder has nothing newer than what is stored.
    Unchanged {
        signer: String,
        revocation: Revocation,
    },
}

/// The name a bundle gets when the user does not choose one.
pub fn default_bundle_name(file_name: &str) -> String {
    format!("{file_name}.plico")
}

/// Timestamps `data` and seals it as a bundle. The authority is sent the hash
/// of the file packed with a random salt, not of the file itself. Nothing is
/// returned for a token that does not check out, or for a revoked certificate.
pub fn stamp(
    name: &str,
    data: &[u8],
    password: &str,
    config: &StampConfig,
) -> Result<Stamped, Error> {
    let roots = config.trust.roots()?;
    let packed = package::write(name, data)?;
    let token = net::request_token(&config.tsa_url, crate::sha256(&packed))?;
    let verified =
        signature::verify(token.der(), &roots).map_err(|e| Error::Refused(Box::new(e)))?;

    // A revoked certificate stops the stamp. Any other trouble with revocation
    // is reported and the stamp goes ahead: it stays valid, and `upgrade` can
    // add the answer later.
    let mut answer = None;
    let revocation = if !config.ocsp {
        StampRevocation::Skipped
    } else {
        match net::fetch_revocation(&verified) {
            Ok(Some((bytes, revocation))) => {
                answer = Some(bytes);
                StampRevocation::Stored(revocation)
            }
            Ok(None) => StampRevocation::NoResponder,
            Err(Error::Revoked) => return Err(Error::Revoked),
            Err(error) => StampRevocation::Failed(error),
        }
    };

    let bundle = crate::seal(package::NAME, &packed, &token, answer.as_deref(), password)?;
    Ok(Stamped {
        bundle,
        time: token.gen_time()?,
        signer: verified.signer,
        revocation,
    })
}

/// Fails if a note has nothing but whitespace.
pub fn check_note(text: &[u8]) -> Result<(), Error> {
    if text.iter().all(u8::is_ascii_whitespace) {
        return Err(Error::EmptyNote);
    }
    Ok(())
}

/// Stamps a note the user typed. The file inside is named after the bundle.
pub fn stamp_note(
    bundle_name: &str,
    text: &[u8],
    password: &str,
    config: &StampConfig,
) -> Result<Stamped, Error> {
    check_note(text)?;
    stamp(&note_name(bundle_name)?, text, password, config)
}

/// `idea.plico` holds `idea.txt`; `idea.md.plico` holds `idea.md`.
fn note_name(bundle_name: &str) -> Result<String, Error> {
    let stem = Path::new(bundle_name)
        .file_stem()
        .and_then(|stem| stem.to_str())
        .filter(|stem| !stem.is_empty())
        .ok_or(Error::Container("the bundle has no usable name"))?;
    Ok(if stem.contains('.') {
        stem.to_owned()
    } else {
        format!("{stem}.txt")
    })
}

/// Checks the token and the stored OCSP answer on the outside of a bundle.
/// Needs no password, works offline and never reads the sealed part, so it is
/// as quick for a large file as for a small one.
pub fn check<R: Read + Seek>(bundle: R, trust: &Trust) -> Result<Postmark, Error> {
    let roots = trust.roots()?;
    let clear = bundle::read_clear(bundle)?;
    let (time, sha256) = timestamp::claims(&clear.token)?;
    let (signature, revocation) = judge(&clear.token, clear.ocsp.as_deref(), &roots);
    Ok(Postmark {
        sha256,
        time,
        signature,
        revocation,
    })
}

type Judgement = (Result<String, Error>, Option<Result<Revocation, Error>>);

/// Checks a token's signature and, if that holds, the OCSP answer.
fn judge(token: &[u8], ocsp: Option<&[u8]>, roots: &[Vec<u8>]) -> Judgement {
    match signature::verify(token, roots) {
        Ok(verified) => {
            let revocation = ocsp.map(|answer| verified.check_revocation(answer));
            (Ok(verified.signer), revocation)
        }
        Err(error) => (Err(error), None),
    }
}

/// Opens a bundle and checks everything in it. Works offline.
pub fn verify(bundle: &[u8], password: &str, trust: &Trust) -> Result<Checked, Error> {
    let roots = trust.roots()?;
    let opened = crate::open(bundle, password)?;
    if opened.name != package::NAME {
        return Err(Error::Container("expected a salted package"));
    }
    let (name, data) = package::read(&opened.data, crate::MAX_DATA)?;
    let time = opened.token.gen_time()?;
    let (signature, revocation) = judge(opened.token.der(), opened.ocsp.as_deref(), &roots);
    Ok(Checked {
        sha256: *opened.token.hash(),
        name,
        data,
        time,
        signature,
        revocation,
    })
}

/// Asks the responder about the signer certificate again and keeps the newer
/// answer. Needs no password.
pub fn upgrade(bundle: &[u8], trust: &Trust) -> Result<Upgrade, Error> {
    let roots = trust.roots()?;
    let evidence = crate::bundled_evidence(bundle)?;
    let verified = signature::verify(&evidence.token, &roots)?;

    let Some((answer, fresh)) = net::fetch_revocation(&verified)? else {
        return Err(Error::NoResponder);
    };
    if let Some(old) = &evidence.ocsp {
        let old = verified.check_revocation(old)?;
        if fresh.this_update <= old.this_update {
            return Ok(Upgrade::Unchanged {
                signer: verified.signer,
                revocation: old,
            });
        }
    }

    Ok(Upgrade::Updated {
        bundle: crate::replace_ocsp(bundle, &answer)?,
        signer: verified.signer,
        revocation: fresh,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_a_note_after_its_bundle() {
        assert_eq!(note_name("idea.plico").unwrap(), "idea.txt");
        assert_eq!(note_name("idea.md.plico").unwrap(), "idea.md");
        assert!(note_name("").is_err());
    }

    /// Counts the bytes read through it.
    struct Counting<'a>(std::io::Cursor<&'a [u8]>, &'a mut usize);

    impl Read for Counting<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let read = self.0.read(buffer)?;
            *self.1 += read;
            Ok(read)
        }
    }

    impl Seek for Counting<'_> {
        fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> {
            self.0.seek(to)
        }
    }

    #[test]
    fn checks_a_postmark_without_reading_the_sealed_part() {
        use crate::timestamp::tests::{NOTE_REPLY, recorded_request};
        let token = recorded_request().accept(NOTE_REPLY).unwrap();
        let sealed = vec![0u8; 8 << 20];
        let bytes = bundle::write(token.der(), None, &sealed).unwrap();
        let trust = Trust::Roots(include_bytes!("fixtures/ca.der").to_vec());

        let mut count = 0;
        let reader = Counting(std::io::Cursor::new(&bytes[..]), &mut count);
        let postmark = check(reader, &trust).unwrap();

        assert_eq!(postmark.problem(), None);
        assert_eq!(&postmark.sha256, token.hash());
        assert_eq!(postmark.time, token.gen_time().unwrap());
        assert!(count < 1 << 20, "read {count} bytes");
    }

    #[test]
    fn refuses_an_empty_note() {
        assert!(matches!(check_note(b" \r\n\t"), Err(Error::EmptyNote)));
        assert!(check_note(b"x").is_ok());
    }
}
