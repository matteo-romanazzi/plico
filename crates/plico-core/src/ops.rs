//! The operations a client calls: stamp, check, verify and upgrade.

use std::io::{Read, Seek};
use std::path::Path;

use crate::ocsp::Revocation;
use crate::package::{File, InputFile};
use crate::trust::Trust;
use crate::verify::Link;
use crate::{Error, bundle, net, package, timestamp, verify as signature};

/// How to stamp.
pub struct StampConfig {
    /// Address of an RFC 3161 timestamp authority.
    pub tsa_url: String,
    pub trust: Trust,
    /// Whether to ask the OCSP responders about the certificate chain.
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
    /// Every certificate below the root, signer first.
    pub certificates: Vec<Certificate<StampRevocation>>,
}

/// One certificate of the chain, with what is known about its revocation.
pub struct Certificate<R> {
    /// The certificate's subject. Escape it before showing it.
    pub subject: String,
    pub revocation: R,
}

/// The check of a certificate's stored OCSP answer, or `None` if there is none.
pub type StoredRevocation = Option<Result<Revocation, Error>>;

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
/// The files are handed over even when the authority cannot be trusted: check
/// [`Checked::problem`].
pub struct Checked {
    /// The stamped files, in the order they were given.
    pub files: Vec<File>,
    /// The hash the token covers: that of the files packed with their salt.
    pub sha256: [u8; 32],
    /// The time the authority claims.
    pub time: String,
    /// The signer's subject if the signature and chain check out.
    pub signature: Result<String, Error>,
    /// Every certificate below the root, signer first, with its stored
    /// revocation evidence. Empty if the signature failed.
    pub certificates: Vec<Certificate<StoredRevocation>>,
}

impl Checked {
    /// Why the bundle must not be trusted, or `None` if everything checks out.
    pub fn problem(&self) -> Option<String> {
        problem(&self.signature, &self.certificates)
    }
}

fn problem(
    signature: &Result<String, Error>,
    certificates: &[Certificate<StoredRevocation>],
) -> Option<String> {
    if let Err(error) = signature {
        return Some(error.to_string());
    }
    certificates
        .iter()
        .any(|certificate| matches!(certificate.revocation, Some(Err(_))))
        .then(|| "a stored revocation answer did not check out".into())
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
    /// Every certificate below the root, signer first, with its stored
    /// revocation evidence. Empty if the signature failed.
    pub certificates: Vec<Certificate<StoredRevocation>>,
}

impl Postmark {
    /// Why the postmark must not be trusted, or `None` if it checks out.
    pub fn problem(&self) -> Option<String> {
        problem(&self.signature, &self.certificates)
    }
}

/// The outcome of [`upgrade`]. `Display` gives the standard summary.
pub enum Upgrade {
    /// At least one newer answer was found; save `bundle` over the old one.
    Updated {
        signer: String,
        bundle: Vec<u8>,
        certificates: Vec<Certificate<UpgradeRevocation>>,
    },
    /// The responders have nothing newer than what is stored.
    Unchanged {
        signer: String,
        certificates: Vec<Certificate<UpgradeRevocation>>,
    },
}

/// What [`upgrade`] did about one certificate.
pub enum UpgradeRevocation {
    /// A newer answer, now stored.
    Updated(Revocation),
    /// The responder has nothing newer than the stored answer.
    Unchanged(Revocation),
    /// The certificate names no responder.
    NoResponder { stored: Option<Revocation> },
    /// No answer could be fetched; anything stored is kept.
    Failed {
        error: Error,
        stored: Option<Revocation>,
    },
}

/// The name a bundle gets when the user does not choose one.
pub fn default_bundle_name(file_name: &str) -> String {
    format!("{file_name}.plico")
}

/// Timestamps the files together, with one token, and seals them as a bundle.
/// The authority is sent the hash of the files packed with a random salt, not
/// of the files themselves. Nothing is returned for a token that does not check
/// out, or if any certificate in its chain is revoked.
pub fn stamp(files: &[InputFile], password: &str, config: &StampConfig) -> Result<Stamped, Error> {
    let roots = config.trust.roots()?;
    let packed = package::write(files, crate::MAX_DATA)?;
    let token = net::request_token(&config.tsa_url, crate::sha256(&packed))?;
    let verified =
        signature::verify(token.der(), &roots).map_err(|e| Error::Refused(Box::new(e)))?;

    // A revoked certificate anywhere in the chain stops the stamp. Any other
    // trouble with revocation is reported and the stamp goes ahead: it stays
    // valid, and `upgrade` can add the answer later.
    let mut answers = Vec::new();
    let mut certificates = Vec::new();
    for link in &verified.links {
        let revocation = if !config.ocsp {
            StampRevocation::Skipped
        } else {
            match net::fetch_revocation(link) {
                Ok(Some((bytes, revocation))) => {
                    answers.push(bytes);
                    StampRevocation::Stored(revocation)
                }
                Ok(None) => StampRevocation::NoResponder,
                Err(Error::Revoked) => return Err(Error::Revoked),
                Err(error) => StampRevocation::Failed(error),
            }
        };
        certificates.push(Certificate {
            subject: link.subject.clone(),
            revocation,
        });
    }

    let bundle = crate::seal(package::NAME, &packed, &token, &answers, password)?;
    Ok(Stamped {
        bundle,
        time: token.gen_time()?,
        signer: verified.signer,
        certificates,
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
    let name = note_name(bundle_name)?;
    let note = InputFile {
        name: &name,
        data: text,
    };
    stamp(&[note], password, config)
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

/// Checks the token and the stored OCSP answers on the outside of a bundle.
/// Needs no password, works offline and never reads the sealed part, so it is
/// as quick for a large file as for a small one.
pub fn check<R: Read + Seek>(bundle: R, trust: &Trust) -> Result<Postmark, Error> {
    let roots = trust.roots()?;
    let clear = bundle::read_clear(bundle)?;
    let (time, sha256) = timestamp::claims(&clear.token)?;
    let (signature, certificates) = judge(&clear.token, &clear.ocsp, &roots);
    Ok(Postmark {
        sha256,
        time,
        signature,
        certificates,
    })
}

type Judgement = (Result<String, Error>, Vec<Certificate<StoredRevocation>>);

/// Checks a token's signature and, if that holds, the stored OCSP answers.
fn judge(token: &[u8], answers: &[Vec<u8>], roots: &[Vec<u8>]) -> Judgement {
    match signature::verify(token, roots) {
        Ok(verified) => {
            let certificates = verified
                .links
                .iter()
                .map(|link| Certificate {
                    subject: link.subject.clone(),
                    // An answer about a certificate that is not in this path is
                    // ignored: other trusted roots can give another path.
                    revocation: answers
                        .iter()
                        .find(|answer| link.is_named_by(answer))
                        .map(|answer| link.check_revocation(answer)),
                })
                .collect();
            (Ok(verified.signer), certificates)
        }
        Err(error) => (Err(error), Vec::new()),
    }
}

/// Opens a bundle and checks everything in it. Works offline.
pub fn verify(bundle: &[u8], password: &str, trust: &Trust) -> Result<Checked, Error> {
    let roots = trust.roots()?;
    let opened = crate::open(bundle, password)?;
    if opened.name != package::NAME {
        return Err(Error::Container("expected a salted package"));
    }
    let files = package::read(&opened.data, crate::MAX_DATA)?;
    let time = opened.token.gen_time()?;
    let (signature, certificates) = judge(opened.token.der(), &opened.ocsp, &roots);
    Ok(Checked {
        sha256: *opened.token.hash(),
        files,
        time,
        signature,
        certificates,
    })
}

/// Asks the responders about every certificate again and keeps the newer
/// answers. Needs no password. Fails if any certificate is revoked, or if not a
/// single answer could be fetched.
pub fn upgrade(bundle: &[u8], trust: &Trust) -> Result<Upgrade, Error> {
    let roots = trust.roots()?;
    let evidence = crate::bundled_evidence(bundle)?;
    let verified = signature::verify(&evidence.token, &roots)?;
    let refreshed = refresh(&verified.links, evidence.ocsp, net::fetch_revocation)?;
    let signer = verified.signer;
    let certificates = refreshed.certificates;
    Ok(match refreshed.answers {
        Some(answers) => Upgrade::Updated {
            bundle: crate::replace_ocsp(bundle, &answers)?,
            signer,
            certificates,
        },
        None => Upgrade::Unchanged {
            signer,
            certificates,
        },
    })
}

struct Refreshed {
    certificates: Vec<Certificate<UpgradeRevocation>>,
    /// The answers to store, if any of them is new.
    answers: Option<Vec<Vec<u8>>>,
}

type Fetched = Result<Option<(Vec<u8>, Revocation)>, Error>;

/// Fetches an answer for each link and keeps whichever is newer, that one or
/// the stored one.
fn refresh(
    links: &[Link],
    mut stored: Vec<Vec<u8>>,
    fetch: impl Fn(&Link) -> Fetched,
) -> Result<Refreshed, Error> {
    let mut answers = Vec::new();
    let mut certificates = Vec::new();
    let mut changed = false;
    for link in links {
        let old_bytes = stored
            .iter()
            .position(|answer| link.is_named_by(answer))
            .map(|index| stored.remove(index));
        let old = old_bytes
            .as_deref()
            .map(|answer| link.check_revocation(answer))
            .transpose()?;

        let (keep, revocation) = match fetch(link) {
            Ok(Some((bytes, fresh))) => match old {
                Some(old) if fresh.this_update <= old.this_update => {
                    (old_bytes, UpgradeRevocation::Unchanged(old))
                }
                _ => {
                    changed = true;
                    (Some(bytes), UpgradeRevocation::Updated(fresh))
                }
            },
            Ok(None) => (old_bytes, UpgradeRevocation::NoResponder { stored: old }),
            Err(Error::Revoked) => return Err(Error::Revoked),
            Err(error) => (old_bytes, UpgradeRevocation::Failed { error, stored: old }),
        };
        answers.extend(keep);
        certificates.push(Certificate {
            subject: link.subject.clone(),
            revocation,
        });
    }

    let answered = certificates.iter().any(|certificate| {
        matches!(
            certificate.revocation,
            UpgradeRevocation::Updated(_) | UpgradeRevocation::Unchanged(_)
        )
    });
    if !answered {
        let failure =
            certificates
                .into_iter()
                .find_map(|certificate| match certificate.revocation {
                    UpgradeRevocation::Failed { error, .. } => Some(error),
                    _ => None,
                });
        return Err(failure.unwrap_or(Error::NoResponder));
    }

    // Answers for another path are kept, as far as there is room.
    answers.extend(stored);
    answers.truncate(bundle::MAX_ANSWERS);
    Ok(Refreshed {
        certificates,
        answers: changed.then_some(answers),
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
        let bytes = bundle::write(token.der(), &[], &sealed).unwrap();
        let trust = Trust::Roots(include_bytes!("fixtures/ca.der").to_vec());

        let mut count = 0;
        let reader = Counting(std::io::Cursor::new(&bytes[..]), &mut count);
        let postmark = check(reader, &trust).unwrap();

        assert_eq!(postmark.problem(), None);
        assert_eq!(&postmark.sha256, token.hash());
        assert_eq!(postmark.time, token.gen_time().unwrap());
        assert!(count < 1 << 20, "read {count} bytes");
    }

    const ANSWER: &[u8] = include_bytes!("fixtures/digicert.ocsp");
    const INTERMEDIATE_ANSWER: &[u8] = include_bytes!("fixtures/digicert-intermediate.ocsp");

    /// The signer and the intermediate of the DigiCert token.
    fn links() -> Vec<Link> {
        let root = include_bytes!("fixtures/digicert-root.der").to_vec();
        signature::verify(include_bytes!("fixtures/digicert.tst"), &[root])
            .unwrap()
            .links
    }

    /// Plays the responders, answering from the fixtures.
    fn respond(link: &Link) -> Fetched {
        let answer = [ANSWER, INTERMEDIATE_ANSWER]
            .into_iter()
            .find(|answer| link.is_named_by(answer))
            .unwrap();
        Ok(Some((answer.to_vec(), link.check_revocation(answer)?)))
    }

    #[test]
    fn upgrading_collects_an_answer_for_every_certificate() {
        let refreshed = refresh(&links(), Vec::new(), respond).unwrap();
        assert_eq!(
            refreshed.answers.unwrap(),
            [ANSWER.to_vec(), INTERMEDIATE_ANSWER.to_vec()]
        );
    }

    #[test]
    fn upgrading_changes_nothing_without_newer_answers() {
        // Stored in the other order: answers are paired by what they name.
        let stored = vec![INTERMEDIATE_ANSWER.to_vec(), ANSWER.to_vec()];
        let refreshed = refresh(&links(), stored, respond).unwrap();
        assert!(refreshed.answers.is_none());
        assert!(
            refreshed
                .certificates
                .iter()
                .all(|c| matches!(c.revocation, UpgradeRevocation::Unchanged(_)))
        );
    }

    #[test]
    fn one_unreachable_responder_does_not_stop_the_others() {
        let links = links();
        let refreshed = refresh(&links, Vec::new(), |link| {
            if link.subject == links[0].subject {
                Err(Error::Network("down".into()))
            } else {
                respond(link)
            }
        })
        .unwrap();
        assert_eq!(refreshed.answers.unwrap(), [INTERMEDIATE_ANSWER.to_vec()]);
        assert!(matches!(
            refreshed.certificates[0].revocation,
            UpgradeRevocation::Failed { .. }
        ));
    }

    #[test]
    fn upgrading_fails_if_nothing_answers_or_anything_is_revoked() {
        let links = links();
        let down = refresh(&links, Vec::new(), |_| Err(Error::Network("down".into())));
        assert!(matches!(down, Err(Error::Network(_))));
        let silent = refresh(&links, Vec::new(), |_| Ok(None));
        assert!(matches!(silent, Err(Error::NoResponder)));
        // Revoked above the signer.
        let revoked = refresh(&links, Vec::new(), |link| {
            if link.subject == links[1].subject {
                Err(Error::Revoked)
            } else {
                respond(link)
            }
        });
        assert!(matches!(revoked, Err(Error::Revoked)));
    }

    #[test]
    fn refuses_an_empty_note() {
        assert!(matches!(check_note(b" \r\n\t"), Err(Error::EmptyNote)));
        assert!(check_note(b"x").is_ok());
    }
}
