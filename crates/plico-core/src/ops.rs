//! The operations a client calls: stamp, check, verify, extract and upgrade.

use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};

use crate::ocsp::Revocation;
use crate::package::{Discard, FileInfo, InputFile, Sink};
use crate::providers;
use crate::sha256::HashingWriter;
use crate::storage::Extractor;
use crate::timestamp::TimestampToken;
use crate::trust::Trust;
use crate::verify::Link;
use crate::{Error, asic, bundle, names, net, package, seal, timestamp, verify as signature};

/// How to stamp.
pub struct StampConfig {
    /// Address of an RFC 3161 timestamp authority.
    /// The authority's URL, or the `id` of one of the [`crate::PROVIDERS`].
    pub tsa_url: String,
    pub trust: Trust,
    /// Whether to ask the OCSP responders about the certificate chain.
    pub ocsp: bool,
    /// For a bundle saved under another name: its real one, from
    /// [`seal_name`](crate::seal_name).
    pub sealed_name: Option<Vec<u8>>,
}

/// A finished stamp. `Display` gives the standard summary.
pub struct Stamped {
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
/// The files are intact whenever this is returned: the token covers them. Whether
/// the authority can be trusted is another matter: check [`Checked::problem`].
pub struct Checked {
    /// The stamped files, in the order they were given.
    pub files: Vec<FileInfo>,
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
    /// At least one newer answer was found. Write the bundle again with
    /// [`write_upgraded`], giving it `answers`.
    Updated {
        signer: String,
        answers: Vec<Vec<u8>>,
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

/// Timestamps the files together, with one token, and writes them as a bundle to
/// `output`. The authority is sent the hash of the files packed with a random
/// salt, not of the files themselves.
///
/// The bundle is written as the files are read, and the token is added at the
/// end. If this fails, because the token does not check out or a certificate in
/// its chain is revoked, `output` holds an unfinished bundle that must be
/// discarded: [`write_new`](crate::write_new) does that.
pub fn stamp<W: Write>(
    files: &mut [InputFile],
    password: &str,
    config: &StampConfig,
    output: W,
) -> Result<Stamped, Error> {
    let roots = config.trust.roots()?;
    let name = config.sealed_name.as_deref();
    assemble(files, password, name, output, |hash| {
        let token = net::request_token(providers::url_of(&config.tsa_url), hash)?;
        let verified =
            signature::verify(token.der(), &roots).map_err(|e| Error::Refused(Box::new(e)))?;

        // A revoked certificate anywhere in the chain stops the stamp. Any
        // other trouble with revocation is reported and the stamp goes ahead:
        // it stays valid, and `upgrade` can add the answer later.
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
        let stamped = Stamped {
            time: token.gen_time()?,
            signer: verified.signer,
            certificates,
        };
        Ok((token.der().to_vec(), answers, stamped))
    })
}

/// What a token authority gave back for a hash: the token, the OCSP answers to
/// store with it, and anything the caller wants to keep.
type Notarized<T> = (Vec<u8>, Vec<Vec<u8>>, T);

/// Writes a bundle: the files, packed with a salt, go through ASiC-S and age
/// into `output` while being hashed. `notarize` is given the hash and returns
/// the token, the OCSP answers and anything else for the caller.
fn assemble<W: Write, T>(
    files: &mut [InputFile],
    password: &str,
    name: Option<&[u8]>,
    output: W,
    notarize: impl FnOnce([u8; 32]) -> Result<Notarized<T>, Error>,
) -> Result<T, Error> {
    package::check(files)?;
    let mut bundle = bundle::Writer::new(output)?;
    bundle.name = name.map(<[u8]>::to_vec);
    let mut asic = asic::Writer::new(seal::encrypt_to(bundle.sealed(), password)?, package::NAME)?;
    let mut hashing = HashingWriter::new(&mut asic);
    package::write(files, &mut hashing)?;
    let hash = hashing.finish();

    let (token, answers, result) = notarize(hash)?;

    asic.finish(&token)?
        .finish()
        .map_err(|e| Error::Io(format!("cannot write the bundle: {e}")))?;
    bundle.finish(&token, &answers)?;
    Ok(result)
}

/// Fails if a note has nothing but whitespace.
pub fn check_note(text: &[u8]) -> Result<(), Error> {
    if text.iter().all(u8::is_ascii_whitespace) {
        return Err(Error::EmptyNote);
    }
    Ok(())
}

/// Stamps a note the user typed. The file inside is named after the bundle.
pub fn stamp_note<W: Write>(
    bundle_name: &str,
    text: &[u8],
    password: &str,
    config: &StampConfig,
    output: W,
) -> Result<Stamped, Error> {
    check_note(text)?;
    let name = note_name(bundle_name)?;
    let mut data = text;
    let note = InputFile {
        name: &name,
        data: &mut data,
    };
    stamp(&mut [note], password, config, output)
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

/// The sealed name of a bundle whose name is hidden, to give to
/// [`reveal_names`](crate::reveal_names). Needs no password and never reads the
/// encrypted part.
pub fn sealed_name<R: Read + Seek>(bundle: R) -> Result<Option<Vec<u8>>, Error> {
    Ok(bundle::Bundle::open(bundle)?.name)
}

/// Whether `password` opens a bundle. Only the header of the encrypted part is
/// read: nothing in it is decrypted.
pub fn check_password<R: Read + Seek>(bundle: R, password: &str) -> Result<(), Error> {
    let mut clear = bundle::Bundle::open(bundle)?;
    seal::decrypt_from(clear.sealed()?, password)?;
    Ok(())
}

/// Writes a copy of `bundle` with `name` sealed inside, so that it can be saved
/// under a [`random_file_name`](crate::random_file_name). The password must be
/// the bundle's own. `neighbours` are as for [`seal_name`](crate::seal_name).
/// The encrypted part is copied as it is.
pub fn write_hidden<R: Read + Seek, W: Write>(
    bundle: R,
    password: &str,
    name: &str,
    neighbours: &[Vec<u8>],
    output: W,
) -> Result<(), Error> {
    let mut clear = bundle::Bundle::open(bundle)?;
    if clear.name.is_some() {
        return Err(Error::Container("the bundle's name is hidden already"));
    }
    // A mistyped password would leave a name nothing can read.
    seal::decrypt_from(clear.sealed()?, password)?;
    let mut writer = bundle::Writer::new(output)?;
    writer.name = Some(names::seal_name(password, name, neighbours)?);
    std::io::copy(&mut clear.sealed()?, writer.sealed())
        .map_err(|e| Error::Io(format!("cannot copy the bundle: {e}")))?;
    writer.finish(&clear.token, &clear.ocsp)?;
    Ok(())
}

/// Writes a copy of `bundle` with its hidden name replaced by `name`. The
/// password must be the one that reads the old name. The encrypted part is
/// copied as it is.
pub fn write_renamed<R: Read + Seek, W: Write>(
    bundle: R,
    password: &str,
    name: &str,
    output: W,
) -> Result<(), Error> {
    let mut clear = bundle::Bundle::open(bundle)?;
    let old = clear
        .name
        .take()
        .ok_or(Error::Container("the bundle's name is not hidden"))?;
    let old = [old];
    if names::reveal_names(password, &old)?[0].is_none() {
        return Err(Error::Decrypt);
    }
    let mut writer = bundle::Writer::new(output)?;
    writer.name = Some(names::seal_name(password, name, &old)?);
    std::io::copy(&mut clear.sealed()?, writer.sealed())
        .map_err(|e| Error::Io(format!("cannot copy the bundle: {e}")))?;
    writer.finish(&clear.token, &clear.ocsp)?;
    Ok(())
}

/// Checks the token and the stored OCSP answers on the outside of a bundle.
/// Needs no password, works offline and never reads the sealed part, so it is
/// as quick for a large file as for a small one.
pub fn check<R: Read + Seek>(bundle: R, trust: &Trust) -> Result<Postmark, Error> {
    let roots = trust.roots()?;
    let clear = bundle::Bundle::open(bundle)?;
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

/// Opens a bundle and checks everything in it: that the token covers the files,
/// and the authority's signature, chain and revocation answers. Works offline.
///
/// This decrypts and hashes all of the files, one pass, without holding them.
/// Use [`extract`] to also write them out.
pub fn verify<R: Read + Seek>(bundle: R, password: &str, trust: &Trust) -> Result<Checked, Error> {
    unseal(bundle, password, trust, &mut Discard)
}

/// Like [`verify`], and writes the files into `folder`, creating it if needed.
/// Never overwrites. Nothing is written unless the token covers the files; the
/// authority's trustworthiness is still for [`Checked::problem`] to say.
pub fn extract<R: Read + Seek>(
    bundle: R,
    password: &str,
    trust: &Trust,
    folder: &Path,
) -> Result<(Checked, Vec<PathBuf>), Error> {
    let mut extractor = Extractor::new(folder);
    let checked = unseal(bundle, password, trust, &mut extractor)?;
    Ok((checked, extractor.commit()?))
}

pub(crate) fn unseal<R: Read + Seek>(
    input: R,
    password: &str,
    trust: &Trust,
    sink: &mut dyn Sink,
) -> Result<Checked, Error> {
    let roots = trust.roots()?;
    let mut clear = bundle::Bundle::open(input)?;
    let (token, ocsp) = (clear.token.clone(), clear.ocsp.clone());

    let mut asic = asic::Reader::open(
        seal::decrypt_from(clear.sealed()?, password)?,
        package::NAME,
    )?;
    if asic.token != token {
        return Err(Error::Container(
            "the plaintext token differs from the sealed one",
        ));
    }
    let scan = package::scan(&mut asic.data()?, sink)?;
    conclude(&token, &ocsp, scan, &roots)
}

/// Checks a token against the package that was read, and what is stored with it.
pub(crate) fn conclude(
    token: &[u8],
    ocsp: &[Vec<u8>],
    scan: package::Scan,
    roots: &[Vec<u8>],
) -> Result<Checked, Error> {
    let token = TimestampToken::from_der(token, scan.sha256)?;
    let (signature, certificates) = judge(token.der(), ocsp, roots);
    Ok(Checked {
        sha256: *token.hash(),
        files: scan.files,
        time: token.gen_time()?,
        signature,
        certificates,
    })
}

/// Asks the responders about every certificate again and keeps the newer
/// answers. Needs no password. Fails if any certificate is revoked, or if not a
/// single answer could be fetched.
///
/// Nothing is changed: if there are newer answers, write them with
/// [`write_upgraded`].
pub fn upgrade<R: Read + Seek>(bundle: R, trust: &Trust) -> Result<Upgrade, Error> {
    let roots = trust.roots()?;
    let clear = bundle::Bundle::open(bundle)?;
    let verified = signature::verify(&clear.token, &roots)?;
    let refreshed = refresh(&verified.links, clear.ocsp, net::fetch_revocation)?;
    let signer = verified.signer;
    let certificates = refreshed.certificates;
    Ok(match refreshed.answers {
        Some(answers) => Upgrade::Updated {
            answers,
            signer,
            certificates,
        },
        None => Upgrade::Unchanged {
            signer,
            certificates,
        },
    })
}

/// Writes a copy of `bundle` with its OCSP answers replaced. The encrypted part
/// is copied as it is, so no password is needed.
pub fn write_upgraded<R: Read + Seek, W: Write>(
    bundle: R,
    answers: &[Vec<u8>],
    output: W,
) -> Result<(), Error> {
    let mut clear = bundle::Bundle::open(bundle)?;
    let mut writer = bundle::Writer::new(output)?;
    std::io::copy(&mut clear.sealed()?, writer.sealed())
        .map_err(|e| Error::Io(format!("cannot copy the bundle: {e}")))?;
    writer.name = clear.name;
    writer.finish(&clear.token, answers)?;
    Ok(())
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
    fn a_name_is_hidden_and_changed_only_with_the_bundles_password() {
        use std::io::Cursor;

        let mut bundle = bundle::Writer::new(Vec::new()).unwrap();
        let mut sealed = seal::encrypt_to(bundle.sealed(), "pw").unwrap();
        sealed.write_all(b"content").unwrap();
        sealed.finish().unwrap();
        let plain = bundle.finish(b"token", &[b"answer".to_vec()]).unwrap();
        let name_of = |bytes: &[u8]| {
            let entry = sealed_name(Cursor::new(bytes)).unwrap().unwrap();
            crate::reveal_names("pw", &[entry]).unwrap().remove(0)
        };

        let mut hidden = Vec::new();
        let refused = write_hidden(Cursor::new(&plain), "typo", "a", &[], &mut hidden);
        assert!(matches!(refused, Err(Error::Decrypt)) && hidden.is_empty());
        write_hidden(Cursor::new(&plain), "pw", "a", &[], &mut hidden).unwrap();
        assert_eq!(name_of(&hidden).as_deref(), Some("a"));
        assert!(write_hidden(Cursor::new(&hidden), "pw", "b", &[], Vec::new()).is_err());

        let mut renamed = Vec::new();
        assert!(write_renamed(Cursor::new(&hidden), "typo", "b", Vec::new()).is_err());
        write_renamed(Cursor::new(&hidden), "pw", "b", &mut renamed).unwrap();
        assert_eq!(name_of(&renamed).as_deref(), Some("b"));

        let clear = bundle::Bundle::open(Cursor::new(&renamed)).unwrap();
        assert_eq!(clear.token, b"token");
        assert_eq!(clear.ocsp, [b"answer".to_vec()]);
    }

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
        let mut writer = bundle::Writer::new(Vec::new()).unwrap();
        writer.sealed().write_all(&vec![0u8; 8 << 20]).unwrap();
        let bytes = writer.finish(token.der(), &[]).unwrap();
        let trust = Trust::Roots(include_bytes!("fixtures/ca.der").to_vec());

        let mut count = 0;
        let reader = Counting(std::io::Cursor::new(&bytes[..]), &mut count);
        let postmark = check(reader, &trust).unwrap();

        assert_eq!(postmark.problem(), None);
        assert_eq!(&postmark.sha256, token.hash());
        assert_eq!(postmark.time, token.gen_time().unwrap());
        assert!(count < 1 << 20, "read {count} bytes");
    }

    /// Writes a bundle whose "token" is made up, and returns the hash that was
    /// to be stamped.
    fn bundle_of(files: &[(&str, &[u8])], password: &str) -> (Vec<u8>, [u8; 32]) {
        let mut readers: Vec<&[u8]> = files.iter().map(|(_, data)| *data).collect();
        let mut input: Vec<InputFile> = files
            .iter()
            .zip(readers.iter_mut())
            .map(|((name, _), data)| InputFile { name, data })
            .collect();
        let mut bytes = Vec::new();
        let hash = assemble(&mut input, password, None, &mut bytes, |hash| {
            Ok((b"token".to_vec(), vec![b"answer".to_vec()], hash))
        })
        .unwrap();
        (bytes, hash)
    }

    /// What `unseal` reads, up to the token check, which needs a real token.
    fn unpack(bytes: &[u8], password: &str) -> Result<(package::Scan, Vec<u8>), Error> {
        let mut clear = bundle::Bundle::open(std::io::Cursor::new(bytes))?;
        let token = clear.token.clone();
        let mut asic = asic::Reader::open(
            seal::decrypt_from(clear.sealed()?, password)?,
            package::NAME,
        )?;
        assert_eq!(asic.token, token);
        let scan = package::scan(&mut asic.data()?, &mut Discard)?;
        Ok((scan, token))
    }

    #[test]
    fn a_stamped_bundle_opens_and_hashes_to_what_was_stamped() {
        let (bytes, stamped_hash) = bundle_of(&[("a.txt", b"one"), ("b.txt", b"two")], "pw");
        let (scan, token) = unpack(&bytes, "pw").unwrap();
        assert_eq!(scan.sha256, stamped_hash);
        assert_eq!(token, b"token");
        let names: Vec<_> = scan.files.iter().map(|file| file.name.as_str()).collect();
        assert_eq!(names, ["a.txt", "b.txt"]);
        assert_eq!(
            bundle::Bundle::open(std::io::Cursor::new(&bytes))
                .unwrap()
                .ocsp,
            [b"answer"]
        );
        assert!(matches!(unpack(&bytes, "no"), Err(Error::Decrypt)));
    }

    #[test]
    fn a_damaged_encrypted_part_is_noticed() {
        let (mut bytes, _) = bundle_of(&[("a.txt", &[7u8; 5000])], "pw");
        // The encrypted part starts the bundle; damage it past the header.
        bytes[2000] ^= 1;
        assert!(unpack(&bytes, "pw").is_err());
    }

    #[test]
    fn a_failed_stamp_is_reported_not_hidden() {
        let mut data: &[u8] = b"x";
        let mut files = [InputFile {
            name: "a",
            data: &mut data,
        }];
        let result = assemble(
            &mut files,
            "pw",
            None,
            Vec::new(),
            |_| -> Result<Notarized<()>, Error> { Err(Error::Revoked) },
        );
        assert!(matches!(result, Err(Error::Revoked)));
    }

    #[test]
    fn upgrading_rewrites_the_bundle_around_the_same_encrypted_part() {
        let (bytes, hash) = bundle_of(&[("a.txt", b"one")], "pw");
        let mut upgraded = Vec::new();
        let answers = [b"new".to_vec(), b"newer".to_vec()];
        write_upgraded(std::io::Cursor::new(&bytes), &answers, &mut upgraded).unwrap();

        let clear = bundle::Bundle::open(std::io::Cursor::new(&upgraded)).unwrap();
        assert_eq!(clear.ocsp, answers);
        assert_eq!(clear.token, b"token");
        // Still opens with the password, to the same hash.
        assert_eq!(unpack(&upgraded, "pw").unwrap().0.sha256, hash);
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
