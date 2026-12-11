//! The operations a client calls: stamp, verify and upgrade.

use std::path::Path;

use zeroize::Zeroizing;

use crate::ocsp::Revocation;
use crate::trust::Trust;
use crate::{Error, net, package, verify as signature};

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
        match (&self.signature, &self.revocation) {
            (Err(error), _) => Some(error.to_string()),
            (Ok(_), Some(Err(_))) => Some("the stored revocation answer did not check out".into()),
            _ => None,
        }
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

/// Opens a bundle and checks everything in it. Works offline.
pub fn verify(bundle: &[u8], password: &str, trust: &Trust) -> Result<Checked, Error> {
    let roots = trust.roots()?;
    let opened = crate::open(bundle, password)?;
    if opened.name != package::NAME {
        return Err(Error::Container("expected a salted package"));
    }
    let (name, data) = package::read(&opened.data, crate::MAX_DATA)?;
    let time = opened.token.gen_time()?;
    let (signature, revocation) = match signature::verify(opened.token.der(), &roots) {
        Ok(verified) => {
            let revocation = opened
                .ocsp
                .as_deref()
                .map(|answer| verified.check_revocation(answer));
            (Ok(verified.signer), revocation)
        }
        Err(error) => (Err(error), None),
    };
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

    #[test]
    fn refuses_an_empty_note() {
        assert!(matches!(check_note(b" \r\n\t"), Err(Error::EmptyNote)));
        assert!(check_note(b"x").is_ok());
    }
}
