//! The standard text for results, so every client says the same thing.

use std::fmt;

use crate::Error;
use crate::ocsp::Revocation;
use crate::ops::{
    Certificate, Checked, Postmark, StampRevocation, Stamped, StoredRevocation, Upgrade,
    UpgradeRevocation,
};
use crate::providers::Provider;

impl fmt::Display for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let status = if self.qualified {
            "qualified (EU)"
        } else {
            "not qualified"
        };
        writeln!(f, "{}: {}, {status}", self.id, self.name)?;
        writeln!(f, "  url          {}", self.url)?;
        writeln!(f, "  revocation   {}", self.revocation)?;
        if self.certificate.is_some() {
            writeln!(f, "  certificate  comes with Plico")?;
        }
        if let Some(limit) = self.limit {
            writeln!(f, "  limit        {limit}")?;
        }
        Ok(())
    }
}

fn signature(f: &mut fmt::Formatter<'_>, signer: &str) -> fmt::Result {
    // The subject comes from a certificate, so print it escaped.
    writeln!(f, "signature  verified, signer {signer:?}")?;
    writeln!(f, "           chain trusted at the token's time")
}

fn revocation(f: &mut fmt::Formatter<'_>, revocation: &Revocation, fresh: bool) -> fmt::Result {
    writeln!(
        f,
        "            good as of {} (answer produced {}{})",
        revocation.this_update,
        revocation.produced_at,
        if fresh { ", just fetched" } else { "" },
    )?;
    if revocation.covers_stamp {
        writeln!(
            f,
            "            produced {} after the stamp, so it covers the stamp",
            span(revocation.seconds_after_stamp)
        )
    } else {
        writeln!(
            f,
            "            but that is {} BEFORE the stamp (the responder serves cached answers),",
            span(-revocation.seconds_after_stamp)
        )?;
        writeln!(
            f,
            "            so it does not yet prove anything about the stamp: upgrade the bundle later"
        )
    }
}

/// The line that says which certificate the lines below are about.
fn about<R>(f: &mut fmt::Formatter<'_>, certificate: &Certificate<R>) -> fmt::Result {
    // The subject comes from a certificate, so print it escaped.
    writeln!(f, "revocation  of {:?}", certificate.subject)
}

fn hash(f: &mut fmt::Formatter<'_>, sha256: &[u8; 32]) -> fmt::Result {
    write!(f, "sha256     ")?;
    for byte in sha256 {
        write!(f, "{byte:02x}")?;
    }
    writeln!(f)
}

/// The signature and revocation lines of a checked bundle.
fn judgement(
    f: &mut fmt::Formatter<'_>,
    signed: &Result<String, Error>,
    certificates: &[Certificate<StoredRevocation>],
) -> fmt::Result {
    match signed {
        Err(error) => writeln!(f, "signature  NOT verified: {error}"),
        Ok(signer) => {
            signature(f, signer)?;
            for certificate in certificates {
                about(f, certificate)?;
                match &certificate.revocation {
                    None => writeln!(
                        f,
                        "            none stored; upgrading can add it if a responder answers"
                    )?,
                    Some(Ok(answer)) => revocation(f, answer, false)?,
                    Some(Err(error)) => writeln!(f, "            NOT verified: {error}")?,
                }
            }
            Ok(())
        }
    }
}

fn span(seconds: i64) -> String {
    let (hours, minutes) = (seconds / 3600, seconds % 3600 / 60);
    if hours > 0 {
        format!("{hours} h {minutes} min")
    } else {
        format!("{minutes} min")
    }
}

impl fmt::Display for Stamped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "time       {} (authority's claim)", self.time)?;
        signature(f, &self.signer)?;
        for certificate in &self.certificates {
            about(f, certificate)?;
            match &certificate.revocation {
                StampRevocation::Stored(stored) => revocation(f, stored, true)?,
                StampRevocation::Skipped => writeln!(f, "            skipped")?,
                StampRevocation::NoResponder => writeln!(
                    f,
                    "            none stored: the certificate names no responder"
                )?,
                StampRevocation::Failed(error) => {
                    writeln!(f, "            NOT stored: {error}")?;
                    writeln!(
                        f,
                        "            the stamp is still valid; upgrade the bundle later"
                    )?;
                }
            }
        }
        Ok(())
    }
}

impl fmt::Display for Checked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for file in &self.files {
            // The name comes from the bundle, so print it escaped.
            writeln!(f, "file       {:?}, {} bytes", file.name, file.size)?;
        }
        hash(f, &self.sha256)?;
        writeln!(f, "time       {} (authority's claim)", self.time)?;
        writeln!(
            f,
            "the token covers every file and the timestamp salt, and matches the plaintext copy"
        )?;
        judgement(f, &self.signature, &self.certificates)
    }
}

impl fmt::Display for Postmark {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hash(f, &self.sha256)?;
        writeln!(f, "time       {} (authority's claim)", self.time)?;
        judgement(f, &self.signature, &self.certificates)?;
        writeln!(
            f,
            "NOT checked: that the sealed file is the one stamped (that needs the password)"
        )
    }
}

impl fmt::Display for Upgrade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (Upgrade::Updated {
            signer,
            certificates,
            ..
        }
        | Upgrade::Unchanged {
            signer,
            certificates,
        }) = self;
        signature(f, signer)?;
        for certificate in certificates {
            about(f, certificate)?;
            match &certificate.revocation {
                UpgradeRevocation::Updated(fresh) => revocation(f, fresh, true)?,
                UpgradeRevocation::Unchanged(stored) => {
                    writeln!(
                        f,
                        "            the responder has nothing newer than what is stored"
                    )?;
                    revocation(f, stored, false)?;
                }
                UpgradeRevocation::NoResponder { stored } => {
                    writeln!(f, "            the certificate names no responder")?;
                    if let Some(stored) = stored {
                        revocation(f, stored, false)?;
                    }
                }
                UpgradeRevocation::Failed { error, stored } => {
                    writeln!(f, "            NOT updated: {error}")?;
                    if let Some(stored) = stored {
                        revocation(f, stored, false)?;
                    }
                }
            }
        }
        Ok(())
    }
}
