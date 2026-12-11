//! The standard text for results, so every client says the same thing.

use std::fmt;

use crate::ocsp::Revocation;
use crate::ops::{Checked, StampRevocation, Stamped, Upgrade};

fn signature(f: &mut fmt::Formatter<'_>, signer: &str) -> fmt::Result {
    // The subject comes from a certificate, so print it escaped.
    writeln!(f, "signature  verified, signer {signer:?}")?;
    writeln!(f, "           chain trusted at the token's time")
}

fn revocation(f: &mut fmt::Formatter<'_>, revocation: &Revocation, fresh: bool) -> fmt::Result {
    writeln!(
        f,
        "revocation  certificate was good as of {} (answer produced {}{})",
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
        match &self.revocation {
            StampRevocation::Stored(stored) => revocation(f, stored, true),
            StampRevocation::Skipped => writeln!(f, "revocation  skipped"),
            StampRevocation::NoResponder => {
                writeln!(
                    f,
                    "revocation  none stored: the certificate names no responder"
                )
            }
            StampRevocation::Failed(error) => {
                writeln!(f, "revocation  NOT stored: {error}")?;
                writeln!(
                    f,
                    "            the stamp is still valid; upgrade the bundle later"
                )
            }
        }
    }
}

impl fmt::Display for Checked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The name comes from the file, so print it escaped.
        writeln!(f, "file name  {:?}", self.name)?;
        writeln!(f, "size       {} bytes", self.data.len())?;
        write!(f, "sha256     ")?;
        for byte in self.sha256 {
            write!(f, "{byte:02x}")?;
        }
        writeln!(f)?;
        writeln!(f, "time       {} (authority's claim)", self.time)?;
        writeln!(
            f,
            "the token covers the file and its timestamp salt, and matches the plaintext copy"
        )?;
        match &self.signature {
            Err(error) => writeln!(f, "signature  NOT verified: {error}"),
            Ok(signer) => {
                signature(f, signer)?;
                match &self.revocation {
                    None => writeln!(
                        f,
                        "revocation  none stored; upgrading can add it while the responder still answers"
                    ),
                    Some(Ok(stored)) => revocation(f, stored, false),
                    Some(Err(error)) => writeln!(f, "revocation  NOT verified: {error}"),
                }
            }
        }
    }
}

impl fmt::Display for Upgrade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Upgrade::Updated {
                signer,
                revocation: fresh,
                ..
            } => {
                signature(f, signer)?;
                revocation(f, fresh, true)
            }
            Upgrade::Unchanged {
                signer,
                revocation: old,
            } => {
                signature(f, signer)?;
                writeln!(
                    f,
                    "revocation  the responder has nothing newer than what is stored"
                )?;
                revocation(f, old, false)
            }
        }
    }
}
