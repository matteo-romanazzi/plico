//! Which root certificates are trusted.

use rustls_pki_types::{CertificateDer, pem::PemObject};

use crate::Error;
use crate::providers::PROVIDERS;

/// The roots a timestamp authority's chain may end at.
pub enum Trust {
    /// The operating system's trusted roots, and the certificates of the
    /// [`PROVIDERS`] they lack.
    System,
    /// Only these certificates, as the bytes of a PEM or DER file. Use this for
    /// a private authority, or on a platform with no readable system store.
    Roots(Vec<u8>),
}

impl Trust {
    /// The trusted certificates, as DER.
    pub(crate) fn roots(&self) -> Result<Vec<Vec<u8>>, Error> {
        match self {
            Trust::System => system_roots(),
            Trust::Roots(bytes) => parse_roots(bytes),
        }
    }
}

fn system_roots() -> Result<Vec<Vec<u8>>, Error> {
    let loaded = rustls_native_certs::load_native_certs();
    let mut roots: Vec<Vec<u8>> = loaded.certs.iter().map(|c| c.as_ref().to_vec()).collect();
    roots.extend(more_windows_roots());
    roots.sort();
    roots.dedup();
    if roots.is_empty() {
        return Err(Error::Trust("no operating system roots found"));
    }
    roots.extend(shipped_roots());
    Ok(roots)
}

fn shipped_roots() -> impl Iterator<Item = Vec<u8>> {
    PROVIDERS
        .iter()
        .filter_map(|provider| provider.certificate.map(<[u8]>::to_vec))
}

fn parse_roots(bytes: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    // A DER certificate starts with a SEQUENCE; anything else is read as PEM.
    let roots: Vec<Vec<u8>> = if bytes.first() == Some(&0x30) {
        vec![bytes.to_vec()]
    } else {
        CertificateDer::pem_slice_iter(bytes)
            .map(|cert| cert.map(|c| c.as_ref().to_vec()))
            .collect::<Result<_, _>>()
            .map_err(|_| Error::Trust("cannot read the root certificates"))?
    };
    if roots.is_empty() {
        return Err(Error::Trust("no certificates in the roots given"));
    }
    Ok(roots)
}

/// The usual loader misses roots that Windows keeps in the machine-wide store
/// and in its auto-updated third-party store (Microsoft's own time-stamping
/// root is one).
#[cfg(windows)]
fn more_windows_roots() -> Vec<Vec<u8>> {
    use schannel::cert_store::CertStore;

    [
        CertStore::open_local_machine("ROOT"),
        CertStore::open_local_machine("AuthRoot"),
        CertStore::open_current_user("AuthRoot"),
    ]
    .into_iter()
    .flatten()
    .flat_map(|store| {
        store
            .certs()
            .map(|cert| cert.to_der().to_vec())
            .collect::<Vec<_>>()
    })
    .collect()
}

#[cfg(not(windows))]
fn more_windows_roots() -> Vec<Vec<u8>> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_roots_without_certificates() {
        assert!(Trust::Roots(Vec::new()).roots().is_err());
        assert!(Trust::Roots(b"junk".to_vec()).roots().is_err());
    }
}
