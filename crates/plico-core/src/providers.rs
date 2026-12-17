//! Timestamp authorities a user can choose from. Plico picks none of them.
//!
//! An entry is what one real stamp showed on [`PROVIDERS_CHECKED`], so change
//! the date only after trying every entry again. "Qualified" was read from the
//! EU Trusted List on that day; Plico does not read the list itself.

/// When every entry of [`PROVIDERS`] was last tried.
pub const PROVIDERS_CHECKED: &str = "2026-12-17";

/// A timestamp authority that worked without an account or a fee.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Provider {
    /// A short name to stamp with instead of the URL.
    pub id: &'static str,
    pub name: &'static str,
    /// What to stamp with.
    pub url: &'static str,
    /// Whether the EU Trusted List showed it as a qualified timestamp service.
    pub qualified: bool,
    /// The certificate (DER) Plico ships and trusts, for an authority that
    /// operating systems do not.
    pub certificate: Option<&'static [u8]>,
    /// What revocation evidence a stamp gets.
    pub revocation: &'static str,
    /// A limit on its use.
    pub limit: Option<&'static str>,
}

const fn public(
    id: &'static str,
    name: &'static str,
    url: &'static str,
    revocation: &'static str,
) -> Provider {
    Provider {
        id,
        name,
        url,
        qualified: false,
        certificate: None,
        revocation,
        limit: None,
    }
}

/// Qualified ones first, otherwise by name. The order is not a recommendation.
pub const PROVIDERS: &[Provider] = &[
    Provider {
        id: "aped",
        name: "APED (Greek public administration)",
        url: "https://timestamp.aped.gov.gr/qtss",
        qualified: true,
        certificate: Some(include_bytes!("roots/aped-root.der")),
        revocation: "signer only; the intermediate names no responder",
        limit: None,
    },
    Provider {
        id: "cartao-de-cidadao",
        name: "Cartão de Cidadão (Portugal)",
        url: "http://ts.cartaodecidadao.pt/tsa/server",
        qualified: true,
        // Its tokens carry no intermediate, so the issuer itself is needed.
        certificate: Some(include_bytes!("roots/cartao-de-cidadao-0018.der")),
        revocation: "signer",
        limit: Some("20 requests in 20 minutes; more blocks you for 24 hours"),
    },
    public(
        "certum",
        "Certum",
        "http://time.certum.pl",
        "intermediate only; its responder does not know the signer",
    ),
    public(
        "digicert",
        "DigiCert",
        "http://timestamp.digicert.com",
        "whole chain",
    ),
    public(
        "globalsign",
        "GlobalSign",
        "http://timestamp.globalsign.com/tsa/r6advanced1",
        "whole chain",
    ),
    public(
        "microsoft",
        "Microsoft",
        "http://timestamp.acs.microsoft.com",
        "none; its certificates name no responder",
    ),
    public(
        "sectigo",
        "Sectigo",
        "http://timestamp.sectigo.com",
        "whole chain",
    ),
    public(
        "sslcom",
        "SSL.com",
        "http://ts.ssl.com",
        "none; its certificates name no responder",
    ),
];

/// The URL to stamp with: that of the provider with this `id`, or else the
/// text itself.
pub(crate) fn url_of(tsa: &str) -> &str {
    PROVIDERS
        .iter()
        .find(|provider| provider.id == tsa)
        .map_or(tsa, |provider| provider.url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_and_urls_are_listed_once() {
        for (i, provider) in PROVIDERS.iter().enumerate() {
            assert!(provider.url.starts_with("http"), "{}", provider.url);
            let earlier = &PROVIDERS[..i];
            assert!(earlier.iter().all(|p| p.url != provider.url));
            assert!(earlier.iter().all(|p| p.id != provider.id));
        }
    }

    #[test]
    fn a_short_name_stands_for_the_url() {
        assert_eq!(url_of("digicert"), "http://timestamp.digicert.com");
        assert_eq!(url_of("http://example.org/tsr"), "http://example.org/tsr");
    }

    #[test]
    fn shipped_certificates_verify_their_authority() {
        let tokens: [(&str, &[u8]); 2] = [
            ("aped", include_bytes!("fixtures/aped.tst")),
            (
                "cartao-de-cidadao",
                include_bytes!("fixtures/cartao-de-cidadao.tst"),
            ),
        ];
        for (id, token) in tokens {
            let provider = PROVIDERS.iter().find(|p| p.id == id).unwrap();
            let roots = [provider.certificate.unwrap().to_vec()];
            crate::verify::verify(token, &roots).unwrap();
        }
    }
}
