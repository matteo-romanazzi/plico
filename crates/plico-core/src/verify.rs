//! Checks the authority's signature on a token and the certificate chain
//! behind it (RFC 3161 and RFC 5652).
//!
//! Signature maths and path building are done by `rustls-webpki`; this file
//! only reads the CMS structure and feeds it in. What is checked:
//!
//! - the `message-digest` attribute equals the hash of the `TSTInfo`;
//! - the signature over the signed attributes verifies with the signer
//!   certificate's key, taken from the certificates inside the token;
//! - that certificate chains to a trusted root, was valid at the token's
//!   `genTime` (not today), and may be used for time stamping.
//!
//! Not checked: revocation, the ESS `signingCertificateV2` binding, and whether
//! the authority is a qualified one.

use cms::cert::CertificateChoices;
use cms::signed_data::SignerIdentifier;
use der::asn1::{ObjectIdentifier, OctetString};
use der::{Decode, Encode};
use rustls_pki_types::{CertificateDer, TrustAnchor, UnixTime};
use sha2::{Digest, Sha256, Sha384, Sha512};
use webpki::{ALL_VERIFICATION_ALGS, EndEntityCert, KeyUsage, anchor_from_trusted_cert};
use x509_cert::Certificate;
use x509_cert::ext::pkix::{ExtendedKeyUsage, SubjectKeyIdentifier};

use crate::Error;
use crate::timestamp;

const CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const TST_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
const SKI_EXTENSION: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");
const EXTENDED_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
const ID_KP_TIME_STAMPING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.8");
const SHA_1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
const SHA_256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const SHA_384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const SHA_512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");
/// id-kp-timeStamping, 1.3.6.1.5.5.7.3.8, without tag and length.
const EKU_TIME_STAMPING: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08];

/// What a successful check established.
#[derive(Debug)]
pub struct Verified {
    /// The signer certificate's subject, as the certificate states it.
    pub signer: String,
    /// What the revocation check needs, taken from the verified path.
    pub(crate) serial: x509_cert::serial_number::SerialNumber,
    pub(crate) issuer_name: x509_cert::name::Name,
    pub(crate) issuer_key: x509_cert::spki::SubjectPublicKeyInfoOwned,
    pub(crate) gen_time: std::time::Duration,
    pub(crate) ocsp_url: Option<String>,
}

fn fail(why: &'static str) -> Error {
    Error::Signature(why)
}

/// Verifies the signature and chain of a token. The time used for the chain is
/// the token's own `genTime`.
/// `roots` are the DER certificates the caller trusts.
pub fn verify(token: &[u8], roots: &[Vec<u8>]) -> Result<Verified, Error> {
    let (signed, tst_info) = timestamp::signed_parts(token).map_err(|_| fail("malformed token"))?;
    let info = timestamp::token_info(token).map_err(|_| fail("malformed token"))?;

    let [signer_info] = signed.signer_infos.0.as_slice() else {
        return Err(fail("expected exactly one signer"));
    };

    // The signed attributes must tie the signature to this TSTInfo.
    let attributes = signer_info
        .signed_attrs
        .as_ref()
        .ok_or(fail("the signature has no signed attributes"))?;
    let attribute = |oid: ObjectIdentifier| {
        let mut found = attributes.iter().filter(|a| a.oid == oid);
        match (found.next(), found.next()) {
            (Some(one), None) if one.values.len() == 1 => one.values.get(0).cloned(),
            _ => None,
        }
    };

    let content_type = attribute(CONTENT_TYPE)
        .and_then(|value| value.decode_as::<ObjectIdentifier>().ok())
        .ok_or(fail("missing content-type attribute"))?;
    if content_type != TST_INFO {
        return Err(fail("content-type attribute is not TSTInfo"));
    }
    let digest = attribute(MESSAGE_DIGEST)
        .and_then(|value| value.decode_as::<OctetString>().ok())
        .ok_or(fail("missing message-digest attribute"))?;
    let expected = match signer_info.digest_alg.oid {
        SHA_256 => Sha256::digest(&tst_info).to_vec(),
        SHA_384 => Sha384::digest(&tst_info).to_vec(),
        SHA_512 => Sha512::digest(&tst_info).to_vec(),
        SHA_1 => {
            return Err(fail(
                "the authority signs with SHA-1, which is not accepted",
            ));
        }
        _ => return Err(fail("unsupported digest algorithm")),
    };
    if digest.as_bytes() != expected.as_slice() {
        return Err(fail("message-digest does not match the TSTInfo"));
    }

    // Certificates inside the token are untrusted input: they are only
    // candidates, and the chain has to end at one of our roots.
    let embedded: Vec<Certificate> = signed
        .certificates
        .iter()
        .flat_map(|set| set.0.iter())
        .filter_map(|choice| match choice {
            CertificateChoices::Certificate(certificate) => Some(certificate.clone()),
            _ => None,
        })
        .collect();
    let signer_index = embedded
        .iter()
        .position(|certificate| names_signer(certificate, &signer_info.sid))
        .ok_or(fail("the signer's certificate is not in the token"))?;
    let der_of = |certificate: &Certificate| {
        certificate
            .to_der()
            .map_err(|_| fail("cannot re-encode a certificate"))
    };
    let signer_der = CertificateDer::from(der_of(&embedded[signer_index])?);
    let intermediates = embedded
        .iter()
        .enumerate()
        .filter(|(index, _)| *index != signer_index)
        .map(|(_, certificate)| der_of(certificate).map(CertificateDer::from))
        .collect::<Result<Vec<_>, _>>()?;

    // The signature covers the attributes encoded as a plain SET OF.
    let signed_bytes = attributes
        .to_der()
        .map_err(|_| fail("cannot re-encode the signed attributes"))?;
    let signer =
        EndEntityCert::try_from(&signer_der).map_err(|_| fail("bad signer certificate"))?;
    let signature = signer_info.signature.as_bytes();
    if !ALL_VERIFICATION_ALGS.iter().any(|alg| {
        signer
            .verify_signature(*alg, &signed_bytes, signature)
            .is_ok()
    }) {
        return Err(fail(unsupported_or_invalid(
            &signer_info.signature_algorithm.oid,
        )));
    }

    check_signer_usage(&embedded[signer_index])?;

    // Chain and validity at genTime.
    let trusted: Vec<CertificateDer<'_>> = roots
        .iter()
        .map(|root| CertificateDer::from(root.as_slice()))
        .collect();
    // Certificates that cannot serve as an anchor are skipped: operating
    // system stores hold a few odd entries.
    let anchors: Vec<TrustAnchor<'_>> = trusted
        .iter()
        .filter_map(|root| anchor_from_trusted_cert(root).ok())
        .collect();
    let time = UnixTime::since_unix_epoch(info.gen_time);
    let path = signer
        .verify_for_usage(
            ALL_VERIFICATION_ALGS,
            &anchors,
            &intermediates,
            time,
            // Certificates above the signer may omit the extension (no
            // restriction) but must not forbid time stamping.
            KeyUsage::required_if_present(EKU_TIME_STAMPING),
            None,
            None,
        )
        .map_err(|_| fail("the certificate chain is not trusted for time stamping at that time"))?;

    // The issuer's key comes from the verified path, not from whatever the
    // token embeds under a matching name.
    let issuer_key =
        x509_cert::spki::SubjectPublicKeyInfoOwned::from_der(path.issuer_spki().as_ref())
            .map_err(|_| fail("cannot read the issuer's key"))?;
    let signer_cert = &embedded[signer_index];
    Ok(Verified {
        signer: signer_cert.tbs_certificate.subject.to_string(),
        serial: signer_cert.tbs_certificate.serial_number.clone(),
        issuer_name: signer_cert.tbs_certificate.issuer.clone(),
        issuer_key,
        gen_time: info.gen_time,
        ocsp_url: crate::ocsp::ocsp_url(signer_cert),
    })
}

/// RFC 3161 section 2.3: the signer certificate must carry the extended key
/// usage extension, marked critical, with time stamping as the only purpose.
fn check_signer_usage(certificate: &Certificate) -> Result<(), Error> {
    let extension = certificate
        .tbs_certificate
        .extensions
        .iter()
        .flatten()
        .find(|extension| extension.extn_id == EXTENDED_KEY_USAGE)
        .ok_or(fail("the signer certificate has no extended key usage"))?;
    let usage = ExtendedKeyUsage::from_der(extension.extn_value.as_bytes())
        .map_err(|_| fail("the signer's extended key usage is malformed"))?;
    if !extension.critical || usage.0 != [ID_KP_TIME_STAMPING] {
        return Err(fail(
            "the signer certificate is not critical for time stamping only",
        ));
    }
    Ok(())
}

/// Signature algorithms the crypto backend (`ring`) cannot check. Saying so
/// beats reporting a forgery.
fn unsupported_or_invalid(algorithm: &ObjectIdentifier) -> &'static str {
    match algorithm.to_string().as_str() {
        // ecdsa-with-SHA512
        "1.2.840.10045.4.3.4" => "unsupported signature algorithm: ECDSA with SHA-512",
        // ecdsa-with-SHA1, sha1WithRSAEncryption
        "1.2.840.10045.4.1" | "1.2.840.113549.1.1.5" => {
            "the authority signs with SHA-1, which is not accepted"
        }
        _ => "the signature does not verify",
    }
}

fn names_signer(certificate: &Certificate, sid: &SignerIdentifier) -> bool {
    match sid {
        SignerIdentifier::IssuerAndSerialNumber(issuer_serial) => {
            certificate.tbs_certificate.issuer == issuer_serial.issuer
                && certificate.tbs_certificate.serial_number == issuer_serial.serial_number
        }
        SignerIdentifier::SubjectKeyIdentifier(wanted) => certificate
            .tbs_certificate
            .extensions
            .iter()
            .flatten()
            .filter(|extension| extension.extn_id == SKI_EXTENSION)
            .any(|extension| {
                SubjectKeyIdentifier::from_der(extension.extn_value.as_bytes())
                    .is_ok_and(|ski| &ski == wanted)
            }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::timestamp::tests::{NOTE_REPLY, recorded_request};

    const DIGICERT: &[u8] = include_bytes!("fixtures/digicert.tst");
    const LOCAL_CA: &[u8] = include_bytes!("fixtures/ca.der");
    const DIGICERT_ROOT: &[u8] = include_bytes!("fixtures/digicert-root.der");

    fn local_token() -> Vec<u8> {
        recorded_request()
            .accept(NOTE_REPLY)
            .unwrap()
            .der()
            .to_vec()
    }

    fn message(result: Result<Verified, Error>) -> &'static str {
        match result {
            Err(Error::Signature(why)) => why,
            other => panic!("expected a signature error, got {other:?}"),
        }
    }

    /// Flips one bit of the first occurrence of `needle` inside `token`.
    fn flip(token: &[u8], needle: &[u8]) -> Vec<u8> {
        let at = token
            .windows(needle.len())
            .position(|window| window == needle)
            .expect("needle is in the token");
        let mut copy = token.to_vec();
        copy[at + needle.len() / 2] ^= 1;
        copy
    }

    #[test]
    fn a_real_rsa_authority_verifies_against_its_published_root() {
        let verified = verify(DIGICERT, &[DIGICERT_ROOT.to_vec()]).unwrap();
        assert!(verified.signer.contains("DigiCert"), "{}", verified.signer);
    }

    #[test]
    fn the_local_authority_verifies_against_its_own_root() {
        let roots = [LOCAL_CA.to_vec()];
        let verified = verify(&local_token(), &roots).unwrap();
        assert!(verified.signer.contains("Plico test TSA"));
    }

    #[test]
    fn the_wrong_roots_are_refused() {
        let roots = [LOCAL_CA.to_vec()];
        let digicert = [DIGICERT_ROOT.to_vec()];
        assert!(verify(DIGICERT, &roots).is_err());
        assert!(verify(&local_token(), &digicert).is_err());
        assert!(verify(DIGICERT, &[]).is_err());
        // A certificate that is not a root of this chain, or not a certificate.
        assert!(verify(DIGICERT, &[b"junk".to_vec()]).is_err());
    }

    #[test]
    fn a_changed_time_or_hash_breaks_the_message_digest() {
        let roots = [LOCAL_CA.to_vec()];
        let token = local_token();
        let hash = crate::sha256::hash_bytes(crate::timestamp::tests::NOTE);
        let changed = flip(&token, &hash);
        assert_eq!(
            message(verify(&changed, &roots)),
            "message-digest does not match the TSTInfo"
        );

        let gen_time = crate::TimestampToken::from_der(&token, hash)
            .unwrap()
            .gen_time()
            .unwrap();
        // genTime is stored as ASCII like 20261206165955Z.
        let digits: String = gen_time.chars().filter(char::is_ascii_digit).collect();
        let changed = flip(&token, digits.as_bytes());
        assert_eq!(
            message(verify(&changed, &roots)),
            "message-digest does not match the TSTInfo"
        );
    }

    #[test]
    fn a_changed_signature_is_refused() {
        let (signed, _) = timestamp::signed_parts(DIGICERT).unwrap();
        let signature = signed.signer_infos.0.as_slice()[0]
            .signature
            .as_bytes()
            .to_vec();
        let changed = flip(DIGICERT, &signature[..32]);
        assert_eq!(
            message(verify(&changed, &[DIGICERT_ROOT.to_vec()])),
            "the signature does not verify"
        );
    }

    // Tokens kept from other public authorities, which differ from DigiCert's
    // in ways that broke earlier versions of this code.

    #[test]
    fn microsoft_tokens_have_fractional_seconds_in_gen_time() {
        let verified = verify(
            include_bytes!("fixtures/microsoft.tst"),
            &[include_bytes!("fixtures/microsoft-root.der").to_vec()],
        )
        .unwrap();
        assert!(verified.signer.contains("Microsoft"));
    }

    #[test]
    fn a_delegated_ocsp_responder_is_accepted() {
        let verified = verify(
            include_bytes!("fixtures/globalsign.tst"),
            &[include_bytes!("fixtures/globalsign-root.der").to_vec()],
        )
        .unwrap();
        let revocation = verified
            .check_revocation(include_bytes!("fixtures/globalsign.ocsp"))
            .unwrap();
        assert!(!revocation.produced_at.is_empty());
        // Signed by the responder certificate, so changing it must fail.
        let mut changed = include_bytes!("fixtures/globalsign.ocsp").to_vec();
        let at = changed.len() / 2;
        changed[at] ^= 1;
        assert!(verified.check_revocation(&changed).is_err());
    }

    #[test]
    fn a_responder_that_does_not_know_the_certificate_is_reported() {
        let verified = verify(
            include_bytes!("fixtures/certum.tst"),
            &[include_bytes!("fixtures/certum-root.der").to_vec()],
        )
        .unwrap();
        assert_eq!(
            message_of(verified.check_revocation(include_bytes!("fixtures/certum.ocsp"))),
            "the responder does not know the certificate"
        );
    }

    fn message_of(result: Result<crate::Revocation, Error>) -> &'static str {
        match result {
            Err(Error::Revocation(why)) => why,
            other => panic!("expected a revocation error, got {other:?}"),
        }
    }

    #[test]
    fn sha1_and_unsupported_signatures_are_named_not_called_forgeries() {
        let roots = [DIGICERT_ROOT.to_vec()];
        assert_eq!(
            message(verify(include_bytes!("fixtures/apple.tst"), &roots)),
            "the authority signs with SHA-1, which is not accepted"
        );
        assert_eq!(
            message(verify(include_bytes!("fixtures/freetsa.tst"), &roots)),
            "unsupported signature algorithm: ECDSA with SHA-512"
        );
    }

    #[test]
    fn junk_is_refused() {
        let roots = [DIGICERT_ROOT.to_vec()];
        assert!(verify(b"junk", &roots).is_err());
        assert!(verify(&DIGICERT[..200], &roots).is_err());
    }
}
