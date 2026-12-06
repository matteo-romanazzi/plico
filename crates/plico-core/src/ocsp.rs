//! Revocation evidence for the signer certificate (RFC 6960, OCSP).
//!
//! The idea: right after stamping, ask the issuer "is this time-stamping
//! certificate still good?", and keep the signed answer next to the token. Years
//! later it shows, offline, that the certificate was not revoked then.
//!
//! Only the signer certificate is covered, not the intermediates above it, and
//! only answers signed by the issuer itself (not delegated responders).
//! A response only proves anything about the stamp if it was produced **after**
//! the stamp; responders cache, so a fresh answer can predate it. See
//! [`Revocation::covers_stamp`].

use der::asn1::{Null, ObjectIdentifier, OctetString};
use der::{Decode, Encode, Reader, SliceReader};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use webpki::ALL_VERIFICATION_ALGS;
use x509_cert::Certificate;
use x509_cert::ext::pkix::AuthorityInfoAccessSyntax;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::spki::AlgorithmIdentifierOwned;
use x509_ocsp::{
    BasicOcspResponse, CertId, CertStatus, OcspRequest, OcspResponse, OcspResponseStatus, Request,
    ResponderId, TbsRequest,
};

use crate::{Error, Verified};

const AUTHORITY_INFO_ACCESS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.1");
const ID_AD_OCSP: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1");
const ID_PKIX_OCSP_BASIC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.1");
const SHA_1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
const SHA_256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");

fn fail(why: &'static str) -> Error {
    Error::Revocation(why)
}

/// A request to send to an OCSP responder with `Content-Type:
/// application/ocsp-request`.
#[derive(Debug)]
pub struct OcspQuery {
    pub url: String,
    pub body: Vec<u8>,
}

/// What a valid response established.
#[derive(Debug, PartialEq, Eq)]
pub struct Revocation {
    /// When the responder produced the answer, `YYYY-MM-DDThh:mm:ssZ`.
    pub produced_at: String,
    /// The time up to which the status is known to be correct.
    pub this_update: String,
    /// When newer information will be available, if the responder says.
    pub next_update: Option<String>,
    /// Whether the answer was produced after the stamp. Only then does it say
    /// the certificate was not revoked at that moment. A cached answer from
    /// before the stamp is genuine but proves nothing about it.
    pub covers_stamp: bool,
    /// Seconds from the stamp to `this_update` (negative when it predates it).
    pub seconds_after_stamp: i64,
}

/// The responder address in a certificate's Authority Information Access.
pub(crate) fn ocsp_url(certificate: &Certificate) -> Option<String> {
    let extension = certificate
        .tbs_certificate
        .extensions
        .iter()
        .flatten()
        .find(|extension| extension.extn_id == AUTHORITY_INFO_ACCESS)?;
    let access = AuthorityInfoAccessSyntax::from_der(extension.extn_value.as_bytes()).ok()?;
    access
        .0
        .into_iter()
        .filter(|description| description.access_method == ID_AD_OCSP)
        .find_map(|description| match description.access_location {
            GeneralName::UniformResourceIdentifier(uri) => Some(uri.to_string()),
            _ => None,
        })
        .filter(|url| url.starts_with("http://") || url.starts_with("https://"))
}

impl Verified {
    /// The question to ask the issuer's responder, or `None` when the signer
    /// certificate names no responder.
    pub fn ocsp_query(&self) -> Result<Option<OcspQuery>, Error> {
        let Some(url) = self.ocsp_url.clone() else {
            return Ok(None);
        };
        let request = OcspRequest {
            tbs_request: TbsRequest {
                version: Default::default(),
                requestor_name: None,
                request_list: vec![Request {
                    req_cert: self.cert_id(SHA_1)?,
                    single_request_extensions: None,
                }],
                request_extensions: None,
            },
            optional_signature: None,
        };
        let body = request
            .to_der()
            .map_err(|_| fail("cannot encode the request"))?;
        Ok(Some(OcspQuery { url, body }))
    }

    /// The `CertID` naming the signer certificate, hashed with `algorithm`.
    fn cert_id(&self, algorithm: ObjectIdentifier) -> Result<CertId, Error> {
        let name = self
            .issuer_name
            .to_der()
            .map_err(|_| fail("cannot encode the issuer name"))?;
        let key = self.issuer_key.subject_public_key.raw_bytes();
        let (name_hash, key_hash) = match algorithm {
            SHA_1 => (Sha1::digest(&name).to_vec(), Sha1::digest(key).to_vec()),
            SHA_256 => (Sha256::digest(&name).to_vec(), Sha256::digest(key).to_vec()),
            _ => return Err(fail("unsupported hash in the certificate id")),
        };
        let encode = |bytes: Vec<u8>| {
            OctetString::new(bytes).map_err(|_| fail("cannot encode the certificate id"))
        };
        Ok(CertId {
            hash_algorithm: AlgorithmIdentifierOwned {
                oid: algorithm,
                parameters: Some(
                    der::Any::encode_from(&Null).map_err(|_| fail("cannot encode the hash"))?,
                ),
            },
            issuer_name_hash: encode(name_hash)?,
            issuer_key_hash: encode(key_hash)?,
            serial_number: self.serial.clone(),
        })
    }

    /// Checks an OCSP response against the verified signer certificate:
    /// well formed, signed by the issuer, about this certificate, and "good".
    /// Needs no network and no clock, so it still works long after the
    /// certificates expire.
    pub fn check_revocation(&self, response: &[u8]) -> Result<Revocation, Error> {
        let parsed = OcspResponse::from_der(response).map_err(|_| fail("malformed response"))?;
        if parsed.response_status != OcspResponseStatus::Successful {
            return Err(fail("the responder did not answer successfully"));
        }
        let bytes = parsed
            .response_bytes
            .ok_or(fail("the response carries no answer"))?;
        if bytes.response_type != ID_PKIX_OCSP_BASIC {
            return Err(fail("unsupported response type"));
        }
        let basic_der = bytes.response.as_bytes();
        let basic = BasicOcspResponse::from_der(basic_der).map_err(|_| fail("malformed answer"))?;
        let data = &basic.tbs_response_data;

        // Only the issuer itself may answer: by key hash or by name.
        let issuer_key = self.issuer_key.subject_public_key.raw_bytes();
        let by_issuer = match &data.responder_id {
            ResponderId::ByKey(hash) => hash.as_bytes() == Sha1::digest(issuer_key).as_slice(),
            ResponderId::ByName(name) => *name == self.issuer_name,
        };
        if !by_issuer {
            return Err(fail(
                "the responder is not the issuer (delegated responders are not supported)",
            ));
        }

        // The signature covers the exact bytes of tbsResponseData.
        let tbs = SliceReader::new(basic_der)
            .and_then(|mut reader| {
                reader.sequence(|fields| {
                    let tbs = fields.tlv_bytes()?.to_vec();
                    while !fields.is_finished() {
                        fields.tlv_bytes()?;
                    }
                    Ok(tbs)
                })
            })
            .map_err(|_| fail("malformed answer"))?;
        let signature = basic
            .signature
            .as_bytes()
            .ok_or(fail("malformed signature"))?;
        if !ALL_VERIFICATION_ALGS
            .iter()
            .any(|alg| alg.verify_signature(issuer_key, &tbs, signature).is_ok())
        {
            return Err(fail("the signature does not verify"));
        }

        // The answer must be about this certificate.
        let single = data
            .responses
            .iter()
            .find(|single| self.names(&single.cert_id))
            .ok_or(fail("the answer is about another certificate"))?;
        match single.cert_status {
            CertStatus::Good(_) => {}
            CertStatus::Revoked(_) => return Err(fail("the certificate is REVOKED")),
            CertStatus::Unknown(_) => {
                return Err(fail("the responder does not know the certificate"));
            }
        }

        let this_update = single.this_update.0.to_unix_duration();
        let seconds_after_stamp = this_update.as_secs() as i64 - self.gen_time.as_secs() as i64;
        Ok(Revocation {
            produced_at: data.produced_at.0.to_date_time().to_string(),
            this_update: single.this_update.0.to_date_time().to_string(),
            next_update: single
                .next_update
                .as_ref()
                .map(|time| time.0.to_date_time().to_string()),
            covers_stamp: seconds_after_stamp >= 0,
            seconds_after_stamp,
        })
    }

    fn names(&self, id: &CertId) -> bool {
        self.cert_id(id.hash_algorithm.oid).is_ok_and(|expected| {
            expected.issuer_name_hash == id.issuer_name_hash
                && expected.issuer_key_hash == id.issuer_key_hash
                && expected.serial_number == id.serial_number
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify;

    const TOKEN: &[u8] = include_bytes!("fixtures/digicert.tst");
    const ROOT: &[u8] = include_bytes!("fixtures/digicert-root.der");
    /// The responder's answer for the signer certificate.
    const ANSWER: &[u8] = include_bytes!("fixtures/digicert.ocsp");
    /// The responder's answer for the intermediate above it.
    const OTHER_ANSWER: &[u8] = include_bytes!("fixtures/digicert-intermediate.ocsp");
    /// What `openssl ocsp -no_nonce` sends for the signer certificate.
    const OPENSSL_REQUEST: &[u8] = include_bytes!("fixtures/digicert-ocsp.req");

    fn verified() -> Verified {
        verify(TOKEN, &[ROOT.to_vec()]).unwrap()
    }

    fn message(result: Result<Revocation, Error>) -> &'static str {
        match result {
            Err(Error::Revocation(why)) => why,
            other => panic!("expected a revocation error, got {other:?}"),
        }
    }

    #[test]
    fn the_request_matches_what_openssl_sends() {
        let query = verified().ocsp_query().unwrap().unwrap();
        assert_eq!(query.url, "http://ocsp.digicert.com");
        assert_eq!(query.body, OPENSSL_REQUEST);
    }

    #[test]
    fn a_certificate_without_a_responder_gets_no_query() {
        let local = crate::timestamp::tests::recorded_request()
            .accept(crate::timestamp::tests::NOTE_REPLY)
            .unwrap();
        let ca = include_bytes!("fixtures/ca.der").to_vec();
        let verified = verify(local.der(), &[ca]).unwrap();
        assert!(verified.ocsp_query().unwrap().is_none());
    }

    #[test]
    fn a_genuine_answer_is_good_but_predates_the_stamp() {
        let revocation = verified().check_revocation(ANSWER).unwrap();
        assert_eq!(revocation.produced_at, "2026-12-06T00:02:02Z");
        assert_eq!(
            revocation.next_update.as_deref(),
            Some("2026-12-13T00:02:02Z")
        );
        // The token fixture was stamped at 16:43 the same day.
        assert!(!revocation.covers_stamp);
        assert!(revocation.seconds_after_stamp < 0);
    }

    #[test]
    fn an_answer_produced_after_the_stamp_covers_it() {
        let mut verified = verified();
        verified.gen_time -= std::time::Duration::from_secs(24 * 3600);
        let revocation = verified.check_revocation(ANSWER).unwrap();
        assert!(revocation.covers_stamp);
        assert!(revocation.seconds_after_stamp > 0);
    }

    #[test]
    fn an_answer_about_another_certificate_is_refused() {
        // Signed by the root, about the intermediate: not the signer's issuer.
        assert!(verified().check_revocation(OTHER_ANSWER).is_err());
    }

    #[test]
    fn a_changed_answer_is_refused() {
        let verified = verified();
        // Flip a bit in the signature (the last bytes before the end).
        let mut changed = ANSWER.to_vec();
        let at = changed.len() - 20;
        changed[at] ^= 1;
        assert_eq!(
            message(verified.check_revocation(&changed)),
            "the signature does not verify"
        );
        // Flip a bit in thisUpdate/producedAt: the signature no longer matches.
        let needle = b"261206000202Z";
        let at = ANSWER
            .windows(needle.len())
            .position(|window| window == needle)
            .unwrap();
        let mut changed = ANSWER.to_vec();
        changed[at + 4] ^= 1;
        assert_eq!(
            message(verified.check_revocation(&changed)),
            "the signature does not verify"
        );
    }

    #[test]
    fn junk_is_refused() {
        let verified = verified();
        assert!(verified.check_revocation(b"junk").is_err());
        assert!(verified.check_revocation(&ANSWER[..100]).is_err());
        // responseStatus tryLater with no body.
        assert!(
            verified
                .check_revocation(&[0x30, 0x03, 0x0A, 0x01, 0x03])
                .is_err()
        );
    }
}
