//! RFC 3161 timestamp requests and replies.
//!
//! The caller sends [`TimestampRequest::to_der`] to a timestamp authority and
//! hands the reply to [`TimestampRequest::accept`].
//!
//! **The authority's signature and certificates are not verified here**; see
//! `verify.rs`. Only
//! the reply's status, hash and nonce are checked.

use cms::content_info::ContentInfo;
use cms::signed_data::SignedData;
use der::asn1::{Int, ObjectIdentifier, OctetString};
use der::{Decode, Encode, Reader, SliceReader};
use x509_cert::spki::AlgorithmIdentifierOwned;
use x509_tsp::{MessageImprint, TimeStampReq, TspVersion, TstInfo};

use crate::Error;
use crate::random;

const SHA_256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const TST_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");

/// A pending request for a timestamp over one SHA-256 hash.
#[derive(Debug)]
pub struct TimestampRequest {
    hash: [u8; 32],
    nonce: Int,
}

/// A token whose hash and nonce matched the request. Its signature is unverified.
#[derive(Debug)]
pub struct TimestampToken {
    hash: [u8; 32],
    der: Vec<u8>,
}

impl TimestampToken {
    /// The SHA-256 hash the token covers.
    pub fn hash(&self) -> &[u8; 32] {
        &self.hash
    }

    /// The token exactly as the authority sent it.
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// Reads a stored token, checking that it covers `hash`. The signature is
    /// not verified.
    pub fn from_der(der: &[u8], hash: [u8; 32]) -> Result<Self, Error> {
        let info = token_info(der).map_err(|_| Error::Timestamp("malformed token"))?;
        if !imprint_matches(&info, &hash) {
            return Err(Error::Timestamp("token covers a different hash"));
        }
        Ok(Self {
            hash,
            der: der.to_vec(),
        })
    }

    /// The time the authority claims, as `YYYY-MM-DDThh:mm:ssZ`. Unverified.
    pub fn gen_time(&self) -> Result<String, Error> {
        let info = token_info(&self.der).map_err(|_| Error::Timestamp("malformed token"))?;
        Ok(info.gen_time.to_date_time().to_string())
    }
}

impl TimestampRequest {
    pub fn new(hash: [u8; 32]) -> Result<Self, Error> {
        let mut nonce = random::generate::<8>()?;
        // Keep the INTEGER positive and exactly eight bytes long.
        nonce[0] = (nonce[0] & 0x7f) | 0x40;
        let nonce = Int::new(&nonce).map_err(|_| Error::Timestamp("cannot encode nonce"))?;

        Ok(Self { hash, nonce })
    }

    /// Rebuilds a request with a known nonce, to replay recorded replies.
    #[cfg(test)]
    fn from_parts(hash: [u8; 32], nonce: Int) -> Self {
        Self { hash, nonce }
    }

    /// The DER `TimeStampReq`, asking the authority to include its certificate.
    pub fn to_der(&self) -> Result<Vec<u8>, Error> {
        let error = |_| Error::Timestamp("cannot encode request");

        TimeStampReq {
            version: TspVersion::V1,
            message_imprint: MessageImprint {
                hash_algorithm: AlgorithmIdentifierOwned {
                    oid: SHA_256,
                    parameters: None,
                },
                hashed_message: OctetString::new(self.hash.to_vec()).map_err(error)?,
            },
            req_policy: None,
            nonce: Some(self.nonce.clone()),
            cert_req: true,
            extensions: None,
        }
        .to_der()
        .map_err(error)
    }

    /// Checks a DER `TimeStampResp`: granted status, matching hash and nonce.
    pub fn accept(&self, response: &[u8]) -> Result<TimestampToken, Error> {
        let (status, token) =
            split_response(response).map_err(|_| Error::Timestamp("malformed response"))?;

        // 0 = granted, 1 = granted with modifications.
        if status > 1 {
            return Err(Error::Timestamp("authority refused the request"));
        }
        let token = token.ok_or(Error::Timestamp("response carries no token"))?;

        let info = token_info(token).map_err(|_| Error::Timestamp("malformed token"))?;
        if !imprint_matches(&info, &self.hash) {
            return Err(Error::Timestamp("token covers a different hash"));
        }
        if info.nonce.as_ref() != Some(&self.nonce) {
            return Err(Error::Timestamp("token nonce does not match"));
        }

        Ok(TimestampToken {
            hash: self.hash,
            der: token.to_vec(),
        })
    }
}

fn imprint_matches(info: &TstInfo, hash: &[u8; 32]) -> bool {
    let imprint = &info.message_imprint;
    imprint.hash_algorithm.oid == SHA_256 && imprint.hashed_message.as_bytes() == hash
}

/// Splits a response into its status and the token's original bytes.
fn split_response(response: &[u8]) -> der::Result<(u8, Option<&[u8]>)> {
    let mut reader = SliceReader::new(response)?;

    let (status_info, token) = reader.sequence(|fields| {
        let status_info = fields.tlv_bytes()?;
        let token = if fields.is_finished() {
            None
        } else {
            Some(fields.tlv_bytes()?)
        };
        Ok((status_info, token))
    })?;

    let status = SliceReader::new(status_info)?.sequence(|fields| {
        let status = u8::decode(fields)?;
        while !fields.is_finished() {
            fields.tlv_bytes()?;
        }
        Ok(status)
    })?;

    reader.finish((status, token))
}

/// The CMS structure of a token and the DER of its `TSTInfo`, which is what the
/// authority signed.
pub(crate) fn signed_parts(token: &[u8]) -> der::Result<(SignedData, Vec<u8>)> {
    let unexpected = || der::Error::from(der::ErrorKind::Failed);

    let content = ContentInfo::from_der(token)?;
    if content.content_type != SIGNED_DATA {
        return Err(unexpected());
    }

    let signed: SignedData = content.content.decode_as()?;
    if signed.encap_content_info.econtent_type != TST_INFO {
        return Err(unexpected());
    }

    let encapsulated: OctetString = signed
        .encap_content_info
        .econtent
        .clone()
        .ok_or_else(unexpected)?
        .decode_as()?;

    Ok((signed, encapsulated.as_bytes().to_vec()))
}

pub(crate) fn token_info(token: &[u8]) -> der::Result<TstInfo> {
    TstInfo::from_der(&signed_parts(token)?.1)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub const NOTE: &[u8] = include_bytes!("fixtures/note.txt");
    pub const NOTE_QUERY: &[u8] = include_bytes!("fixtures/note.tsq");
    pub const NOTE_REPLY: &[u8] = include_bytes!("fixtures/note.tsr");
    const REJECTED: &[u8] = include_bytes!("fixtures/rejected.tsr");

    /// The request that OpenSSL made, so its recorded reply can be replayed.
    pub fn recorded_request() -> TimestampRequest {
        let query = TimeStampReq::from_der(NOTE_QUERY).unwrap();
        TimestampRequest::from_parts(crate::sha256::hash_bytes(NOTE), query.nonce.unwrap())
    }

    #[test]
    fn request_matches_what_openssl_asks_for() {
        let query = TimeStampReq::from_der(NOTE_QUERY).unwrap();
        assert_eq!(
            query.message_imprint.hashed_message.as_bytes(),
            &crate::sha256::hash_bytes(NOTE)
        );
        let der = recorded_request().to_der().unwrap();
        let ours = TimeStampReq::from_der(&der).unwrap();
        assert_eq!(ours.nonce, query.nonce);
        assert!(ours.cert_req);
    }

    #[test]
    fn accepts_the_granted_reply() {
        let token = recorded_request().accept(NOTE_REPLY).unwrap();
        assert_eq!(token.hash(), &crate::sha256::hash_bytes(NOTE));
        let time = token.gen_time().unwrap();
        assert!(time.ends_with('Z') && time.len() == 20, "{time}");
    }

    #[test]
    fn refuses_other_replies() {
        let fresh = TimestampRequest::new(crate::sha256::hash_bytes(NOTE)).unwrap();
        assert!(fresh.accept(NOTE_REPLY).is_err(), "nonce differs");

        let other = TimestampRequest::from_parts(
            [0; 32],
            TimeStampReq::from_der(NOTE_QUERY).unwrap().nonce.unwrap(),
        );
        assert!(other.accept(NOTE_REPLY).is_err(), "hash differs");

        assert!(recorded_request().accept(REJECTED).is_err());
        assert!(recorded_request().accept(b"junk").is_err());
        assert!(recorded_request().accept(&NOTE_REPLY[..40]).is_err());
    }
}
