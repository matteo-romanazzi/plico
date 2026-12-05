//! RFC 3161 timestamp requests and replies.
//!
//! The caller sends [`TimestampRequest::to_der`] to a timestamp authority and
//! hands the reply to [`TimestampRequest::accept`].
//!
//! **The authority's signature and certificates are not verified here.** Only
//! the reply's status, hash and nonce are checked.

use std::io::{Read, Seek};

use cms::content_info::ContentInfo;
use cms::signed_data::SignedData;
use der::asn1::{Int, ObjectIdentifier, OctetString};
use der::{Decode, Encode, Reader, SliceReader};
use x509_cert::spki::AlgorithmIdentifierOwned;
use x509_tsp::{MessageImprint, TimeStampReq, TspVersion, TstInfo};

use crate::api::RecordError;
use crate::crypto::help_random;
use crate::record::layout::Layout;
use crate::record::section_header::SectionType;

const SHA_256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const TST_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");

/// A package timestamp as stored in a record.
#[derive(Debug)]
pub struct PackageTimestamp {
    /// The SHA-256 the token has to cover: the record up to the token, without
    /// the key sections.
    pub hash: [u8; 32],
    /// The stored DER token, unverified.
    pub token: Vec<u8>,
}

/// Reads the package timestamps, in file order. No password is needed, so the
/// manifest is not checked: a removed latest round goes unnoticed. The payload
/// is read once to compute its hash.
pub fn evidence<R: Read + Seek>(reader: &mut R) -> Result<Vec<PackageTimestamp>, RecordError> {
    let layout = Layout::scan(reader)?;

    let payload_hash = layout.read_payload_hash(reader)?;

    layout
        .attachments
        .iter()
        .filter(|section| section.header.section_type == SectionType::Evidence)
        .map(|section| {
            Ok(PackageTimestamp {
                hash: layout.package_hash(reader, &payload_hash, section.offset, &[])?,
                token: section.package_token().to_vec(),
            })
        })
        .collect()
}

/// A pending request for a timestamp over one SHA-256 hash.
#[derive(Debug)]
pub struct TimestampRequest {
    hash: [u8; 32],
    nonce: Int,
}

/// A token whose hash and nonce matched the request. Its signature is unverified.
#[derive(Debug)]
pub struct TimestampToken {
    pub(crate) hash: [u8; 32],
    pub(crate) der: Vec<u8>,
}

impl TimestampRequest {
    pub fn new(hash: [u8; 32]) -> Result<Self, RecordError> {
        let mut nonce = help_random::generate::<8>()?;
        // Keep the INTEGER positive and exactly eight bytes long.
        nonce[0] = (nonce[0] & 0x7f) | 0x40;
        let nonce = Int::new(&nonce).map_err(|_| RecordError::Timestamp("cannot encode nonce"))?;

        Ok(Self { hash, nonce })
    }

    /// Rebuilds a request with a known nonce, to replay recorded replies.
    #[cfg(test)]
    pub(crate) fn from_parts(hash: [u8; 32], nonce: Int) -> Self {
        Self { hash, nonce }
    }

    /// The DER `TimeStampReq`, asking the authority to include its certificate.
    pub fn to_der(&self) -> Result<Vec<u8>, RecordError> {
        let error = |_| RecordError::Timestamp("cannot encode request");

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
    pub fn accept(&self, response: &[u8]) -> Result<TimestampToken, RecordError> {
        let (status, token) =
            split_response(response).map_err(|_| RecordError::Timestamp("malformed response"))?;

        // 0 = granted, 1 = granted with modifications.
        if status > 1 {
            return Err(RecordError::Timestamp("authority refused the request"));
        }
        let token = token.ok_or(RecordError::Timestamp("response carries no token"))?;

        let info = token_info(token).map_err(|_| RecordError::Timestamp("malformed token"))?;
        if !imprint_matches(&info, &self.hash) {
            return Err(RecordError::Timestamp("token covers a different hash"));
        }
        if info.nonce.as_ref() != Some(&self.nonce) {
            return Err(RecordError::Timestamp("token nonce does not match"));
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

/// Whether a DER token is well formed and covers this SHA-256 hash.
pub(crate) fn token_covers(token: &[u8], hash: &[u8; 32]) -> bool {
    token_info(token).is_ok_and(|info| imprint_matches(&info, hash))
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

fn token_info(token: &[u8]) -> der::Result<TstInfo> {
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
        .ok_or_else(unexpected)?
        .decode_as()?;

    TstInfo::from_der(encapsulated.as_bytes())
}
