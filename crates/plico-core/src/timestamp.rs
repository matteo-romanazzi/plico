//! RFC 3161 timestamp requests and replies.
//!
//! The caller sends [`TimestampRequest::to_der`] to a timestamp authority and
//! hands the reply to [`TimestampRequest::accept`].
//!
//! **The authority's signature and certificates are not verified here.** Only
//! the reply's status, hash and nonce are checked.

use std::io::{Read, Seek, SeekFrom, Write};

use cms::content_info::ContentInfo;
use cms::signed_data::SignedData;
use der::asn1::{Int, ObjectIdentifier, OctetString};
use der::{Decode, Encode, Reader, SliceReader};
use x509_cert::spki::AlgorithmIdentifierOwned;
use x509_tsp::{MessageImprint, TimeStampReq, TspVersion, TstInfo};

use crate::api::RecordError;
use crate::crypto::{help_random, help_sha256};
use crate::record::layout::{EVIDENCE_RFC3161, Layout, MAX_EVIDENCE_BODY, MAX_EVIDENCE_SECTIONS};
use crate::record::section_header::{SectionHeader, SectionType};

const SHA_256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const TST_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");

/// What a record offers to, and holds from, timestamp authorities.
#[derive(Debug)]
pub struct Evidence {
    /// SHA-256 of the record up to the end of METADATA.
    pub commitment: [u8; 32],
    /// Stored DER timestamp tokens, unverified.
    pub tokens: Vec<Vec<u8>>,
}

/// Reads the commitment and stored tokens. No password is needed.
pub fn evidence<R: Read + Seek>(reader: &mut R) -> Result<Evidence, RecordError> {
    let layout = Layout::scan(reader)?;
    let commitment = commitment(reader, layout.core_length)?;

    Ok(Evidence {
        commitment,
        tokens: layout.evidence,
    })
}

/// Appends a token as a new EVIDENCE section. No password is needed.
///
/// The record is modified in place; work on a copy if a failed write must not
/// damage the original.
pub fn append_timestamp<F: Read + Write + Seek>(
    record: &mut F,
    token: &TimestampToken,
) -> Result<(), RecordError> {
    let layout = Layout::scan(record)?;

    if commitment(record, layout.core_length)? != token.commitment {
        return Err(RecordError::Timestamp(
            "token belongs to a different record",
        ));
    }
    if layout.evidence.len() >= MAX_EVIDENCE_SECTIONS {
        return Err(RecordError::Timestamp("record holds too many tokens"));
    }

    let header = SectionHeader {
        section_type: SectionType::Evidence,
        section_version: 1,
        body_length: token.der.len() as u64 + 2,
    };
    if header.body_length > MAX_EVIDENCE_BODY {
        return Err(RecordError::Timestamp("token is too large"));
    }

    record.seek(SeekFrom::End(0))?;
    record.write_all(&header.to_bytes())?;
    record.write_all(&EVIDENCE_RFC3161.to_be_bytes())?;
    record.write_all(&token.der)?;
    record.flush()?;

    Ok(())
}

fn commitment<R: Read + Seek>(reader: &mut R, length: u64) -> Result<[u8; 32], RecordError> {
    reader.seek(SeekFrom::Start(0))?;
    Ok(help_sha256::hash_reader(&mut reader.by_ref().take(length))?)
}

/// A pending request for a timestamp over one record commitment.
#[derive(Debug)]
pub struct TimestampRequest {
    commitment: [u8; 32],
    nonce: Int,
}

/// A token whose hash and nonce matched the request. Its signature is unverified.
#[derive(Debug)]
pub struct TimestampToken {
    commitment: [u8; 32],
    der: Vec<u8>,
}

impl TimestampRequest {
    pub fn new(commitment: [u8; 32]) -> Result<Self, RecordError> {
        let mut nonce = help_random::generate::<8>()?;
        // Keep the INTEGER positive and exactly eight bytes long.
        nonce[0] = (nonce[0] & 0x7f) | 0x40;
        let nonce = Int::new(&nonce).map_err(|_| RecordError::Timestamp("cannot encode nonce"))?;

        Ok(Self { commitment, nonce })
    }

    /// Rebuilds a request with a known nonce, to replay recorded replies.
    #[cfg(test)]
    pub(crate) fn from_parts(commitment: [u8; 32], nonce: Int) -> Self {
        Self { commitment, nonce }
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
                hashed_message: OctetString::new(self.commitment.to_vec()).map_err(error)?,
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
        let imprint = &info.message_imprint;

        if imprint.hash_algorithm.oid != SHA_256
            || imprint.hashed_message.as_bytes() != self.commitment
        {
            return Err(RecordError::Timestamp("token covers a different hash"));
        }
        if info.nonce.as_ref() != Some(&self.nonce) {
            return Err(RecordError::Timestamp("token nonce does not match"));
        }

        Ok(TimestampToken {
            commitment: self.commitment,
            der: token.to_vec(),
        })
    }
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
