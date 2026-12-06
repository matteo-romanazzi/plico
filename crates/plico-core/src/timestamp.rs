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
use der::asn1::{Any, Int, ObjectIdentifier, OctetString};
use der::{Decode, Encode, Reader, SliceReader, Tag, Tagged};
use x509_cert::spki::AlgorithmIdentifierOwned;
use x509_tsp::{MessageImprint, TimeStampReq, TspVersion};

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
        Ok(format_time(info.gen_time))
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

fn imprint_matches(info: &Tst, hash: &[u8; 32]) -> bool {
    info.hash_algorithm == SHA_256 && info.hash == hash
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

/// The parts of a `TSTInfo` we use.
///
/// Read by hand because the structure in `x509-tsp` rejects tokens that real
/// authorities issue: a `genTime` with fractional seconds (Microsoft) and
/// policy identifiers it cannot decode (Apple). Policy, serial number, accuracy
/// and the other optional fields are skipped unread.
pub(crate) struct Tst {
    pub hash_algorithm: ObjectIdentifier,
    pub hash: Vec<u8>,
    pub nonce: Option<Int>,
    /// Whole seconds since the Unix epoch; fractions are dropped.
    pub gen_time: std::time::Duration,
}

pub(crate) fn token_info(token: &[u8]) -> der::Result<Tst> {
    parse_tst(&signed_parts(token)?.1)
}

fn parse_tst(bytes: &[u8]) -> der::Result<Tst> {
    let bad = || der::Error::from(der::ErrorKind::Failed);
    let mut reader = SliceReader::new(bytes)?;

    let tst = reader.sequence(|fields| {
        fields.tlv_bytes()?; // version
        fields.tlv_bytes()?; // policy
        let imprint = MessageImprint::from_der(fields.tlv_bytes()?)?;
        fields.tlv_bytes()?; // serial number
        let time = Any::from_der(fields.tlv_bytes()?)?;
        if time.tag() != Tag::GeneralizedTime {
            return Err(bad());
        }
        let gen_time = parse_gen_time(time.value()).ok_or_else(bad)?;

        // Optional fields. Only an INTEGER at this level is the nonce:
        // accuracy is a SEQUENCE and ordering a BOOLEAN.
        let mut nonce = None;
        while !fields.is_finished() {
            let field = Any::decode(fields)?;
            if field.tag() == Tag::Integer {
                nonce = Some(field.decode_as::<Int>()?);
            }
        }
        Ok(Tst {
            hash_algorithm: imprint.hash_algorithm.oid,
            hash: imprint.hashed_message.as_bytes().to_vec(),
            nonce,
            gen_time,
        })
    })?;
    reader.finish(tst)
}

/// `YYYYMMDDHHMMSS[.fraction]Z`, as RFC 3161 allows, to whole seconds.
fn parse_gen_time(text: &[u8]) -> Option<std::time::Duration> {
    let text = text.strip_suffix(b"Z")?;
    let (whole, fraction) = match text.iter().position(|&b| b == b'.') {
        Some(at) => (&text[..at], Some(&text[at + 1..])),
        None => (text, None),
    };
    if whole.len() != 14 || !whole.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if fraction.is_some_and(|f| f.is_empty() || !f.iter().all(u8::is_ascii_digit)) {
        return None;
    }
    let number = |from: usize, to: usize| -> i64 {
        whole[from..to]
            .iter()
            .fold(0, |total, digit| total * 10 + i64::from(digit - b'0'))
    };
    let (year, month, day) = (number(0, 4), number(4, 6), number(6, 8));
    let (hour, minute, second) = (number(8, 10), number(10, 12), number(12, 14));
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let seconds = days * 86_400 + hour * 3600 + minute * 60 + second;
    u64::try_from(seconds)
        .ok()
        .map(std::time::Duration::from_secs)
}

/// Days since 1970-01-01 (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// `YYYY-MM-DDThh:mm:ssZ`.
pub(crate) fn format_time(time: std::time::Duration) -> String {
    let seconds = time.as_secs() as i64;
    let (days, rest) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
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
    fn reads_times_with_fractions_and_formats_them() {
        let at = |text: &str| parse_gen_time(text.as_bytes()).map(format_time);
        assert_eq!(
            at("20261206194713Z").as_deref(),
            Some("2026-12-06T19:47:13Z")
        );
        // Microsoft sends fractions; they are dropped, not rounded.
        assert_eq!(
            at("20261206194713.9876543Z").as_deref(),
            Some("2026-12-06T19:47:13Z")
        );
        assert_eq!(
            at("20240229235959Z").as_deref(),
            Some("2024-02-29T23:59:59Z")
        );
        assert_eq!(
            at("19700101000000Z").as_deref(),
            Some("1970-01-01T00:00:00Z")
        );
        for bad in [
            "20261206194713",
            "2026120619471Z",
            "20261306194713Z",
            "20261206194713.Z",
            "20261206194713+0100",
            "2026120619471xZ",
        ] {
            assert_eq!(at(bad), None, "{bad}");
        }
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
