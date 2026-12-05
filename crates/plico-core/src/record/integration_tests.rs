//! End-to-end tests through the public API.

use std::io::Cursor;

use der::Decode;
use x509_tsp::TimeStampReq;

use crate::{
    CreateInput, RecordError, RecordMetadata, TimestampRequest, TimestampToken, append_timestamp,
    create, evidence, open,
};

const PASSWORD: &[u8] = b"an arbitrary user password";
const CHUNK: usize = 256 * 1024;
/// Container header, two key sections and the PAYLOAD section header.
const PAYLOAD_BODY: usize = 10 + (12 + 32) + (12 + 72) + 12;

// A record, a timestamp request over its commitment, and the replies of a
// throwaway OpenSSL timestamp authority.
const SAMPLE: &[u8] = include_bytes!("fixtures/sample.plico");
const SAMPLE_QUERY: &[u8] = include_bytes!("fixtures/sample.tsq");
const GRANTED: &[u8] = include_bytes!("fixtures/granted.tsr");
const REJECTED: &[u8] = include_bytes!("fixtures/rejected.tsr");
// A request and reply over the SHA-256 of the sample record's payload.
const CONTENT_QUERY: &[u8] = include_bytes!("fixtures/content.tsq");
const CONTENT_GRANTED: &[u8] = include_bytes!("fixtures/content.tsr");
const SAMPLE_PASSWORD: &[u8] = b"fixture password";
const SAMPLE_PAYLOAD: &[u8] = b"Plico fixture payload\n";

fn input() -> CreateInput {
    CreateInput {
        user: "Alice".into(),
        filename: "document.pdf".into(),
        media_type: "application/pdf".into(),
    }
}

fn make_record(payload: &[u8]) -> (Vec<u8>, RecordMetadata) {
    let mut record = Cursor::new(Vec::new());
    let metadata = create(&mut &payload[..], &mut record, PASSWORD, &input()).unwrap();
    (record.into_inner(), metadata)
}

fn recover(record: &[u8], password: &[u8]) -> Result<Vec<u8>, RecordError> {
    let mut payload = Vec::new();
    open(Cursor::new(record), password)?.extract(&mut payload)?;
    Ok(payload)
}

/// The request that produced the fixture replies.
fn sample_request(commitment: [u8; 32]) -> TimestampRequest {
    let query = TimeStampReq::from_der(SAMPLE_QUERY).unwrap();
    TimestampRequest::from_parts(commitment, query.nonce.unwrap())
}

fn sample_commitment() -> [u8; 32] {
    evidence(&mut Cursor::new(SAMPLE)).unwrap().commitment
}

#[test]
fn round_trip_across_chunk_boundaries() {
    let original: Vec<u8> = (0..CHUNK * 2 + 37).map(|i| i as u8).collect();
    let (record, created) = make_record(&original);

    let mut opened = open(Cursor::new(&record), PASSWORD).unwrap();
    assert_eq!(opened.metadata(), &created);
    assert_eq!(created.user, "Alice");
    assert_eq!(created.file_metadata.file_size, original.len() as u64);

    let mut recovered = Vec::new();
    opened.extract(&mut recovered).unwrap();
    assert_eq!(recovered, original);
}

#[test]
fn empty_and_exact_chunk_payloads_round_trip() {
    for length in [0, CHUNK * 2] {
        let original = vec![0xAB; length];
        let (record, _) = make_record(&original);

        assert_eq!(recover(&record, PASSWORD).unwrap(), original);
    }
}

#[test]
fn wrong_password_is_rejected() {
    let (record, _) = make_record(b"secret");

    assert!(matches!(
        recover(&record, b"incorrect password"),
        Err(RecordError::AuthenticationFailed)
    ));
}

#[test]
fn modified_payload_is_rejected() {
    let (mut record, _) = make_record(b"secret");
    // Skip the 16-byte nonce prefix to hit ciphertext.
    record[PAYLOAD_BODY + 16] ^= 0x01;

    assert!(matches!(
        recover(&record, PASSWORD),
        Err(RecordError::AuthenticationFailed)
    ));
}

#[test]
fn modified_metadata_is_rejected() {
    let (mut record, _) = make_record(b"secret");
    *record.last_mut().unwrap() ^= 0x01;

    assert!(matches!(
        open(Cursor::new(&record), PASSWORD),
        Err(RecordError::AuthenticationFailed)
    ));
}

#[test]
fn truncated_records_are_rejected() {
    let (record, _) = make_record(b"secret");

    for length in [
        0,
        5,
        10,
        40,
        PAYLOAD_BODY,
        PAYLOAD_BODY + 20,
        record.len() - 1,
    ] {
        assert!(
            matches!(
                evidence(&mut Cursor::new(&record[..length])),
                Err(RecordError::InvalidFormat(_))
            ),
            "length {length}"
        );
    }
}

#[test]
fn trailing_data_is_rejected() {
    let (mut record, _) = make_record(b"secret");
    record.push(0);

    assert!(matches!(
        evidence(&mut Cursor::new(&record)),
        Err(RecordError::InvalidFormat(_))
    ));
}

#[test]
fn oversized_section_length_is_rejected() {
    let (mut record, _) = make_record(b"");
    // An empty payload has a 32-byte body; METADATA's length follows its type and version.
    let length_at = PAYLOAD_BODY + 32 + 4;
    record[length_at..length_at + 8].copy_from_slice(&u64::MAX.to_be_bytes());

    assert!(matches!(
        evidence(&mut Cursor::new(&record)),
        Err(RecordError::InvalidFormat("invalid section length"))
    ));
}

#[test]
fn overlong_user_is_refused_before_writing() {
    let mut record = Cursor::new(Vec::new());
    let details = CreateInput {
        user: "a".repeat(1025),
        ..input()
    };

    let result = create(&mut &b""[..], &mut record, PASSWORD, &details);

    assert!(matches!(result, Err(RecordError::InvalidInput(_))));
    assert!(record.into_inner().is_empty());
}

#[test]
fn timestamp_is_appended_and_record_still_extracts() {
    let commitment = sample_commitment();
    let token = sample_request(commitment).accept(GRANTED).unwrap();

    let mut record = Cursor::new(SAMPLE.to_vec());
    append_timestamp(&mut record, &token).unwrap();
    let record = record.into_inner();

    let found = evidence(&mut Cursor::new(&record)).unwrap();
    assert_eq!(found.commitment, commitment);
    assert_eq!(found.tokens.len(), 1);
    assert_eq!(
        recover(&record, b"fixture password").unwrap(),
        b"Plico fixture payload\n"
    );
}

#[test]
fn token_for_another_record_is_not_appended() {
    let token = sample_request(sample_commitment()).accept(GRANTED).unwrap();
    let (other, _) = make_record(b"another record");
    let mut other = Cursor::new(other);

    assert!(matches!(
        append_timestamp(&mut other, &token),
        Err(RecordError::Timestamp(_))
    ));
}

#[test]
fn mismatched_and_refused_replies_are_rejected() {
    let commitment = sample_commitment();

    let wrong_hash = sample_request([0; 32]).accept(GRANTED);
    assert!(matches!(
        wrong_hash,
        Err(RecordError::Timestamp("token covers a different hash"))
    ));

    // A fresh request carries a different random nonce.
    let wrong_nonce = TimestampRequest::new(commitment).unwrap().accept(GRANTED);
    assert!(matches!(
        wrong_nonce,
        Err(RecordError::Timestamp("token nonce does not match"))
    ));

    let refused = sample_request(commitment).accept(REJECTED);
    assert!(matches!(
        refused,
        Err(RecordError::Timestamp("authority refused the request"))
    ));

    let garbage = sample_request(commitment).accept(b"not a reply");
    assert!(matches!(
        garbage,
        Err(RecordError::Timestamp("malformed response"))
    ));
}

fn content_token() -> TimestampToken {
    let hash = open(Cursor::new(SAMPLE), SAMPLE_PASSWORD)
        .unwrap()
        .metadata()
        .file_metadata
        .file_hash;
    let query = TimeStampReq::from_der(CONTENT_QUERY).unwrap();
    TimestampRequest::from_parts(hash, query.nonce.unwrap())
        .accept(CONTENT_GRANTED)
        .unwrap()
}

/// The sample record with `count` content timestamps appended.
fn with_content_timestamps(count: usize) -> Vec<u8> {
    let token = content_token();
    let mut opened = open(Cursor::new(SAMPLE), SAMPLE_PASSWORD).unwrap();
    let mut record = Cursor::new(SAMPLE.to_vec());
    for _ in 0..count {
        opened
            .append_content_timestamp(&mut record, &token)
            .unwrap();
    }
    record.into_inner()
}

#[test]
fn content_timestamp_is_stored_encrypted_and_read_back() {
    let record = with_content_timestamps(1);
    let token = content_token();

    let opened = open(Cursor::new(&record), SAMPLE_PASSWORD).unwrap();
    assert_eq!(opened.content_timestamp_count(), 1);
    assert_eq!(opened.evidence_count(), 0);
    assert_eq!(
        opened.content_timestamps().unwrap(),
        std::slice::from_ref(&token.der)
    );

    // Neither the token nor the plaintext hash is readable without the password.
    let hash = token.hash;
    assert!(token.der.windows(32).any(|window| window == hash));
    assert!(!record.windows(32).any(|window| window == hash));

    assert_eq!(recover(&record, SAMPLE_PASSWORD).unwrap(), SAMPLE_PAYLOAD);
    let found = evidence(&mut Cursor::new(&record)).unwrap();
    assert_eq!(found.commitment, sample_commitment());
    assert!(found.tokens.is_empty());
}

#[test]
fn modified_content_timestamp_is_rejected_without_blocking_extraction() {
    let mut record = with_content_timestamps(1);
    *record.last_mut().unwrap() ^= 0x01;

    let opened = open(Cursor::new(&record), SAMPLE_PASSWORD).unwrap();
    assert!(matches!(
        opened.content_timestamps(),
        Err(RecordError::AuthenticationFailed)
    ));
    assert_eq!(recover(&record, SAMPLE_PASSWORD).unwrap(), SAMPLE_PAYLOAD);
}

#[test]
fn content_timestamp_must_match_the_content_and_the_record() {
    // A token over the record commitment is not a token over the content.
    let package = sample_request(sample_commitment()).accept(GRANTED).unwrap();
    let mut sample = open(Cursor::new(SAMPLE), SAMPLE_PASSWORD).unwrap();
    let mut destination = Cursor::new(SAMPLE.to_vec());
    assert!(matches!(
        sample.append_content_timestamp(&mut destination, &package),
        Err(RecordError::Timestamp("token covers a different hash"))
    ));

    // The right token, but another record as destination.
    let (other, _) = make_record(SAMPLE_PAYLOAD);
    let mut other = Cursor::new(other);
    assert!(matches!(
        sample.append_content_timestamp(&mut other, &content_token()),
        Err(RecordError::Timestamp("destination is a different record"))
    ));
    assert_eq!(destination.into_inner(), SAMPLE);
}

#[test]
fn both_kinds_of_timestamp_can_be_mixed() {
    let package = sample_request(sample_commitment()).accept(GRANTED).unwrap();
    let mut record = Cursor::new(with_content_timestamps(1));
    append_timestamp(&mut record, &package).unwrap();
    open(Cursor::new(SAMPLE), SAMPLE_PASSWORD)
        .unwrap()
        .append_content_timestamp(&mut record, &content_token())
        .unwrap();
    let record = record.into_inner();

    let opened = open(Cursor::new(&record), SAMPLE_PASSWORD).unwrap();
    assert_eq!(opened.content_timestamps().unwrap().len(), 2);
    assert_eq!(opened.evidence_count(), 1);
}

#[test]
fn timestamp_limit_counts_both_kinds() {
    let mut record = Cursor::new(with_content_timestamps(64));
    let package = sample_request(sample_commitment()).accept(GRANTED).unwrap();

    assert!(matches!(
        append_timestamp(&mut record, &package),
        Err(RecordError::Timestamp("record holds too many tokens"))
    ));
}
