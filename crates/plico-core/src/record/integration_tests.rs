//! End-to-end tests through the public API.

use std::cell::Cell;
use std::io::{self, Cursor, Read, Seek, SeekFrom};

use der::Decode;
use x509_tsp::TimeStampReq;

use crate::record::layout::Layout;
use crate::{
    Attachment, AttachmentKind, AttachmentState, CreateInput, RecordError, RecordMetadata,
    TimestampRequest, TimestampToken, create, evidence, open,
};

use AttachmentState::{Altered, Mismatched, Missing, Present, Unlisted};

const PASSWORD: &[u8] = b"an arbitrary user password";
const CHUNK: usize = 256 * 1024;
/// A MANIFEST section that lists nothing.
const EMPTY_MANIFEST: usize = 12 + 40;
/// Container header, two key sections and the PAYLOAD section header.
const PAYLOAD_BODY: usize = 10 + (12 + 32) + (12 + 72) + 12;

// A record, a timestamp request, and the replies of a throwaway OpenSSL
// timestamp authority.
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

/// The hash in the request that produced the fixture replies.
fn sample_hash() -> [u8; 32] {
    let query = TimeStampReq::from_der(SAMPLE_QUERY).unwrap();
    let imprint = query.message_imprint.hashed_message;
    imprint.as_bytes().try_into().unwrap()
}

/// The request that produced the fixture replies, over another hash if asked.
fn sample_request(hash: [u8; 32]) -> TimestampRequest {
    let query = TimeStampReq::from_der(SAMPLE_QUERY).unwrap();
    TimestampRequest::from_parts(hash, query.nonce.unwrap())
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
    let last_of_metadata = record.len() - EMPTY_MANIFEST - 1;
    record[last_of_metadata] ^= 0x01;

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
fn mismatched_and_refused_replies_are_rejected() {
    let hash = sample_hash();
    assert!(sample_request(hash).accept(GRANTED).is_ok());

    let wrong_hash = sample_request([0; 32]).accept(GRANTED);
    assert!(matches!(
        wrong_hash,
        Err(RecordError::Timestamp("token covers a different hash"))
    ));

    // A fresh request carries a different random nonce.
    let wrong_nonce = TimestampRequest::new(hash).unwrap().accept(GRANTED);
    assert!(matches!(
        wrong_nonce,
        Err(RecordError::Timestamp("token nonce does not match"))
    ));

    let refused = sample_request(hash).accept(REJECTED);
    assert!(matches!(
        refused,
        Err(RecordError::Timestamp("authority refused the request"))
    ));

    let garbage = sample_request(hash).accept(b"not a reply");
    assert!(matches!(
        garbage,
        Err(RecordError::Timestamp("malformed response"))
    ));
}

fn content_token() -> TimestampToken {
    let opened = open(Cursor::new(SAMPLE), SAMPLE_PASSWORD).unwrap();
    let hash = opened.metadata().file_metadata.file_hash;
    let query = TimeStampReq::from_der(CONTENT_QUERY).unwrap();
    TimestampRequest::from_parts(hash, query.nonce.unwrap())
        .accept(CONTENT_GRANTED)
        .unwrap()
}

/// A token over `hash`, made by rewriting the hash inside a recorded
/// one. Its signature no longer matches, which nothing here checks.
fn token_over(hash: [u8; 32]) -> TimestampToken {
    let old = sample_hash();
    let mut token = sample_request(old).accept(GRANTED).unwrap();
    let at = token.der.windows(32).position(|w| w == old).unwrap();
    token.der[at..at + 32].copy_from_slice(&hash);
    token.hash = hash;
    token
}

fn add_round(record: &[u8]) -> Vec<u8> {
    let mut opened = open(Cursor::new(record), SAMPLE_PASSWORD).unwrap();
    let pending = opened.begin_timestamp(&content_token()).unwrap();
    let package = token_over(pending.package_hash());
    let mut destination = Cursor::new(record.to_vec());
    opened
        .finish_timestamp(pending, &package, &mut destination)
        .unwrap();
    destination.into_inner()
}

fn check(record: &[u8]) -> Vec<Attachment> {
    let mut opened = open(Cursor::new(record), SAMPLE_PASSWORD).unwrap();
    opened.check_attachments().unwrap()
}

fn states(record: &[u8]) -> Vec<AttachmentState> {
    check(record).iter().map(|a| a.state).collect()
}

/// Splits a record into what precedes the attachments, each attachment, and the
/// manifest.
fn split(record: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>, Vec<u8>) {
    let layout = Layout::scan(&mut Cursor::new(record)).unwrap();
    let manifest_at = layout.manifest_offset as usize;
    let first = layout.attachments.first();
    let start = first.map_or(manifest_at, |s| s.offset as usize);
    let sections = layout
        .attachments
        .iter()
        .map(|s| record[s.offset as usize..][..12 + s.body.len()].to_vec())
        .collect();

    (
        record[..start].to_vec(),
        sections,
        record[manifest_at..].to_vec(),
    )
}

fn join(head: &[u8], sections: &[Vec<u8>], manifest: &[u8]) -> Vec<u8> {
    [head, &sections.concat(), manifest].concat()
}

#[test]
fn a_new_record_lists_no_attachments() {
    assert!(check(SAMPLE).is_empty());
    assert!(evidence(&mut Cursor::new(SAMPLE)).unwrap().is_empty());
}

#[test]
fn a_round_stores_both_tokens_and_lists_them() {
    let record = add_round(SAMPLE);
    let content = content_token();

    let report = check(&record);
    assert_eq!(states(&record), [Present, Present]);
    assert_eq!(report[0].kind, AttachmentKind::ContentTimestamp);
    assert_eq!(report[1].kind, AttachmentKind::PackageTimestamp);
    assert_ne!(report[0].id, report[1].id);

    let opened = open(Cursor::new(&record), SAMPLE_PASSWORD).unwrap();
    assert_eq!(
        opened.content_timestamps().unwrap(),
        std::slice::from_ref(&content.der)
    );

    // Neither the content token nor the plaintext hash is readable.
    let hash = content.hash;
    assert!(content.der.windows(32).any(|w| w == hash));
    assert!(!record.windows(32).any(|w| w == hash));

    assert_eq!(recover(&record, SAMPLE_PASSWORD).unwrap(), SAMPLE_PAYLOAD);
    assert_eq!(evidence(&mut Cursor::new(&record)).unwrap().len(), 1);
}

#[test]
fn rounds_accumulate() {
    let record = add_round(&add_round(SAMPLE));

    assert_eq!(states(&record), [Present; 4]);
    let found = evidence(&mut Cursor::new(&record)).unwrap();
    assert_ne!(found[0].hash, found[1].hash);
}

#[test]
fn removed_altered_and_unlisted_attachments_are_reported() {
    let (head, sections, manifest) = split(&add_round(SAMPLE));

    // Without the content token, the package token no longer matches either.
    let removed = join(&head, &sections[1..], &manifest);
    assert_eq!(states(&removed), [Missing, Mismatched]);
    assert_eq!(states(&join(&head, &[], &manifest)), [Missing, Missing]);

    let mut changed = sections.clone();
    *changed[0].last_mut().unwrap() ^= 0x01;
    let altered = join(&head, &changed, &manifest);
    assert_eq!(states(&altered), [Altered, Mismatched]);
    assert_eq!(recover(&altered, SAMPLE_PASSWORD).unwrap(), SAMPLE_PAYLOAD);

    let swapped = [sections[1].clone(), sections[0].clone()];
    let swapped = join(&head, &swapped, &manifest);
    assert_eq!(states(&swapped), [Present, Mismatched]);

    let mut copied = sections.clone();
    copied.push(sections[1].clone());
    let extra = join(&head, &copied, &manifest);
    assert_eq!(states(&extra), [Present, Present, Unlisted]);
}

#[test]
fn a_failed_check_blocks_new_timestamps() {
    let (head, sections, manifest) = split(&add_round(SAMPLE));
    let damaged = join(&head, &sections[..1], &manifest);
    let mut opened = open(Cursor::new(&damaged), SAMPLE_PASSWORD).unwrap();

    assert!(matches!(
        opened.begin_timestamp(&content_token()),
        Err(RecordError::Timestamp("record fails the attachment check"))
    ));
}

#[test]
fn a_removed_or_modified_manifest_is_detected() {
    let (head, sections, mut manifest) = split(&add_round(SAMPLE));

    assert!(matches!(
        evidence(&mut Cursor::new(join(&head, &sections, &[]))),
        Err(RecordError::InvalidFormat("manifest is missing"))
    ));

    *manifest.last_mut().unwrap() ^= 0x01;
    let modified = join(&head, &sections, &manifest);
    let mut opened = open(Cursor::new(&modified), SAMPLE_PASSWORD).unwrap();
    assert!(matches!(
        opened.check_attachments(),
        Err(RecordError::AuthenticationFailed)
    ));
    assert_eq!(recover(&modified, SAMPLE_PASSWORD).unwrap(), SAMPLE_PAYLOAD);
}

#[test]
fn package_hash_ignores_the_key_sections() {
    let record = add_round(SAMPLE);
    let hash_of = |bytes: &[u8]| evidence(&mut Cursor::new(bytes)).unwrap()[0].hash;
    let original = hash_of(&record);

    let mut changed = record.clone();
    // The first byte of the salt, and of the wrapped key's nonce.
    changed[10 + 12] ^= 0x01;
    changed[10 + 44 + 12] ^= 0x01;
    assert_eq!(hash_of(&changed), original);

    let mut changed = record;
    changed[PAYLOAD_BODY + 16] ^= 0x01;
    assert_ne!(hash_of(&changed), original);
}

#[test]
fn wrong_tokens_and_destinations_are_refused() {
    let mut opened = open(Cursor::new(SAMPLE), SAMPLE_PASSWORD).unwrap();
    assert!(matches!(
        opened.begin_timestamp(&token_over([0; 32])),
        Err(RecordError::Timestamp("token covers a different hash"))
    ));

    let pending = opened.begin_timestamp(&content_token()).unwrap();
    let mut destination = Cursor::new(SAMPLE.to_vec());
    assert!(matches!(
        opened.finish_timestamp(pending, &token_over([0; 32]), &mut destination),
        Err(RecordError::Timestamp("token covers a different hash"))
    ));
    assert_eq!(destination.into_inner(), SAMPLE);

    let pending = opened.begin_timestamp(&content_token()).unwrap();
    let package = token_over(pending.package_hash());
    let mut other = Cursor::new(add_round(SAMPLE));
    assert!(matches!(
        opened.finish_timestamp(pending, &package, &mut other),
        Err(RecordError::Timestamp("destination is a different record"))
    ));
}

#[test]
fn attachments_are_limited_to_sixty_four() {
    let mut record = SAMPLE.to_vec();
    for _ in 0..32 {
        record = add_round(&record);
    }

    let mut opened = open(Cursor::new(&record), SAMPLE_PASSWORD).unwrap();
    assert!(matches!(
        opened.begin_timestamp(&content_token()),
        Err(RecordError::Timestamp("record holds too many attachments"))
    ));
}

/// Counts the bytes read through it.
struct Counting<'a> {
    inner: Cursor<&'a [u8]>,
    read: &'a Cell<u64>,
}

impl Read for Counting<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(buffer)?;
        self.read.set(self.read.get() + count as u64);
        Ok(count)
    }
}

impl Seek for Counting<'_> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.inner.seek(to)
    }
}

#[test]
fn checking_and_timestamping_do_not_read_the_payload() {
    let payload = vec![0xAB; CHUNK * 4];
    let (record, created) = make_record(&payload);
    let read = Cell::new(0);
    let reader = Counting {
        inner: Cursor::new(&record),
        read: &read,
    };

    let mut opened = open(reader, PASSWORD).unwrap();
    let content = token_over(created.file_metadata.file_hash);
    let pending = opened.begin_timestamp(&content).unwrap();
    let package = token_over(pending.package_hash());
    let mut stamped = Cursor::new(record.clone());
    opened
        .finish_timestamp(pending, &package, &mut stamped)
        .unwrap();

    let stamped = stamped.into_inner();
    let reader = Counting {
        inner: Cursor::new(&stamped),
        read: &read,
    };
    let mut opened = open(reader, PASSWORD).unwrap();
    let report = opened.check_attachments().unwrap();
    assert!(report.iter().all(|a| a.state == Present));
    assert!(read.get() < CHUNK as u64, "read {} bytes", read.get());

    // Without the password the hash comes from the payload itself, and agrees.
    let found = evidence(&mut Cursor::new(&stamped)).unwrap();
    assert!(package.der.windows(32).any(|w| w == found[0].hash));
}

#[test]
fn payload_damage_shows_up_on_extraction_and_without_the_password() {
    let mut record = add_round(SAMPLE);
    let hash = evidence(&mut Cursor::new(&record)).unwrap()[0].hash;
    record[PAYLOAD_BODY + 16] ^= 0x01;

    // The metadata is taken at its word, so the check does not notice.
    assert_eq!(states(&record), [Present, Present]);
    assert!(recover(&record, SAMPLE_PASSWORD).is_err());
    assert_ne!(evidence(&mut Cursor::new(&record)).unwrap()[0].hash, hash);
}
