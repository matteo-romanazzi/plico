//! Attachments of an open record: checking them against the manifest, and
//! adding a round of timestamps.
//!
//! A round is two tokens, and the caller does not choose what they cover: first
//! one over the plaintext, then one over the package including the first.

use std::io::{Read, Seek, SeekFrom, Write};

use crate::api::{OpenRecord, RecordError};
use crate::crypto::help_random;
use crate::record::content_evidence;
use crate::record::layout::{self, EVIDENCE_RFC3161, ID_LEN, Layout, MAX_ATTACHMENT_BODY, Section};
use crate::record::manifest::{self, Entry};
use crate::record::section_header::{SectionHeader, SectionType};
use crate::timestamp::{self, TimestampToken};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentKind {
    /// A token over the plaintext, stored encrypted.
    ContentTimestamp,
    /// A token over the package as it was when the token was added.
    PackageTimestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentState {
    /// Listed, unchanged, and its token covers the expected hash.
    Present,
    /// Listed and unchanged, but its token does not cover the expected hash,
    /// for instance because something before it was removed.
    Mismatched,
    /// Listed, but its section has been changed.
    Altered,
    /// Listed, but not in the record.
    Missing,
    /// In the record, but not listed.
    Unlisted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attachment {
    pub id: u128,
    pub kind: AttachmentKind,
    /// Token signatures are not verified, whatever the state.
    pub state: AttachmentState,
}

/// A content token sealed in memory, waiting for the package token.
pub struct PendingTimestamp {
    header: SectionHeader,
    body: Vec<u8>,
    package_hash: [u8; 32],
}

impl PendingTimestamp {
    /// The SHA-256 to have timestamped next.
    pub fn package_hash(&self) -> [u8; 32] {
        self.package_hash
    }
}

impl<R: Read + Seek> OpenRecord<R> {
    fn manifest_entries(&self) -> Result<Vec<Entry>, RecordError> {
        manifest::open(
            &self.layout.manifest_header,
            &self.layout.manifest,
            &self.dek,
        )
    }

    /// Compares the attachments with the manifest. Listed attachments come
    /// first, in the order they were added, then unlisted ones.
    ///
    /// A manifest that has been modified is an error. An older copy of the whole
    /// record cannot be detected.
    ///
    /// The payload is not read: its hash is taken from the metadata, so damage
    /// to the payload shows up only in [`extract`](Self::extract).
    pub fn check_attachments(&mut self) -> Result<Vec<Attachment>, RecordError> {
        let entries = self.manifest_entries()?;
        let sections = &self.layout.attachments;
        let mut used = vec![false; sections.len()];

        // Exact matches first, so that a changed copy cannot take their place.
        let exact: Vec<Option<usize>> = entries
            .iter()
            .map(|entry| {
                let found = sections.iter().enumerate().position(|(index, section)| {
                    !used[index] && section.matches(entry) && section.digest() == entry.digest
                });
                if let Some(index) = found {
                    used[index] = true;
                }
                found
            })
            .collect();

        let mut report = Vec::new();
        for (entry, found) in entries.iter().zip(exact) {
            let state = if let Some(index) = found {
                if self.covers_expected_hash(index)? {
                    AttachmentState::Present
                } else {
                    AttachmentState::Mismatched
                }
            } else {
                let sections = &self.layout.attachments;
                let changed =
                    (0..sections.len()).find(|&i| !used[i] && sections[i].id() == entry.id);
                match changed {
                    Some(index) => {
                        used[index] = true;
                        AttachmentState::Altered
                    }
                    None => AttachmentState::Missing,
                }
            };
            report.push(Attachment {
                id: u128::from_be_bytes(entry.id),
                kind: kind(entry.section_type),
                state,
            });
        }

        for (section, used) in self.layout.attachments.iter().zip(used) {
            if !used {
                report.push(Attachment {
                    id: u128::from_be_bytes(section.id()),
                    kind: kind(section.header.section_type),
                    state: AttachmentState::Unlisted,
                });
            }
        }

        Ok(report)
    }

    /// Whether the token in an attachment covers what it should.
    fn covers_expected_hash(&mut self, index: usize) -> Result<bool, RecordError> {
        let section = &self.layout.attachments[index];

        Ok(
            if section.header.section_type == SectionType::ContentEvidence {
                let file_hash = &self.metadata.file_metadata.file_hash;
                content_evidence::open(&section.header, &section.body, &self.dek)
                    .is_ok_and(|token| timestamp::token_covers(&token, file_hash))
            } else {
                let end = section.offset;
                let payload_hash = &self.metadata.payload_hash;
                let hash = self
                    .layout
                    .package_hash(&mut self.reader, payload_hash, end, &[])?;
                timestamp::token_covers(section.package_token(), &hash)
            },
        )
    }

    /// Decrypts the tokens over the plaintext, checking that each covers the
    /// file hash in the metadata. Their signatures are not verified, and this
    /// does not report missing ones: see [`check_attachments`].
    ///
    /// [`check_attachments`]: Self::check_attachments
    pub fn content_timestamps(&self) -> Result<Vec<Vec<u8>>, RecordError> {
        let file_hash = &self.metadata.file_metadata.file_hash;

        self.layout
            .attachments
            .iter()
            .filter(|section| section.header.section_type == SectionType::ContentEvidence)
            .map(|section| {
                let token = content_evidence::open(&section.header, &section.body, &self.dek)?;
                if !timestamp::token_covers(&token, file_hash) {
                    return Err(RecordError::Timestamp("token covers a different hash"));
                }
                Ok(token)
            })
            .collect()
    }

    /// First half of a round: takes the token over the plaintext, and says what
    /// the package token has to cover. Nothing is written.
    ///
    /// The content token must cover the file hash in the metadata, which is
    /// taken as given. Records that fail [`check_attachments`] are refused.
    ///
    /// [`check_attachments`]: Self::check_attachments
    pub fn begin_timestamp(
        &mut self,
        content: &TimestampToken,
    ) -> Result<PendingTimestamp, RecordError> {
        if content.hash != self.metadata.file_metadata.file_hash {
            return Err(RecordError::Timestamp("token covers a different hash"));
        }
        let report = self.check_attachments()?;
        if report.iter().any(|a| a.state != AttachmentState::Present) {
            return Err(RecordError::Timestamp("record fails the attachment check"));
        }
        if report.len() + 2 > manifest::MAX_ENTRIES {
            return Err(RecordError::Timestamp("record holds too many attachments"));
        }

        let id = help_random::generate::<ID_LEN>()?;
        let (header, body) = content_evidence::seal(&id, &content.der, &self.dek)?;
        if header.body_length > MAX_ATTACHMENT_BODY {
            return Err(RecordError::Timestamp("token is too large"));
        }

        let mut section = header.to_bytes().to_vec();
        section.extend_from_slice(&body);
        let end = self.layout.manifest_offset;
        let payload_hash = &self.metadata.payload_hash;
        let package_hash =
            self.layout
                .package_hash(&mut self.reader, payload_hash, end, &section)?;

        Ok(PendingTimestamp {
            header,
            body,
            package_hash,
        })
    }

    /// Second half of a round: writes both tokens and the updated manifest to
    /// `destination`, which must hold an unchanged copy of this record.
    ///
    /// `destination` is modified in place; work on a copy if a failed write must
    /// not damage the original. This `OpenRecord` does not see the change.
    pub fn finish_timestamp<F: Read + Write + Seek>(
        &mut self,
        pending: PendingTimestamp,
        package: &TimestampToken,
        destination: &mut F,
    ) -> Result<(), RecordError> {
        if package.hash != pending.package_hash {
            return Err(RecordError::Timestamp("token covers a different hash"));
        }
        // Every change to a record rewrites its manifest under a fresh nonce, so
        // an identical manifest in the same place means the same record.
        let found = Layout::scan(destination)?;
        if found.manifest_offset != self.layout.manifest_offset
            || found.manifest != self.layout.manifest
        {
            return Err(RecordError::Timestamp("destination is a different record"));
        }

        let mut package_body = help_random::generate::<ID_LEN>()?.to_vec();
        package_body.extend_from_slice(&EVIDENCE_RFC3161.to_be_bytes());
        package_body.extend_from_slice(&package.der);
        let package_header = SectionHeader {
            section_type: SectionType::Evidence,
            section_version: 1,
            body_length: package_body.len() as u64,
        };
        if package_header.body_length > MAX_ATTACHMENT_BODY {
            return Err(RecordError::Timestamp("token is too large"));
        }

        let added = [
            (pending.header, pending.body),
            (package_header, package_body),
        ];
        let mut entries = self.manifest_entries()?;
        for (header, body) in &added {
            let mut id = [0u8; ID_LEN];
            id.copy_from_slice(&body[..ID_LEN]);
            entries.push(Entry {
                id,
                section_type: header.section_type,
                digest: layout::digest(header, body),
            });
        }
        let manifest = manifest::seal(&entries, &self.dek)?;

        // The new sections and manifest are longer than the old manifest they
        // overwrite, so nothing of it remains.
        destination.seek(SeekFrom::Start(self.layout.manifest_offset))?;
        for (header, body) in added.iter().chain([&manifest]) {
            destination.write_all(&header.to_bytes())?;
            destination.write_all(body)?;
        }
        destination.flush()?;

        Ok(())
    }
}

impl Section {
    fn matches(&self, entry: &Entry) -> bool {
        self.id() == entry.id && self.header.section_type == entry.section_type
    }
}

fn kind(section_type: SectionType) -> AttachmentKind {
    if section_type == SectionType::ContentEvidence {
        AttachmentKind::ContentTimestamp
    } else {
        AttachmentKind::PackageTimestamp
    }
}
