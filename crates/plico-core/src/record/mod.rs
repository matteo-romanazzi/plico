pub(crate) mod container_header;
pub(crate) mod content_evidence;
pub(crate) mod domain;
pub(crate) mod key_envelope;
pub(crate) mod layout;
pub(crate) mod manifest;
pub(crate) mod metadata;
pub(crate) mod payload;
pub(crate) mod root_key_derivation;
pub(crate) mod section_header;

#[cfg(test)]
mod integration_tests;
