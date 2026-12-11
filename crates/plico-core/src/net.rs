//! The two HTTP calls Plico makes: to the timestamp authority and to the
//! OCSP responder.

use std::time::Duration;

use crate::Error;
use crate::ocsp::Revocation;
use crate::timestamp::{TimestampRequest, TimestampToken};
use crate::verify::Verified;

const TIMEOUT: Duration = Duration::from_secs(30);
/// Largest reply accepted from a timestamp authority.
const MAX_TSA_REPLY: u64 = 128 * 1024;
/// Largest reply accepted from an OCSP responder.
const MAX_OCSP_REPLY: u64 = 256 * 1024;

fn post(url: &str, content_type: &str, body: &[u8], limit: u64) -> Result<Vec<u8>, Error> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(TIMEOUT))
        .build()
        .into();
    agent
        .post(url)
        .header("Content-Type", content_type)
        .send(body)
        .and_then(|mut reply| reply.body_mut().with_config().limit(limit).read_to_vec())
        .map_err(|e| Error::Network(format!("request to {url} failed: {e}")))
}

/// Asks the authority at `url` for a token and checks its hash and nonce.
pub(crate) fn request_token(url: &str, hash: [u8; 32]) -> Result<TimestampToken, Error> {
    let request = TimestampRequest::new(hash)?;
    let reply = post(
        url,
        "application/timestamp-query",
        &request.to_der()?,
        MAX_TSA_REPLY,
    )?;
    request.accept(&reply)
}

/// Asks the responder and checks its answer. `None` when the certificate names
/// no responder.
pub(crate) fn fetch_revocation(
    verified: &Verified,
) -> Result<Option<(Vec<u8>, Revocation)>, Error> {
    let Some(query) = verified.ocsp_query()? else {
        return Ok(None);
    };
    let answer = post(
        &query.url,
        "application/ocsp-request",
        &query.body,
        MAX_OCSP_REPLY,
    )?;
    let revocation = verified.check_revocation(&answer)?;
    Ok(Some((answer, revocation)))
}
