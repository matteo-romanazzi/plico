//! A proof to hand to someone: the files and their timestamp, taken out of the
//! encryption, with instructions for checking them without Plico.
//!
//! It is a zip holding the sealed ASiC-S container byte for byte, the stored
//! OCSP answers and a text file. It is **not** encrypted, and Plico checks it
//! without a password.

use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use zip::{ZipArchive, ZipWriter};

use crate::asic::{large, read_entry, small, write_error};
use crate::package::{Discard, FileInfo, Sink};
use crate::storage::Extractor;
use crate::timestamp::token_info;
use crate::trust::Trust;
use crate::{Checked, Error, asic, bundle, ops, package, seal, verify};

const HOW_TO: &str = "HOW-TO-CHECK.txt";
const MAX_ANSWER: u64 = 64 * 1024;

/// Checks a proof: that its token covers the files, and the authority's
/// signature, chain and revocation answers. Needs no password, works offline.
/// The text file in it is not read.
pub fn verify_proof<R: Read + Seek>(proof: R, trust: &Trust) -> Result<Checked, Error> {
    walk(proof, trust, &mut Discard)
}

/// Like [`verify_proof`], and writes the files into `folder` as
/// [`extract`](crate::extract) does.
pub fn extract_proof<R: Read + Seek>(
    proof: R,
    trust: &Trust,
    folder: &Path,
) -> Result<(Checked, Vec<PathBuf>), Error> {
    let mut extractor = Extractor::new(folder).marked_as_downloaded();
    let checked = walk(proof, trust, &mut extractor)?;
    Ok((checked, extractor.commit()?))
}

/// One file of a proof, held in memory, to show it. Fails if it is larger than
/// `limit`. The bytes are returned only if the token covers them; whether to
/// trust the authority is still for [`verify_proof`] to say.
pub fn read_proof_file<R: Read + Seek>(
    proof: R,
    trust: &Trust,
    index: usize,
    limit: u64,
) -> Result<Vec<u8>, Error> {
    let mut keep = Keep {
        index,
        limit,
        data: Vec::new(),
    };
    walk(proof, trust, &mut keep)?;
    Ok(keep.data)
}

/// Like [`read_proof_file`], for a file of a bundle, which needs its password.
pub fn read_file<R: Read + Seek>(
    bundle: R,
    password: &str,
    trust: &Trust,
    index: usize,
    limit: u64,
) -> Result<Vec<u8>, Error> {
    let mut keep = Keep {
        index,
        limit,
        data: Vec::new(),
    };
    ops::unseal(bundle, password, trust, &mut keep)?;
    Ok(keep.data)
}

struct Keep {
    index: usize,
    limit: u64,
    data: Vec<u8>,
}

impl Sink for Keep {
    fn begin(&mut self, files: &[FileInfo]) -> Result<(), Error> {
        match files.get(self.index) {
            Some(file) if file.size <= self.limit => Ok(()),
            Some(_) => Err(Error::Container("the file is too large to show")),
            None => Err(Error::Container("there is no such file")),
        }
    }

    fn data(&mut self, index: usize, bytes: &[u8]) -> Result<(), Error> {
        if index == self.index {
            self.data.extend_from_slice(bytes);
        }
        Ok(())
    }
}

/// Reads a proof once, giving its files to `sink`.
fn walk<R: Read + Seek>(input: R, trust: &Trust, sink: &mut dyn Sink) -> Result<Checked, Error> {
    let not_a_proof = || Error::Container("this is not a Plico proof");
    let roots = trust.roots()?;
    let mut archive = ZipArchive::new(input).map_err(|_| not_a_proof())?;
    if archive.len() > 2 + bundle::MAX_ANSWERS {
        return Err(not_a_proof());
    }
    let mut container = None;
    let mut answers = Vec::new();
    for index in 0..archive.len() {
        let name = archive
            .by_index_raw(index)
            .map_err(|_| not_a_proof())?
            .name()
            .map_err(|_| not_a_proof())?
            .into_owned();
        if name.ends_with(".asics") && container.is_none() {
            container = Some(index);
        } else if name.starts_with("ocsp-") && name.ends_with(".der") {
            answers.push(read_entry(&mut archive, index, MAX_ANSWER)?.1);
        } else if name != HOW_TO {
            return Err(not_a_proof());
        }
    }
    let container = archive
        .by_index_seek(container.ok_or_else(not_a_proof)?)
        .map_err(|_| not_a_proof())?;
    let mut asic = asic::Reader::open(container, package::NAME)?;
    let token = asic.token.clone();
    let scan = package::scan(&mut asic.data()?, sink)?;
    ops::conclude(&token, &answers, scan, &roots)
}

/// Writes the proof of a bundle to `output`, and returns what it proves.
/// Everything is checked first, as by [`verify`](crate::verify): nothing is
/// written for a bundle that would not pass. `name` is the container's name in
/// the proof, without an extension.
///
/// Whoever gets the proof can read every file in it.
pub fn share_proof<R: Read + Seek, W: Write>(
    mut input: R,
    password: &str,
    trust: &Trust,
    name: &str,
    output: W,
) -> Result<Checked, Error> {
    let container = format!("{name}.asics");
    asic::check_name(&container)?;
    let checked = verify(&mut input, password, trust)?;
    if let Err(error) = &checked.signature {
        return Err(Error::Refused(Box::new(Error::Signature(match error {
            Error::Signature(why) => why,
            _ => "the authority could not be verified",
        }))));
    }
    if checked.problem().is_some() {
        return Err(Error::Revocation("a stored answer did not check out"));
    }

    input
        .seek(SeekFrom::Start(0))
        .map_err(|e| Error::Io(format!("cannot read the bundle: {e}")))?;
    let mut clear = bundle::Bundle::open(&mut input)?;
    let (token, answers) = (clear.token.clone(), clear.ocsp.clone());
    let seconds = token_info(&token)
        .map_err(|_| Error::Timestamp("malformed token"))?
        .gen_time
        .as_secs();

    let mut zip = ZipWriter::new_stream(output);
    zip.start_file(HOW_TO, small()).map_err(write_error)?;
    zip.write_all(instructions(&checked, &container, seconds, answers.len()).as_bytes())
        .map_err(write_error)?;
    zip.start_file(container.as_str(), large())
        .map_err(write_error)?;
    let mut sealed = seal::decrypt_from(clear.sealed()?, password)?;
    io::copy(&mut sealed, &mut zip)
        .map_err(|e| Error::Io(format!("cannot write the proof: {e}")))?;
    for (index, answer) in answers.iter().enumerate() {
        zip.start_file(format!("ocsp-{index}.der"), small())
            .map_err(write_error)?;
        zip.write_all(answer).map_err(write_error)?;
    }
    zip.finish().map_err(write_error)?;
    Ok(checked)
}

/// The text that goes with a proof. Names and subjects come from the bundle and
/// a certificate, so they are printed escaped.
fn instructions(checked: &Checked, container: &str, seconds: u64, answers: usize) -> String {
    let files: String = checked
        .files
        .iter()
        .map(|file| format!("  {:?}, {} bytes\n", file.name, file.size))
        .collect();
    let signer = checked.signature.as_deref().unwrap_or("unknown");
    let time = &checked.time;
    let revocation = if answers == 0 {
        String::new()
    } else {
        "\nThe ocsp-N.der files are the certificate issuers' signed answers about\n\
         revocation. `openssl ocsp -respin ocsp-0.der -resp_text -noverify` prints one.\n"
            .to_owned()
    };
    format!(
        "Proof that these files existed
==============================

A timestamp authority signed a fingerprint of these files at
  {time}
so they existed, exactly as they are, by that time. The time is the authority's
word. It does not show who made the files.

Authority's certificate: {signer:?}

Files:
{files}
This proof is NOT encrypted. Whoever has it can read the files.

Checking it
-----------
With Plico: open this zip in it. No password or command line is needed.

By hand, for technical people or if Plico is no longer available
---------------------------------------------------------------
You need a zip tool and OpenSSL, and the authority's root certificate (root.pem),
which you should get from your system or from the authority itself, not from
whoever sent you this.

1. Unzip {container:?}. It is a zip in the ETSI ASiC-S format, holding
   package.zip and META-INF/timestamp.tst.
2. Check the timestamp:

     openssl ts -verify -token_in -in META-INF/timestamp.tst \\
       -data package.zip -CAfile root.pem -attime {seconds}

   It must print \"Verification: OK\". -attime checks the certificates as they
   were when the stamp was made.
3. Unzip package.zip. The files are in data/. The other file in it is a random
   value that keeps the fingerprint from giving the files away.
{revocation}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trust() -> Trust {
        Trust::Roots(include_bytes!("fixtures/ca.der").to_vec())
    }

    #[test]
    fn refuses_files_the_token_does_not_cover() {
        use crate::timestamp::tests::{NOTE_REPLY, recorded_request};
        let token = recorded_request().accept(NOTE_REPLY).unwrap();
        let mut data: &[u8] = b"not what was stamped";
        let mut packed = Vec::new();
        package::write(
            &mut [package::InputFile {
                name: "a.txt",
                data: &mut data,
            }],
            &mut packed,
        )
        .unwrap();
        let mut asic = asic::Writer::new(Vec::new(), package::NAME).unwrap();
        asic.write_all(&packed).unwrap();
        let container = asic.finish(token.der()).unwrap();
        let mut zip = ZipWriter::new_stream(Vec::new());
        zip.start_file("x.asics", large()).unwrap();
        zip.write_all(&container).unwrap();
        let proof = zip.finish().unwrap().into_inner();

        let folder = tempfile::tempdir().unwrap();
        let out = folder.path().join("out");
        let result = extract_proof(std::io::Cursor::new(&proof), &trust(), &out);
        assert!(matches!(result, Err(Error::Timestamp(_))));
        assert!(read_proof_file(std::io::Cursor::new(&proof), &trust(), 0, 100).is_err());
        assert!(!out.join("a.txt").exists());
    }

    #[test]
    fn nothing_is_written_for_a_bundle_that_does_not_open() {
        let mut output = Vec::new();
        let result = share_proof(
            std::io::Cursor::new(b"not a bundle".to_vec()),
            "pw",
            &trust(),
            "x",
            &mut output,
        );
        assert!(result.is_err());
        assert!(output.is_empty());
    }
}
