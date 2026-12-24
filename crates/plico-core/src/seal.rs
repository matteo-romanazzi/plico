//! Password encryption in the standard age format (passphrase recipient), so
//! `age -d` opens the result without this software. Both directions stream.

use std::io::{Read, Write};

use age::scrypt;
use age::secrecy::SecretString;
use age::stream::{StreamReader, StreamWriter};

use crate::Error;

// Both are fixed so that every device writes and accepts the same files. age's
// defaults depend on the machine's speed, so a file made on a fast one could be
// refused by a slow one.

/// scrypt work factor (log2 N) for new files: the Go `age` default, 256 MiB.
const WORK_FACTOR: u8 = 18;
/// Largest work factor accepted when decrypting: 1 GiB.
const MAX_WORK_FACTOR: u8 = 20;

/// Encrypts what is written to the result into `output`. Call
/// [`StreamWriter::finish`] at the end, or the file will not decrypt.
pub fn encrypt_to<W: Write>(output: W, passphrase: &str) -> Result<StreamWriter<W>, Error> {
    // It would open for anyone.
    if passphrase.is_empty() {
        return Err(Error::EmptyPassword);
    }
    start(output, passphrase, WORK_FACTOR)
}

fn start<W: Write>(output: W, passphrase: &str, work_factor: u8) -> Result<StreamWriter<W>, Error> {
    let mut recipient = scrypt::Recipient::new(SecretString::from(passphrase.to_owned()));
    recipient.set_work_factor(work_factor);
    age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
        .and_then(|encryptor| encryptor.wrap_output(output).map_err(Into::into))
        .map_err(|_| Error::Encrypt)
}

/// Decrypts `input` as it is read. The reader can seek. Each chunk is
/// authenticated as it is read, so damage shows up as a read error.
pub fn decrypt_from<R: Read>(input: R, passphrase: &str) -> Result<StreamReader<R>, Error> {
    let mut identity = scrypt::Identity::new(SecretString::from(passphrase.to_owned()));
    identity.set_max_work_factor(MAX_WORK_FACTOR);
    age::Decryptor::new(input)
        .and_then(|decryptor| decryptor.decrypt(std::iter::once(&identity as &dyn age::Identity)))
        .map_err(|e| match e {
            age::DecryptError::ExcessiveWork { .. } => Error::ExcessiveWork,
            _ => Error::Decrypt,
        })
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Seek, SeekFrom};

    use super::*;

    fn seal(plaintext: &[u8], passphrase: &str, work_factor: u8) -> Vec<u8> {
        let mut writer = start(Vec::new(), passphrase, work_factor).unwrap();
        writer.write_all(plaintext).unwrap();
        writer.finish().unwrap()
    }

    fn open(sealed: &[u8], passphrase: &str) -> Result<Vec<u8>, Error> {
        let mut plaintext = Vec::new();
        decrypt_from(Cursor::new(sealed), passphrase)?
            .read_to_end(&mut plaintext)
            .map_err(|_| Error::Container("damaged"))?;
        Ok(plaintext)
    }

    #[test]
    fn round_trip_and_wrong_password() {
        let sealed = seal(b"hello", "pw", 2);
        assert!(sealed.starts_with(b"age-encryption.org/v1\n"));
        assert_eq!(open(&sealed, "pw").unwrap(), b"hello");
        assert!(matches!(open(&sealed, "other"), Err(Error::Decrypt)));
    }

    #[test]
    fn an_empty_password_seals_nothing() {
        assert!(matches!(
            encrypt_to(Vec::new(), ""),
            Err(Error::EmptyPassword)
        ));
    }

    #[test]
    fn many_chunks_can_be_read_from_the_end_and_back() {
        // age encrypts in 64 KiB chunks.
        let data: Vec<u8> = (0..300_000u32).map(|n| (n % 251) as u8).collect();
        let sealed = seal(&data, "pw", 2);
        let mut reader = decrypt_from(Cursor::new(sealed), "pw").unwrap();
        assert_eq!(reader.seek(SeekFrom::End(0)).unwrap(), data.len() as u64);
        reader.seek(SeekFrom::Start(100_000)).unwrap();
        let mut piece = [0u8; 10];
        reader.read_exact(&mut piece).unwrap();
        assert_eq!(piece, data[100_000..100_010]);
    }

    #[test]
    fn a_damaged_chunk_is_a_read_error() {
        let mut sealed = seal(&vec![7u8; 200_000], "pw", 2);
        let middle = sealed.len() / 2;
        sealed[middle] ^= 1;
        assert!(matches!(
            open(&sealed, "pw"),
            Err(Error::Container("damaged"))
        ));
    }

    #[test]
    fn names_an_excessive_work_factor() {
        // Raise the factor in the header only: it is refused before any work.
        let mut sealed = seal(b"hello", "pw", 2);
        let end_of_line = sealed.windows(3).position(|w| w == b" 2\n").unwrap();
        sealed.splice(end_of_line + 1..end_of_line + 2, *b"21");
        assert!(matches!(open(&sealed, "pw"), Err(Error::ExcessiveWork)));
    }
}
