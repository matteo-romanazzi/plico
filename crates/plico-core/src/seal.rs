//! Password encryption in the standard age format (passphrase recipient), so
//! `age -d` opens the result without this software.

use age::scrypt;
use age::secrecy::SecretString;
use zeroize::Zeroizing;

use crate::Error;

// Both are fixed so that every device writes and accepts the same files. age's
// defaults depend on the machine's speed, so a file made on a fast one could be
// refused by a slow one.

/// scrypt work factor (log2 N) for new files: the Go `age` default, 256 MiB.
const WORK_FACTOR: u8 = 18;
/// Largest work factor accepted when decrypting: 1 GiB.
const MAX_WORK_FACTOR: u8 = 20;

pub fn encrypt(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>, Error> {
    seal(plaintext, passphrase, WORK_FACTOR)
}

fn seal(plaintext: &[u8], passphrase: &str, work_factor: u8) -> Result<Vec<u8>, Error> {
    let passphrase = Zeroizing::new(passphrase.to_owned());
    let mut recipient = scrypt::Recipient::new(SecretString::from(passphrase.as_str().to_owned()));
    recipient.set_work_factor(work_factor);
    age::encrypt(&recipient, plaintext).map_err(|_| Error::Encrypt)
}

pub fn decrypt(ciphertext: &[u8], passphrase: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut identity = scrypt::Identity::new(SecretString::from(passphrase.to_owned()));
    identity.set_max_work_factor(MAX_WORK_FACTOR);
    age::decrypt(&identity, ciphertext)
        .map(Zeroizing::new)
        .map_err(|e| match e {
            age::DecryptError::ExcessiveWork { .. } => Error::ExcessiveWork,
            _ => Error::Decrypt,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_wrong_password() {
        let sealed = seal(b"hello", "pw", 2).unwrap();
        assert!(sealed.starts_with(b"age-encryption.org/v1\n"));
        assert_eq!(&**decrypt(&sealed, "pw").unwrap(), b"hello");
        assert!(matches!(decrypt(&sealed, "other"), Err(Error::Decrypt)));
    }

    #[test]
    fn names_an_excessive_work_factor() {
        // Raise the factor in the header only: it is refused before any work.
        let mut sealed = seal(b"hello", "pw", 2).unwrap();
        let end_of_line = sealed.windows(3).position(|w| w == b" 2\n").unwrap();
        sealed.splice(end_of_line + 1..end_of_line + 2, *b"21");
        assert!(matches!(decrypt(&sealed, "pw"), Err(Error::ExcessiveWork)));
    }
}
