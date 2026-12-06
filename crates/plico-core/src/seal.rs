//! Password encryption in the standard age format (passphrase recipient), so
//! `age -d` opens the result without this software.

use age::scrypt;
use age::secrecy::SecretString;
use zeroize::Zeroizing;

use crate::Error;

/// Encrypts with the work factor age picks for this device.
pub fn encrypt(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>, Error> {
    seal(plaintext, passphrase, None)
}

fn seal(plaintext: &[u8], passphrase: &str, work_factor: Option<u8>) -> Result<Vec<u8>, Error> {
    let passphrase = Zeroizing::new(passphrase.to_owned());
    let mut recipient = scrypt::Recipient::new(SecretString::from(passphrase.as_str().to_owned()));
    if let Some(log_n) = work_factor {
        recipient.set_work_factor(log_n);
    }
    age::encrypt(&recipient, plaintext).map_err(|_| Error::Encrypt)
}

pub fn decrypt(ciphertext: &[u8], passphrase: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    let identity = scrypt::Identity::new(SecretString::from(passphrase.to_owned()));
    age::decrypt(&identity, ciphertext)
        .map(Zeroizing::new)
        .map_err(|_| Error::Decrypt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_wrong_password() {
        let sealed = seal(b"hello", "pw", Some(2)).unwrap();
        assert!(sealed.starts_with(b"age-encryption.org/v1\n"));
        assert_eq!(&**decrypt(&sealed, "pw").unwrap(), b"hello");
        assert!(matches!(decrypt(&sealed, "other"), Err(Error::Decrypt)));
    }
}
