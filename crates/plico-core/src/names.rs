//! Hidden names: a bundle saved under a random file name, with its real name
//! kept inside, readable only with a password.
//!
//! The real name is one more entry of the outer zip (`bundle.rs`): a version
//! byte, a salt, a nonce and the name, encrypted and authenticated. The stamp
//! does not cover it, as it does not cover a file name.
//!
//! The key comes from the password with scrypt, as slow as the one that guards
//! the contents: a quicker one would be an easier way to guess the password.
//! Names that share a salt share that one slow step, so a folder of them is
//! read at once. The cost is that a shared salt shows which ones share a
//! password.

use std::collections::HashMap;
use std::collections::hash_map::Entry;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use zeroize::Zeroizing;

use crate::{Error, random};

const VERSION: u8 = 1;
const SALT: usize = 10;
const NONCE: usize = 12;
const TAG: usize = 16;
/// Names are padded to a multiple of this, to blur their length.
const BLOCK: usize = 32;
/// Longest name that can be hidden, in bytes.
const MAX_NAME: usize = 255;
/// What scrypt is given besides the salt, so this key is used for nothing else.
const LABEL: &[u8] = b"plico hidden name v1";
/// The same as for the contents (`seal.rs`).
const WORK_FACTOR: u8 = 18;
const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

type Salt = [u8; SALT];
type Key = Zeroizing<[u8; 32]>;

struct Parts<'a> {
    salt: Salt,
    nonce: &'a [u8],
    sealed: &'a [u8],
}

/// A file name that says nothing, for a bundle whose name is hidden: ten
/// random letters and digits, then `.plico`.
pub fn random_file_name() -> Result<String, Error> {
    let stem: String = random::generate::<10>()?
        .iter()
        .map(|byte| char::from(ALPHABET[usize::from(byte % 32)]))
        .collect();
    Ok(format!("{stem}.plico"))
}

/// Encrypts `name` for [`StampConfig::sealed_name`](crate::StampConfig), so
/// that only `password` reads it. `neighbours` are the sealed names of the
/// bundles beside it: if the password reads one, the new one shares its salt.
pub fn seal_name(password: &str, name: &str, neighbours: &[Vec<u8>]) -> Result<Vec<u8>, Error> {
    seal(password, name, neighbours, WORK_FACTOR)
}

/// The names behind `sealed` ones, as given by
/// [`sealed_name`](crate::sealed_name), in the same order. `None` for those the
/// password does not read.
pub fn reveal_names(password: &str, sealed: &[Vec<u8>]) -> Result<Vec<Option<String>>, Error> {
    reveal(password, sealed, WORK_FACTOR)
}

fn seal(
    password: &str,
    name: &str,
    neighbours: &[Vec<u8>],
    work_factor: u8,
) -> Result<Vec<u8>, Error> {
    if name.is_empty() || name.len() > MAX_NAME || name.contains('\0') {
        return Err(Error::Container("a hidden name has 1 to 255 bytes"));
    }
    let shared = reveal(password, neighbours, work_factor)?
        .iter()
        .zip(neighbours)
        .find_map(|(read, neighbour)| read.as_ref().and(parse(neighbour)))
        .map(|parts| parts.salt);
    let salt = match shared {
        Some(salt) => salt,
        None => random::generate::<SALT>()?,
    };
    let nonce = random::generate::<NONCE>()?;
    let mut padded = Zeroizing::new(name.as_bytes().to_vec());
    padded.resize(name.len().div_ceil(BLOCK) * BLOCK, 0);
    let sealed = cipher(&*derive(password, &salt, work_factor)?)
        .encrypt(Nonce::from_slice(&nonce), padded.as_slice())
        .map_err(|_| Error::Encrypt)?;
    Ok([&[VERSION][..], &salt, &nonce, &sealed].concat())
}

fn reveal(
    password: &str,
    sealed: &[Vec<u8>],
    work_factor: u8,
) -> Result<Vec<Option<String>>, Error> {
    // One slow step for each salt, however many names have it.
    let mut keys: HashMap<Salt, Key> = HashMap::new();
    sealed
        .iter()
        .map(|entry| {
            let Some(parts) = parse(entry) else {
                return Ok(None);
            };
            let key = match keys.entry(parts.salt) {
                Entry::Occupied(known) => known.into_mut(),
                Entry::Vacant(new) => new.insert(derive(password, &parts.salt, work_factor)?),
            };
            Ok(open(key, &parts))
        })
        .collect()
}

fn open(key: &Key, parts: &Parts) -> Option<String> {
    let mut plain = cipher(key)
        .decrypt(Nonce::from_slice(parts.nonce), parts.sealed)
        .ok()?;
    while plain.last() == Some(&0) {
        plain.pop();
    }
    String::from_utf8(plain).ok()
}

fn cipher(key: &[u8; 32]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(key.into())
}

fn derive(password: &str, salt: &Salt, work_factor: u8) -> Result<Key, Error> {
    let params = scrypt::Params::new(work_factor, 8, 1, 32).map_err(|_| Error::Encrypt)?;
    let mut key = Zeroizing::new([0u8; 32]);
    let labelled = [LABEL, salt].concat();
    scrypt::scrypt(password.as_bytes(), &labelled, &params, &mut *key)
        .map_err(|_| Error::Encrypt)?;
    Ok(key)
}

fn parse(entry: &[u8]) -> Option<Parts<'_>> {
    let (&version, rest) = entry.split_first()?;
    let (salt, rest) = rest.split_at_checked(SALT)?;
    let (nonce, sealed) = rest.split_at_checked(NONCE)?;
    let padded = sealed.len().checked_sub(TAG)?;
    if version != VERSION
        || padded == 0
        || padded > MAX_NAME.div_ceil(BLOCK) * BLOCK
        || !padded.is_multiple_of(BLOCK)
    {
        return None;
    }
    Some(Parts {
        salt: salt.try_into().ok()?,
        nonce,
        sealed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Far too weak for real use, and quick.
    const QUICK: u8 = 2;

    fn sealed(password: &str, name: &str, neighbours: &[Vec<u8>]) -> Vec<u8> {
        seal(password, name, neighbours, QUICK).unwrap()
    }

    fn read(password: &str, entries: &[Vec<u8>]) -> Vec<Option<String>> {
        reveal(password, entries, QUICK).unwrap()
    }

    #[test]
    fn only_the_password_reads_a_name_back() {
        let entry = sealed("pw", "Flat move-in è", &[]);
        assert!(!entry.windows(4).any(|window| window == b"Flat"));
        assert_eq!(
            read("pw", std::slice::from_ref(&entry)),
            [Some("Flat move-in è".into())]
        );
        assert_eq!(read("other", std::slice::from_ref(&entry)), [None]);
        let mut changed = entry;
        *changed.last_mut().unwrap() ^= 1;
        assert_eq!(read("pw", &[changed, b"junk".to_vec()]), [None, None]);
    }

    #[test]
    fn a_folder_shares_a_salt_per_password() {
        let first = sealed("pw", "one", &[]);
        let second = sealed("pw", "two", std::slice::from_ref(&first));
        let third = sealed("other", "three", &[first.clone(), second.clone()]);
        let salt = |entry: &[u8]| parse(entry).unwrap().salt;
        assert_eq!(salt(&first), salt(&second));
        assert_ne!(salt(&first), salt(&third));
        assert_eq!(
            read("pw", &[first, third, second]),
            [Some("one".into()), None, Some("two".into())]
        );
    }

    #[test]
    fn the_length_of_a_name_is_blurred_and_limited() {
        assert_eq!(
            sealed("pw", "a", &[]).len(),
            sealed("pw", &"a".repeat(32), &[]).len()
        );
        let longest = "a".repeat(MAX_NAME);
        let entry = sealed("pw", &longest, &[]);
        assert_eq!(read("pw", &[entry]), [Some(longest)]);
        for bad in ["", &"a".repeat(MAX_NAME + 1)] {
            assert!(seal("pw", bad, &[], QUICK).is_err());
        }
    }

    #[test]
    fn a_random_file_name_is_short() {
        let name = random_file_name().unwrap();
        assert_eq!(name.len(), "0123456789.plico".len());
        assert_ne!(name, random_file_name().unwrap());
    }
}
