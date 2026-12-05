use std::sync::LazyLock;

use argon2::{Algorithm, Argon2, Params, Version};

#[derive(Debug)]
pub(crate) struct Argon2HelperError;

/// Argon2id parameters fixed by format version 1.
static ARGON2: LazyLock<Argon2<'static>> = LazyLock::new(|| {
    let params = Params::new(64 * 1024, 3, 1, Some(32)).expect("Invalid Argon2 parameters");

    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
});

pub(crate) fn derive_root_key(
    password: &[u8],
    salt: &[u8; 32],
) -> Result<[u8; 32], Argon2HelperError> {
    let mut root_key = [0u8; 32];

    ARGON2
        .hash_password_into(password, salt, &mut root_key)
        .map_err(|_| Argon2HelperError)?;

    Ok(root_key)
}
