use chacha20poly1305::{
    Tag, XChaCha20Poly1305, XNonce,
    aead::{AeadInOut, KeyInit, inout::InOutBuf},
};

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadError {
    EncryptionFailed,
    AuthenticationFailed,
}

impl std::fmt::Display for AeadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EncryptionFailed => write!(f, "AEAD encryption failed"),
            Self::AuthenticationFailed => {
                write!(f, "AEAD decryption or authentication failed")
            }
        }
    }
}

impl std::error::Error for AeadError {}

pub fn encrypt_in_place(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &mut [u8],
) -> Result<[u8; TAG_LEN], AeadError> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).expect("Key length is fixed at 32 bytes");

    let nonce = XNonce::try_from(&nonce[..]).expect("Nonce length is fixed at 24 bytes");

    let buffer = InOutBuf::from(plaintext);

    let tag = cipher
        .encrypt_inout_detached(&nonce, aad, buffer)
        .map_err(|_| AeadError::EncryptionFailed)?;

    let mut output_tag = [0u8; TAG_LEN];
    output_tag.copy_from_slice(&tag);

    Ok(output_tag)
}

pub fn decrypt_in_place(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), AeadError> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).expect("Key length is fixed at 32 bytes");

    let nonce = XNonce::try_from(&nonce[..]).expect("Nonce length is fixed at 24 bytes");

    let tag = Tag::try_from(&tag[..]).expect("Tag length is fixed at 16 bytes");

    let buffer = InOutBuf::from(ciphertext);

    cipher
        .decrypt_inout_detached(&nonce, aad, buffer, &tag)
        .map_err(|_| AeadError::AuthenticationFailed)
}
