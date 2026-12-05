// help_random

use rand::TryRng;
use rand::rngs::SysRng;

#[derive(Debug)]
pub enum RandomError {
    GenerationFailed,
}

pub fn fill(bytes: &mut [u8]) -> Result<(), RandomError> {
    let mut rng = SysRng;

    rng.try_fill_bytes(bytes)
        .map_err(|_| RandomError::GenerationFailed)
}

pub fn generate<const N: usize>() -> Result<[u8; N], RandomError> {
    let mut bytes = [0u8; N];

    fill(&mut bytes)?;

    Ok(bytes)
}
