use rand::TryRng;
use rand::rngs::SysRng;

use crate::Error;

pub fn generate<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0u8; N];
    SysRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| Error::Random)?;
    Ok(bytes)
}
