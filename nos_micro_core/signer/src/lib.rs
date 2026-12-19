#![cfg_attr(not(test), no_std)]

use nostr::key::SecretKey;
use rand_core::CryptoRngCore;

extern crate alloc;

pub mod bunker;
pub mod error;
pub mod signer;

/// 乱数から秘密鍵を作る（範囲外の値ならやり直す）
pub fn generate_secret_key<R: CryptoRngCore + ?Sized>(rng: &mut R) -> SecretKey {
    loop {
        if let Ok(sk) = SecretKey::from_slice(&byte32(rng)) {
            return sk;
        }
    }
}

/// 32バイトの乱数
pub fn byte32<R: CryptoRngCore + ?Sized>(rng: &mut R) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    rng.fill_bytes(&mut bytes);
    bytes
}
