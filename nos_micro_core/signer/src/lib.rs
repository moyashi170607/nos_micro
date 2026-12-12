#![cfg_attr(not(test), no_std)]

use board_traits::RngGenerator;
use nostr::key::SecretKey;

extern crate alloc;

pub mod bunker;
pub mod error;
pub mod signer;

/// 乱数から秘密鍵を作る（範囲外の値ならやり直す）
pub fn generate_secret_key<R: RngGenerator>(rng: &mut R) -> SecretKey {
    loop {
        if let Ok(sk) = SecretKey::from_slice(&rng.byte32()) {
            return sk;
        }
    }
}
