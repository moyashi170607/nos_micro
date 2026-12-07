#![cfg_attr(not(test), no_std)]
extern crate alloc;

use alloc::vec::Vec;

mod codec;
mod data;
mod region;
pub mod store;

pub use zeroize::Zeroizing;

pub use data::network::{NetworkConfig, WifiConfig};
pub use data::seckey::SecretKeys;
pub use data::session::SessionRecord;
pub use store::{Layout, Store};

#[derive(Debug)]
pub enum Error<E> {
    /// Flashドライバのエラー
    Flash(E),
    /// CRC不一致・形式不正
    Corrupted,
    /// 領域に収まらない
    TooLarge,
}

/// 空きが足りなければ新しいバッファへ自分で移す。
/// Vec 標準の再確保は古いバッファを消さずに解放してしまうため。
fn reserve_zeroizing(v: &mut Zeroizing<Vec<u8>>, additional: usize) {
    if v.capacity() - v.len() >= additional {
        return;
    }
    let mut bigger = Vec::with_capacity((v.len() + additional).max(v.capacity() * 2));
    bigger.extend_from_slice(&v[..]);
    *v = Zeroizing::new(bigger); // 古いバッファはここで drop され、確保領域全体がゼロ化される
}
