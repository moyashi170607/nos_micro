#![cfg_attr(not(test), no_std)]
extern crate alloc;

use alloc::vec::Vec;

mod codec;
mod data;
#[cfg(test)]
mod mock_flash;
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

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// 呼んだあとは additional バイト足しても Vec 自身の再確保が起きないこと
    /// 中身は保たれること
    #[test]
    fn reserve_zeroizing_makes_room() {
        for (cap, len, additional) in [(0, 0, 0), (0, 0, 1), (4, 3, 1), (4, 3, 2), (4, 4, 100)] {
            let mut v = Zeroizing::new(Vec::with_capacity(cap));
            v.extend((0..len as u8).map(|i| i + 1));
            let before = v.to_vec();

            reserve_zeroizing(&mut v, additional);
            assert!(v.capacity() - v.len() >= additional);
            assert_eq!(*v, before);

            let ptr = v.as_ptr();
            v.extend_from_slice(&vec![0xAA; additional]);
            assert_eq!(
                v.as_ptr(),
                ptr,
                "cap={cap} len={len} additional={additional}"
            );
        }
    }

    /// 空きが足りていれば移し替えないこと
    #[test]
    fn reserve_zeroizing_keeps_buffer_if_enough() {
        let mut v = Zeroizing::new(Vec::with_capacity(8));
        v.extend_from_slice(&[1, 2, 3]);
        let ptr = v.as_ptr();

        reserve_zeroizing(&mut v, 5);
        assert_eq!(v.as_ptr(), ptr);
    }
}
