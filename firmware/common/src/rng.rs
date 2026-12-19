use core::cell::RefCell;

use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};

/// 起動時に TRNG で取った種から作る乱数源
/// App 用・接続ごとの乱数器は derive で作る
/// - ChaCha20Rng は Clone できるが、複製すると同じ乱数列が2本できる（nonce が重複する）ので clone はしない
/// - App やコネクタと同じ executor の中で使う前提（RefCell）
pub struct RngSource(RefCell<ChaCha20Rng>);

impl RngSource {
    /// seed は起動のたびに TRNG から取った 32 バイト
    /// seedは真乱数由来であることを保証する必要がある
    /// seedを使い回す、または何らかの要因で過去のものと重複してしまってはならない
    pub fn new(seed: [u8; 32]) -> Self {
        Self(RefCell::new(ChaCha20Rng::from_seed(seed)))
    }

    /// 親とは独立した乱数器を作る
    pub fn derive(&self) -> ChaCha20Rng {
        let mut seed = [0u8; 32];
        self.0.borrow_mut().fill_bytes(&mut seed);
        ChaCha20Rng::from_seed(seed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_gives_independent_rngs() {
        let source = RngSource::new([1; 32]);
        assert_ne!(source.derive().next_u64(), source.derive().next_u64());
    }

    #[test]
    fn output_depends_on_seed() {
        let a = RngSource::new([1; 32]).derive().next_u64();
        let b = RngSource::new([2; 32]).derive().next_u64();
        assert_ne!(a, b);
    }
}
