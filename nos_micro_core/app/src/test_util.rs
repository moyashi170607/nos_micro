//! app のテストで共通に使うもの

use mock::flash::MockFlash;
use mock::time::MockTime;
use nostr::key::SecretKey;
use nostr::types::Timestamp;
use storage::Layout;

pub use mock::rng::CounterRng;

use crate::Clock;

const SECTOR: u32 = 4096;

/// 消去単位 4 KiB の Flash
pub type Flash = MockFlash<1, 1, { SECTOR as usize }>;

/// 各領域 A/B 1 セクタずつ
pub fn layout() -> Layout {
    Layout {
        seckey: 0..2 * SECTOR,
        network: 2 * SECTOR..4 * SECTOR,
        session: 4 * SECTOR..6 * SECTOR,
    }
}

/// 全体が消去済みの Flash
pub fn new_flash() -> Flash {
    Flash::new(6 * SECTOR as usize)
}

/// 末尾 1 バイトだけが n の秘密鍵
pub fn sk(n: u8) -> SecretKey {
    let mut b = [0u8; 32];
    b[31] = n;
    SecretKey::from_slice(&b).unwrap()
}

impl Clock for MockTime {
    fn now(&self) -> Option<Timestamp> {
        self.timestamp()
    }
}
