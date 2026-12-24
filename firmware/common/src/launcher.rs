//! ボードから受け取るものと、起動してからの共通の流れ

use app::settings;
pub use app::settings::SetupLimit;
use embedded_storage::nor_flash::NorFlash;
use storage::{Layout, Store};

use crate::rng::RngSource;
use crate::serial::SetupPort;

/// 1スロットの最小の大きさ
/// 消去単位がこれより大きい Flash では、消去単位に合わせる
const MIN_SLOT: usize = 4096;

pub struct Board<F, P> {
    pub flash: F,
    /// 設定を保存するアドレスの先頭
    /// ここから 6 スロットぶん空けておくこと
    pub storage_start: u32,
    pub port: P,
    pub rng: RngSource,
    pub setup_limit: SetupLimit,
}

impl<F: NorFlash, P: SetupPort> Board<F, P> {
    /// 再起動が必要になったら返る
    /// 呼び出し側で再起動すること
    pub async fn run(self) {
        let mut store = Store::new(self.flash, layout::<F>(self.storage_start));
        let mut settings_rng = self.rng.derive();
        let limit = self.setup_limit;

        self.port
            .run(|request| settings::handle(&mut store, &mut settings_rng, limit, request))
            .await;
    }
}

/// 領域ごとにA/Bの2スロットを、startから順に並べる
fn layout<F: NorFlash>(start: u32) -> Layout {
    let slot = MIN_SLOT.next_multiple_of(F::ERASE_SIZE) as u32;
    let region = |i: u32| {
        let start = start + i * 2 * slot;
        start..start + 2 * slot
    };

    Layout {
        seckey: region(0),
        network: region(1),
        session: region(2),
    }
}
