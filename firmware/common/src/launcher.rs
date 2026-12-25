//! ボードから受け取るものと、起動してからの共通の流れ

use app::boot::{Boot, boot};
use app::run::{App, RelayLimit};
use app::settings;
pub use app::settings::SetupLimit;
use embassy_futures::join::join3;
use embassy_futures::select::select;
use embassy_net::Stack;
use embassy_time::Delay;
use embedded_storage::nor_flash::NorFlash;
use signer::bunker::SessionLimit;
use storage::{Layout, NetworkConfig, Store, WifiConfig};

use crate::clock::BoardClock;
use crate::connection::{BufferSizes, EmbassyConnector};
use crate::ntp::run_ntp_task;
use crate::rng::RngSource;
use crate::serial::SetupPort;

/// 1スロットの最小の大きさ
/// 消去単位がこれより大きい Flash では、消去単位に合わせる
const MIN_SLOT: usize = 4096;

/// ネットワークのドライバを動かし、繋がった状態を保つ
/// ボード側が実装する
#[allow(async_fn_in_trait)]
pub trait Link {
    /// 切れたら繋ぎ直すこと
    /// Wi-Fiがないボードは`wifi`を`None`に
    async fn run(self, wifi: Option<WifiConfig>);
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub setup: SetupLimit,
    pub session: SessionLimit,
    pub relay: RelayLimit,
    pub buffers: BufferSizes,
}

pub struct Board<F, P, L> {
    pub flash: F,
    /// 設定を保存するアドレスの先頭
    /// ここから 6 スロットぶん空けておくこと
    pub storage_start: u32,
    pub port: P,
    pub link: L,
    /// ソケット数
    /// リレーの本数+DNS+NTP以上にすること
    /// 足りないとpanicする
    pub stack: Stack<'static>,
    pub rng: RngSource,
    pub limits: Limits,
}

impl<F: NorFlash, P: SetupPort, L: Link> Board<F, P, L> {
    /// 再起動が必要になったら返る
    /// 呼び出し側で再起動すること
    pub async fn run(self) {
        let Self {
            flash,
            storage_start,
            port,
            link,
            stack,
            rng,
            limits,
        } = self;

        let mut store = Store::new(flash, layout::<F>(storage_start));
        let mut app_rng = rng.derive();

        // 読み込みに失敗しても、FactoryReset は受けられるように設定だけは動かす
        let ready = match boot(&mut store, &mut app_rng, limits.session) {
            Ok(Boot {
                network,
                bunker: Some(bunker),
            }) if settings::is_ready(&network, limits.setup) => Some((network, bunker)),
            _ => None,
        };
        let Some((network, bunker)) = ready else {
            port.run(|request| settings::handle(&mut store, &mut app_rng, limits.setup, request))
                .await;
            return;
        };

        let NetworkConfig {
            wifi,
            bunker_relays,
        } = network;

        let clock = BoardClock::new();
        let connector = EmbassyConnector::new(stack, &rng, limits.buffers);
        let app = App::new(bunker, store, app_rng, bunker_relays, limits.relay);

        let setup = port
            .run(|request| app.handle_setup(request, &clock, stack.is_config_up(), limits.setup));

        let online = join3(
            link.run(wifi),
            run_ntp_task(stack, &clock),
            app.run(&connector, &clock, Delay),
        );

        // 再起動が必要になったときにsetupが返ってくる
        // onlineは原則返ってこない
        select(setup, online).await;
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
