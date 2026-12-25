//! ボードから受け取るものと、起動してからの共通の流れ

pub use app::run::RelayLimit;
pub use app::settings::SetupLimit;
pub use signer::bunker::SessionLimit;
pub use storage::WifiConfig;

use app::boot::{Boot, boot};
use app::run::App;
use app::settings;

use storage::{Layout, NetworkConfig, Store};

use crate::clock::BoardClock;
use crate::connection::{BufferSizes, EmbassyConnector};
use crate::ntp::run_ntp_task;
use crate::rng::RngSource;
use crate::serial::SetupPort;

use embassy_futures::join::join3;
use embassy_futures::select::select;
use embassy_net::Stack;
use embassy_time::Delay;
use embedded_storage::nor_flash::NorFlash;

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
    /// リレーの本数+DNS+NTP以上（DHCP を使うならさらに+1）にすること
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

/// Board::run と layout のテスト
/// ネットワークは切れたままにするので、時刻は合わず、リレーにもつながらない
#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::RefCell;
    use core::future::{pending, poll_fn};
    use core::ops::Range;
    use core::pin::Pin;
    use core::task::{Context, Poll};
    use std::collections::VecDeque;

    use embassy_net::driver::{Capabilities, Driver, HardwareAddress, LinkState, RxToken, TxToken};
    use embassy_net::{Config, StackResources};
    use mock::flash::MockFlash;
    use mock::future::Stepper;
    use nostr::key::SecretKey;
    use setup::{ErrorCode, Request, Response};
    use zeroize::Zeroizing;

    use crate::test_util::mock_time;

    // ---- Flash ----

    type Flash = MockFlash<1, 1, MIN_SLOT>;

    /// 設定を保存する範囲（6 スロット）。前後に 1 セクタずつ、ほかのデータがある
    const STORAGE: Range<usize> = MIN_SLOT..7 * MIN_SLOT;
    const FLASH_SIZE: usize = 8 * MIN_SLOT;
    /// 設定の範囲の外に入れておく値。実機ではプログラムなどが入っている
    const OTHER_DATA: u8 = 0x5A;

    /// 設定の範囲だけが消去済みの Flash
    fn new_flash() -> Flash {
        let mut f = Flash::new(FLASH_SIZE);
        f.mem[..STORAGE.start].fill(OTHER_DATA);
        f.mem[STORAGE.end..].fill(OTHER_DATA);
        f
    }

    // ---- ネットワーク ----

    /// ずっとつながらないネットワーク
    struct NoNetwork;

    /// 送受信しないので、作られることはない
    enum NoToken {}

    impl RxToken for NoToken {
        fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, _: F) -> R {
            match self {}
        }
    }

    impl TxToken for NoToken {
        fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, _: usize, _: F) -> R {
            match self {}
        }
    }

    impl Driver for NoNetwork {
        type RxToken<'a> = NoToken;
        type TxToken<'a> = NoToken;

        fn receive(&mut self, _: &mut Context) -> Option<(NoToken, NoToken)> {
            None
        }

        fn transmit(&mut self, _: &mut Context) -> Option<NoToken> {
            None
        }

        fn link_state(&mut self, _: &mut Context) -> LinkState {
            LinkState::Down
        }

        fn capabilities(&self) -> Capabilities {
            let mut c = Capabilities::default();
            c.max_transmission_unit = 1500;
            c
        }

        fn hardware_address(&self) -> HardwareAddress {
            HardwareAddress::Ip
        }
    }

    fn offline_stack() -> Stack<'static> {
        let resources = Box::leak(Box::new(StackResources::<3>::new()));
        embassy_net::new(NoNetwork, Config::default(), resources, 0).0
    }

    // ---- ボード ----

    /// ボードの外とやり取りしたもの
    #[derive(Default)]
    struct Outside {
        /// PC から届く要求
        requests: RefCell<VecDeque<Request>>,
        /// PC への返答
        responses: RefCell<Vec<Response>>,
        /// Link が受け取った Wi-Fi の設定。動いた回数だけ入る
        links: RefCell<Vec<Option<WifiConfig>>>,
    }

    struct MockPort<'a>(&'a Outside);

    impl SetupPort for MockPort<'_> {
        async fn run<H>(self, mut handle: H)
        where
            H: FnMut(Request) -> Response,
        {
            loop {
                let request = poll_fn(|_| match self.0.requests.borrow_mut().pop_front() {
                    Some(r) => Poll::Ready(r),
                    None => Poll::Pending,
                })
                .await;

                let restart = request.needs_restart();
                let response = handle(request);
                let done = restart && response == Response::Success;
                self.0.responses.borrow_mut().push(response);
                if done {
                    return;
                }
            }
        }
    }

    struct MockLink<'a>(&'a Outside);

    impl Link for MockLink<'_> {
        async fn run(self, wifi: Option<WifiConfig>) {
            self.0.links.borrow_mut().push(wifi);
            pending().await
        }
    }

    /// 電源の入ったボード
    struct Device<'a> {
        outside: &'a Outside,
        run: Stepper<Pin<Box<dyn Future<Output = ()> + 'a>>>,
    }

    impl<'a> Device<'a> {
        /// 起動して、要求を待つところまで進める
        fn power_on(flash: &'a mut Flash, outside: &'a Outside) -> Self {
            let board = Board {
                flash,
                storage_start: STORAGE.start as u32,
                port: MockPort(outside),
                link: MockLink(outside),
                stack: offline_stack(),
                rng: RngSource::new([1; 32]),
                limits: Limits {
                    setup: SetupLimit {
                        wifi: true,
                        max_relays: 1,
                    },
                    session: SessionLimit::DEFAULT,
                    relay: RelayLimit::DEFAULT,
                    buffers: BufferSizes::DEFAULT,
                },
            };

            let mut run = Stepper::new(Box::pin(board.run()) as Pin<Box<dyn Future<Output = ()>>>);
            assert!(run.step().is_none(), "要求が届く前に run が返った");
            Self { outside, run }
        }

        /// 要求を 1 つ送る
        /// 返答と、run が返ったか（再起動するか）を返す
        fn send(&mut self, request: Request) -> (Response, bool) {
            self.outside.requests.borrow_mut().push_back(request);
            let restart = self.run.step().is_some();
            let response = self.outside.responses.borrow_mut().pop();
            (response.expect("返答がない"), restart)
        }
    }

    fn wifi() -> WifiConfig {
        WifiConfig {
            ssid: "home".into(),
            password: Zeroizing::new("password".into()),
        }
    }

    fn set_wifi() -> Request {
        let WifiConfig { ssid, password } = wifi();
        Request::SetWifi { ssid, password }
    }

    fn set_relays() -> Request {
        Request::SetRelays(vec!["wss://relay.example.com".into()])
    }

    fn import_key() -> Request {
        Request::ImportKey(SecretKey::from_slice(&[2; 32]).unwrap())
    }

    /// 起動して requests をすべて送り、再起動する
    fn configure(flash: &mut Flash, requests: impl IntoIterator<Item = Request>) {
        let outside = Outside::default();
        let mut d = Device::power_on(flash, &outside);
        for request in requests {
            assert_eq!(d.send(request), (Response::Success, false));
        }
        assert_eq!(d.send(Request::Restart), (Response::Success, true));
        assert!(
            outside.links.borrow().is_empty(),
            "設定がそろう前に Link を動かした"
        );
    }

    /// 起動に必要な設定がすべて入った Flash
    fn configured_flash() -> Flash {
        let mut f = new_flash();
        configure(&mut f, [set_wifi(), set_relays(), import_key()]);
        f
    }

    /// 設定して再起動すると、保存した Wi-Fi の設定が Link に渡り、App が動くこと
    /// 設定の範囲の外には書き込まない
    #[test]
    fn configured_board_runs_app_after_restart() {
        let _t = mock_time();
        let mut f = configured_flash();

        let outside = Outside::default();
        let mut d = Device::power_on(&mut f, &outside);
        assert_eq!(*outside.links.borrow(), [Some(wifi())]);

        // App が動いていなければ NotRunning になる
        assert_eq!(
            d.send(Request::StartPairing),
            (Response::Error(ErrorCode::ClockNotReady), false)
        );
        drop(d);

        let (before, after) = (&f.mem[..STORAGE.start], &f.mem[STORAGE.end..]);
        assert!(
            before.iter().chain(after).all(|&b| b == OTHER_DATA),
            "設定の範囲の外に書き込んだ"
        );
    }

    /// 鍵があっても、ほかの設定が足りなければ App も Link も動かさないこと
    #[test]
    fn incomplete_settings_do_not_start_app() {
        let _t = mock_time();
        let mut f = new_flash();
        configure(&mut f, [set_wifi(), import_key()]);

        let outside = Outside::default();
        let mut d = Device::power_on(&mut f, &outside);
        assert_eq!(
            d.send(Request::StartPairing),
            (Response::Error(ErrorCode::NotRunning), false)
        );
        assert!(outside.links.borrow().is_empty());
    }

    /// 鍵の領域が壊れていても、FactoryReset で最初の状態に戻せること
    #[test]
    fn broken_key_can_be_reset() {
        let _t = mock_time();
        let mut f = configured_flash();
        let seckey = layout::<Flash>(STORAGE.start as u32).seckey;
        f.mem[seckey.start as usize..seckey.end as usize].fill(0);

        let outside = Outside::default();
        let mut d = Device::power_on(&mut f, &outside);
        assert_eq!(
            d.send(Request::StartPairing),
            (Response::Error(ErrorCode::Storage), false)
        );
        assert_eq!(d.send(Request::FactoryReset), (Response::Success, true));
        drop(d);

        let mut d = Device::power_on(&mut f, &outside);
        assert_eq!(
            d.send(Request::StartPairing),
            (Response::Error(ErrorCode::NoKey), false)
        );
    }

    /// App やネットワークの処理が動き続けていても、再起動の要求で run が返ること
    #[test]
    fn restart_stops_running_app() {
        let _t = mock_time();
        for request in [Request::Restart, Request::FactoryReset] {
            let mut f = configured_flash();
            let outside = Outside::default();
            let mut d = Device::power_on(&mut f, &outside);
            assert_eq!(outside.links.borrow().len(), 1, "Link が動いていない");
            assert_eq!(d.send(request), (Response::Success, true));
        }
    }

    /// start から 6 スロットを隙間なく並べること
    /// 1 スロットは、消去単位が MIN_SLOT より大きければ消去単位に合わせる
    #[test]
    fn layout_follows_erase_size() {
        fn regions<const E: usize>() -> [Range<u32>; 3] {
            let l = layout::<MockFlash<1, 1, E>>(0x10000);
            [l.seckey, l.network, l.session]
        }

        let min = [0x10000..0x12000, 0x12000..0x14000, 0x14000..0x16000];
        assert_eq!(regions::<256>(), min);
        assert_eq!(regions::<4096>(), min);
        assert_eq!(
            regions::<8192>(),
            [0x10000..0x14000, 0x14000..0x18000, 0x18000..0x1C000]
        );
    }
}
