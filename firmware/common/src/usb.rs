//! USB シリアル（CDC-ACM）で設定の要求を受ける

use alloc::boxed::Box;

use embassy_futures::select::select;
use embassy_time::{Duration, Timer};
use embassy_usb::class::cdc_acm::{CdcAcmClass, State};
use embassy_usb::driver::Driver;
use embassy_usb::{Builder, Config};
use setup::{Request, Response};

use crate::serial::{self, Exit, SetupPort};

/// フルスピードのバルク転送の上限
const PACKET: usize = 64;

/// 再起動する前に、最後の返答がPCに届くのを待つ時間
/// CDCのFlushは何もしないので、時間で待つ
const DRAIN: Duration = Duration::from_millis(100);

pub struct UsbPort<D> {
    pub driver: D,
    /// PCに申告する最大電流(500まで)
    pub max_power_ma: u16,
}

impl<D: Driver<'static>> SetupPort for UsbPort<D> {
    /// バッファを解放しないので、起動ごとに1回だけ呼ぶこと
    async fn run<H>(self, mut handle: H)
    where
        H: FnMut(Request) -> Response,
    {
        let (vid, pid) = setup::USB_ID;
        let mut config = Config::new(vid, pid);
        config.manufacturer = Some("KotukoHumibana");
        config.product = Some("nos_micro");
        config.max_power = self.max_power_ma;

        let mut builder = Builder::new(
            self.driver,
            config,
            leak([0u8; 256]),
            leak([0u8; 256]),
            &mut [],
            leak([0u8; 256]),
        );

        let class = CdcAcmClass::new(&mut builder, leak(State::new()), PACKET as u16);
        let mut device = builder.build();

        let (mut tx, rx) = class.split();
        let mut rx = rx.into_buffered(leak([0u8; PACKET]));

        let serve = async {
            loop {
                rx.wait_connection().await;
                if serial::serve(&mut rx, &mut tx, &mut handle).await == Exit::Restart {
                    Timer::after(DRAIN).await;
                    return;
                }
            }
        };

        select(device.run(), serve).await;
    }
}

fn leak<T>(value: T) -> &'static mut T {
    Box::leak(Box::new(value))
}
