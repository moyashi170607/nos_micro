//! CYW43439 に起動のたびに送り込むファイルと、その書き込み
//!
//! embassy の cyw43-v0.7.0 タグの cyw43-firmware/ から取得
//! cyw43 を上げるときは、同じ版のタグのものに差し替えること

#![no_std]
extern crate alloc;

use alloc::boxed::Box;
use cyw43::{
    A4, Aligned, Control, JoinOptions, NetDriver, Runner, SpiBus, SpiBusCyw43, State, aligned_bytes,
};
use embassy_futures::join::join3;
use embassy_net::{Config, Stack, StackResources};
use embassy_time::{Duration, with_timeout};
use embedded_hal::digital::OutputPin;
use firmware_common::launcher::{Link, WifiConfig};
use firmware_common::rng::RngSource;
use rand_core::RngCore;

static FIRMWARE: &Aligned<A4, [u8]> = aligned_bytes!("../include/43439A0.bin");
static NVRAM: &Aligned<A4, [u8]> = aligned_bytes!("../include/nvram_rp2040.bin");
pub static CLM: &Aligned<A4, [u8]> = aligned_bytes!("../include/43439A0_clm.bin");

/// アクセスポイントへの参加を待つ上限
const JOIN_TIMEOUT: Duration = Duration::from_secs(30);
/// 参加したあと、リンクが上がるのを待つ上限
/// 参加に失敗したときは、次に試すまでの間隔になる
const LINK_TIMEOUT: Duration = Duration::from_secs(5);

pub struct Cyw43Link<PWR, SPI> {
    runner: Runner<'static, SpiBus<PWR, SPI>>,
    net: embassy_net::Runner<'static, NetDriver<'static>>,
    control: Control<'static>,
    stack: Stack<'static>,
}

impl<PWR: OutputPin, SPI: SpiBusCyw43> Cyw43Link<PWR, SPI> {
    ///　チップにファームウェアを書き込んで起動し、その上にStackを作る
    /// SOCK は Board::stack に書いてある数以上にすること
    /// バッファを解放しないので、起動ごとに1回だけ呼ぶこと
    pub async fn new<const SOCK: usize>(
        pwr: PWR,
        spi: SPI,
        rng: &RngSource,
    ) -> (Self, Stack<'static>) {
        let state = Box::leak(Box::new(State::new()));
        let (device, control, runner) = cyw43::new(state, pwr, spi, FIRMWARE, NVRAM).await;

        let resources = Box::leak(Box::new(StackResources::<SOCK>::new()));
        let (stack, net) = embassy_net::new(
            device,
            Config::dhcpv4(Default::default()),
            resources,
            rng.derive().next_u64(),
        );

        let link = Self {
            runner,
            net,
            control,
            stack,
        };

        (link, stack)
    }
}

impl<PWR: OutputPin, SPI: SpiBusCyw43> Link for Cyw43Link<PWR, SPI> {
    async fn run(self, wifi: Option<WifiConfig>) {
        let Self {
            runner,
            mut net,
            mut control,
            stack,
        } = self;

        let keep_joined = async {
            control.init(CLM).await;
            control
                .set_power_management(cyw43::PowerManagementMode::PowerSave)
                .await;

            let Some(WifiConfig { ssid, password }) = wifi else {
                return;
            };

            loop {
                if !stack.is_link_up() {
                    let options = if password.is_empty() {
                        JoinOptions::new_open()
                    } else {
                        JoinOptions::new(password.as_bytes())
                    };

                    // 失敗したかは次のリンクの状態から判断する
                    let _ = with_timeout(JOIN_TIMEOUT, control.join(&ssid, options)).await;
                }

                if with_timeout(LINK_TIMEOUT, stack.wait_link_up())
                    .await
                    .is_ok()
                {
                    stack.wait_link_down().await;
                }
            }
        };

        join3(runner.run(), net.run(), keep_joined).await;
    }
}

/// チップにファームウェアを書き込んで起動する
/// State を解放しないので、起動ごとに1回だけ呼ぶこと
pub async fn start<PWR: OutputPin, SPI: SpiBusCyw43>(
    pwr: PWR,
    spi: SPI,
) -> (
    NetDriver<'static>,
    Control<'static>,
    Runner<'static, SpiBus<PWR, SPI>>,
) {
    let state = Box::leak(Box::new(State::new()));
    cyw43::new(state, pwr, spi, FIRMWARE, NVRAM).await
}
