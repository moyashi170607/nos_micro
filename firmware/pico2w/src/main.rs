#![no_std]
#![no_main]

use core::panic::PanicInfo;

use cortex_m::peripheral::SCB;
use cyw43_link::Cyw43Link;
use cyw43_pio::{PioSpi, RM2_CLOCK_DIVIDER};
use embassy_executor::Spawner;
use embassy_rp::{
    bind_interrupts, dma,
    flash::{Blocking, Flash},
    gpio::{Level, Output},
    peripherals::{DMA_CH0, PIO0, TRNG, USB},
    pio::{self, Pio},
    trng::{self, Trng},
    usb,
};
use embedded_alloc::LlffHeap;
use firmware_common::{
    connection::BufferSizes,
    launcher::{Board, Limits, RelayLimit, SessionLimit, SetupLimit},
    rng::RngSource,
    usb::UsbPort,
};

const FLASH_SIZE: usize = 4 * 1024 * 1024;
/// memory.x で空けた末尾 32K の先頭
/// 使うのは 24K。最後のセクタは UF2での書き込み時に消えることがあるので使わない
const STORAGE_START: u32 = (FLASH_SIZE - 32 * 1024) as u32;

const MAX_RELAYS: usize = 3;
const SOCKETS: usize = MAX_RELAYS + 3;

const HEAP_SIZE: usize = 300 * 1024;

#[global_allocator]
static HEAP: LlffHeap = LlffHeap::empty();

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    SCB::sys_reset()
}

bind_interrupts!(struct Irqs {
    USBCTRL_IRQ => usb::InterruptHandler<USB>;
    PIO0_IRQ_0 => pio::InterruptHandler<PIO0>;
    DMA_IRQ_0 => dma::InterruptHandler<DMA_CH0>;
    TRNG_IRQ => trng::InterruptHandler<TRNG>;
});

#[embassy_executor::main(
    executor = "embassy_rp::executor::Executor",
    entry = "cortex_m_rt::entry"
)]
async fn main(_spawner: Spawner) {
    unsafe {
        embedded_alloc::init!(HEAP, HEAP_SIZE);
    }

    let p = embassy_rp::init(Default::default());

    let mut seed = [0u8; 32];

    // embassy-rp 0.10.0 の既定値（25）だと、待つ間にコアが眠ると検査に落ち続けて終わらないことがある
    // 次の版では既定値が 200 になるので、上げたら消してよい
    let mut trng_config = trng::Config::default();
    trng_config.sample_count = 200;

    Trng::new(p.TRNG, Irqs, trng_config)
        .fill_bytes(&mut seed)
        .await;

    let rng = RngSource::new(seed);

    let mut pio = Pio::new(p.PIO0, Irqs);
    let spi = PioSpi::new(
        &mut pio.common,
        pio.sm0,
        RM2_CLOCK_DIVIDER,
        pio.irq0,
        Output::new(p.PIN_25, Level::High),
        p.PIN_24,
        p.PIN_29,
        dma::Channel::new(p.DMA_CH0, Irqs),
    );

    let pwr = Output::new(p.PIN_23, Level::High);
    let (link, stack) = Cyw43Link::new::<SOCKETS>(pwr, spi, &rng).await;

    Board {
        flash: Flash::<_, Blocking, FLASH_SIZE>::new_blocking(p.FLASH),
        storage_start: STORAGE_START,
        port: UsbPort {
            driver: usb::Driver::new(p.USB, Irqs),
            max_power_ma: 500,
        },
        link,
        stack,
        rng,
        limits: Limits {
            setup: SetupLimit {
                wifi: true,
                max_relays: MAX_RELAYS,
            },
            session: SessionLimit::DEFAULT,
            relay: RelayLimit::DEFAULT,
            buffers: BufferSizes::DEFAULT,
        },
    }
    .run()
    .await;

    SCB::sys_reset();
}
