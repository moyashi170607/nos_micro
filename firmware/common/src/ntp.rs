use core::net::{IpAddr, SocketAddr};

use embassy_net::{
    IpAddress, Stack,
    dns::DnsQueryType,
    udp::{PacketMetadata, UdpSocket},
};
use embassy_time::{Duration, Instant, Timer, with_timeout};
use sntpc::{Error, KissOfDeathCode, NtpContext, fraction_to_microseconds, get_time};
use sntpc_net_embassy::UdpSocketWrapper;
use sntpc_time_embassy::EmbassyTimestampGenerator;

use crate::clock::BoardClock;

const DEFAULT_NTP_SERVER: &str = "time.google.com";
const NTP_PORT: u16 = 123;

/// 応答を待つ時間
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);
/// 失敗したときの待ち時間
const RETRY: Duration = Duration::from_secs(30);
/// 合わせたあと、次に合わせ直すまで
const RESYNC: Duration = Duration::from_secs(10 * 60);
/// KoD の RATE で間隔を延ばすときの上限
const BACKOFF_MAX: Duration = Duration::from_secs(4 * 60 * 60);

pub async fn run_ntp_task(stack: Stack<'_>, clock: &BoardClock) -> ! {
    let mut rx_meta = [PacketMetadata::EMPTY; 4];
    let mut rx_buf = [0u8; 128];
    let mut tx_meta = [PacketMetadata::EMPTY; 4];
    let mut tx_buf = [0u8; 128];

    let mut socket = UdpSocket::new(stack, &mut rx_meta, &mut rx_buf, &mut tx_meta, &mut tx_buf);

    socket.bind(0).unwrap();

    let socket_wrap = UdpSocketWrapper::new(socket);
    let context = NtpContext::new(EmbassyTimestampGenerator::default());

    let mut backoff = RETRY;

    loop {
        stack.wait_config_up().await;

        let wait = match sync_once(stack, &socket_wrap, context).await {
            Ok((unix_us, at)) => {
                clock.set(unix_us, at);
                backoff = RETRY;
                RESYNC
            }

            Err(Error::KissOfDeath(KissOfDeathCode::Rate)) => {
                backoff = (backoff * 2).min(BACKOFF_MAX);
                backoff
            }

            Err(_) => RETRY,
        };

        Timer::after(wait).await;
    }
}

/// 1回問い合わせて(UNIX 時刻[µs], そのときの Instant) を返す
async fn sync_once(
    stack: Stack<'_>,
    socket: &UdpSocketWrapper<'_>,
    context: NtpContext<EmbassyTimestampGenerator>,
) -> sntpc::Result<(u64, Instant)> {
    let addr = stack
        .dns_query(DEFAULT_NTP_SERVER, DnsQueryType::A)
        .await
        .map_err(|_| Error::AddressResolve)?;

    let ip = match addr.first() {
        Some(IpAddress::Ipv4(v4)) => IpAddr::V4(*v4),
        _ => return Err(Error::AddressResolve),
    };

    let server = SocketAddr::new(ip, NTP_PORT);

    let res = with_timeout(RESPONSE_TIMEOUT, get_time(server, socket, context))
        .await
        .map_err(|_| Error::Network)??;

    let at = Instant::now();

    let unix_us = res.sec() * 1_000_000
        + u64::from(fraction_to_microseconds(res.sec_fraction()))
        + res.roundtrip() / 2;

    Ok((unix_us, at))
}
