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

const DEFAULT_NTP_SERVERS: [&str; 3] = ["time.google.com", "time.cloudflare.com", "time.aws.com"];
const NTP_PORT: u16 = 123;

/// 応答を待つ時間
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);
/// 失敗したときの待ち時間
const RETRY: Duration = Duration::from_secs(30);
/// 合わせ直す間隔の初期値
const RESYNC: Duration = Duration::from_secs(10 * 60);
/// KoD の RATE で間隔を延ばすときの上限
const BACKOFF_MAX: Duration = Duration::from_secs(4 * 60 * 60);

/// 同じサーバーで何回続けて失敗したら次へ移るか
const MAX_FAILURES: u8 = 3;

pub async fn run_ntp_task(stack: Stack<'_>, clock: &BoardClock) -> ! {
    let context = NtpContext::new(EmbassyTimestampGenerator::default());

    // DENY / RSTR で拒否されたサーバー
    // true のものには二度と送らない
    let mut denied = [false; DEFAULT_NTP_SERVERS.len()];
    // 今使っているサーバーの番号
    let mut current = 0;
    // 今のサーバーで続けて失敗した回数
    let mut failures: u8 = 0;
    // 合わせ直す間隔 RATEを受けると倍になり、サーバーを替えるとRESYNCに
    let mut interval = RESYNC;

    loop {
        stack.wait_config_up().await;

        let host = DEFAULT_NTP_SERVERS[current];

        let wait = match sync_once(stack, context, host).await {
            Ok((unix_us, at)) => {
                clock.set(unix_us, at);
                failures = 0;
                interval
            }

            Err(Error::KissOfDeath(KissOfDeathCode::Rate)) => {
                failures = 0;
                interval = (interval * 2).clamp(RESYNC, BACKOFF_MAX);
                interval
            }

            Err(Error::KissOfDeath(KissOfDeathCode::Deny))
            | Err(Error::KissOfDeath(KissOfDeathCode::Rstr)) => {
                // このサーバーには二度と送らない
                denied[current] = true;
                let Some(next) = next_server(&denied, current) else {
                    // 全サーバーに拒否された
                    // もうどこにも送れないので止まる
                    loop {
                        core::future::pending::<()>().await;
                    }
                };
                current = next;
                failures = 0;
                interval = RESYNC;
                continue;
            }

            Err(_) => {
                failures += 1;
                if failures >= MAX_FAILURES {
                    // 次の使えるサーバーへ。ほかが全部拒否済みなら今のサーバーのまま
                    current = next_server(&denied, current).unwrap_or(current);
                    failures = 0;
                    interval = RESYNC;
                }
                RETRY
            }
        };

        Timer::after(wait).await;
    }
}

/// 1回問い合わせて(UNIX 時刻[µs], そのときの Instant) を返す
async fn sync_once(
    stack: Stack<'_>,
    context: NtpContext<EmbassyTimestampGenerator>,
    host: &str,
) -> sntpc::Result<(u64, Instant)> {
    let addr = stack
        .dns_query(host, DnsQueryType::A)
        .await
        .map_err(|_| Error::AddressResolve)?;

    let ip = match addr.first() {
        Some(IpAddress::Ipv4(v4)) => IpAddr::V4(*v4),
        _ => return Err(Error::AddressResolve),
    };

    let server = SocketAddr::new(ip, NTP_PORT);

    let mut rx_meta = [PacketMetadata::EMPTY; 1];
    let mut rx_buf = [0u8; 64];
    let mut tx_meta = [PacketMetadata::EMPTY; 1];
    let mut tx_buf = [0u8; 64];

    let mut socket = UdpSocket::new(stack, &mut rx_meta, &mut rx_buf, &mut tx_meta, &mut tx_buf);

    socket.bind(0).map_err(|_| Error::Network)?;

    let socket_wrap = UdpSocketWrapper::new(socket);

    let res = with_timeout(RESPONSE_TIMEOUT, get_time(server, &socket_wrap, context))
        .await
        .map_err(|_| Error::Network)??;

    let at = Instant::now();

    let unix_us = res.sec() * 1_000_000
        + u64::from(fraction_to_microseconds(res.sec_fraction()))
        + res.roundtrip() / 2;

    Ok((unix_us, at))
}

/// `from` の次から一周して、拒否されていないサーバーの番号を返す
/// `from` 自身も最後に見るので、拒否されていなければ `from` が返る
/// 全サーバーが拒否済みなら None
fn next_server(denied: &[bool], from: usize) -> Option<usize> {
    let n = denied.len();
    (1..=n).map(|i| (from + i) % n).find(|&i| !denied[i])
}
