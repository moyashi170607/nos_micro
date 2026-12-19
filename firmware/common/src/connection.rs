//! embassy-net の上でリレーにつなぐ（Wi-Fi・Ethernet のボード向け）

use alloc::boxed::Box;
use alloc::vec;

use embassy_net::{
    IpAddress, Stack,
    dns::{self, DnsQueryType},
    tcp::{self, TcpSocket},
};
use embassy_time::{Duration, with_timeout};
use embedded_tls::{
    Aes128GcmSha256, TlsConfig, TlsConnection, TlsContext, TlsError, UnsecureProvider,
};
use rand_chacha::ChaCha20Rng;
use relay::connector::{Connection, InternetConnector};
use relay::server::WsServer;

use crate::rng::RngSource;
use crate::ws::{WsConnection, WsError};

mod transport;
pub use transport::{Transport, TransportError};

/// 名前解決・TCP 接続・TLS のハンドシェイクを終えるまでの上限
/// WebSocket のハンドシェイクは ws 側の HANDSHAKE_TIMEOUT で別に切る
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

const TCP_RX_LEN: usize = 4096;
const TCP_TX_LEN: usize = 4096;
/// 暗号化された TLS レコード1つの最大の大きさ
/// これより小さいと、大きいレコードを送ってくるサーバーと話せない
const TLS_READ_LEN: usize = 16640;
/// 送るメッセージは、この大きさごとのレコードに分けて送られる
const TLS_WRITE_LEN: usize = 4096;
/// 101 応答のヘッダーを読む領域
const WS_HEADER_LEN: usize = 2048;
