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

use crate::ws::{WsConnection, WsError};
use crate::{rng::RngSource, ws};

mod transport;
pub use transport::{Transport, TransportError};

/// 名前解決・TCP 接続・TLS のハンドシェイクを終えるまでの上限
/// WebSocket のハンドシェイクは ws 側の HANDSHAKE_TIMEOUT で別に切る
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// 暗号化された TLS レコード1つの最大の大きさ
/// これより小さいと、大きいレコードを送ってくるサーバーと話せない
pub const TLS_RECORD_MAX: usize = 16640;

/// embedded-tls がレコードごとに使う分
const TLS_RECORD_OVERHEAD: usize = embedded_tls::TLS_RECORD_OVERHEAD;

/// 101 応答のヘッダーを読む領域
const WS_HEADER_LEN: usize = 2048;

/// バッファの大きさを決めるstruct
/// ボード側で設定されることを想定
#[derive(Debug, Clone, Copy)]
pub struct BufferSizes {
    /// TCP の受信ウィンドウ
    /// 最大セグメントサイズ（1460）より小さいと遅くなる
    pub tcp_rx: usize,
    /// ACKを待つ送信データ
    /// tls_write より小さいと、1レコード送るのに何度も ACK を待つ
    pub tcp_tx: usize,
    /// 受け取る TLS レコード1つの大きさ
    /// TLS_RECORD_MAX 未満にすると、次のときに失敗する
    /// - 証明書チェーンを含むハンドシェイクのレコードが入らない
    /// - つないだ後にこれより大きいレコードが届く
    pub tls_read: usize,
    /// 送るTLSレコードの1つの大きさ
    /// TLS_RECORD_OVERHEAD(128)より大きくすること
    pub tls_write: usize,
}

impl BufferSizes {
    pub const DEFAULT: Self = Self {
        tcp_rx: 2048,
        tcp_tx: 2048,
        tls_read: TLS_RECORD_MAX,
        tls_write: 2048,
    };
}

impl Default for BufferSizes {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[derive(Debug)]
pub enum NetError {
    /// 名前の解決に失敗
    Dns(dns::Error),
    /// 名前解決の結果に、利用できるアドレスがなかった
    NoAddress,
    /// TCPの接続に失敗
    Tcp(tcp::ConnectError),
    /// TLSのハンドシェイクに失敗
    Tls(TlsError),
    /// CONNECT_TIMEOUTまでにTLSまで終わらなかった
    Timeout,
    /// WebSocketのハンドシェイク・送受信
    Ws(WsError<TransportError>),
}

/// 接続1本のbuffer。再接続時も使い回す
/// サイズが大きいのでヒープに取る
pub struct ConnectionBuffers {
    tcp_rx: Box<[u8]>,
    tcp_tx: Box<[u8]>,
    tls_read: Box<[u8]>,
    tls_write: Box<[u8]>,
}

impl ConnectionBuffers {
    fn new(size: BufferSizes) -> Self {
        Self {
            tcp_rx: zeroed(size.tcp_rx),
            tcp_tx: zeroed(size.tcp_tx),
            tls_read: zeroed(size.tls_read),
            tls_write: zeroed(size.tls_write),
        }
    }
}

fn zeroed(len: usize) -> Box<[u8]> {
    vec![0; len].into_boxed_slice()
}

/// リレーとの接続1本
pub struct RelayConnection<'a> {
    ws: WsConnection<Transport<'a>, ChaCha20Rng>,
}

impl Connection for RelayConnection<'_> {
    type Error = NetError;

    async fn receive<'a>(&mut self, buf: &'a mut [u8]) -> Result<&'a [u8], Self::Error> {
        self.ws.recv(buf).await.map_err(NetError::Ws)
    }

    async fn send(&mut self, message: &[u8]) -> Result<(), Self::Error> {
        self.ws.send(message).await.map_err(NetError::Ws)
    }
}

/// embassy-net の Stack でリレーにつなぐ
/// 本数の上限は StackResources のソケット数（DNS・NTP の分も足すこと）
pub struct EmbassyConnector<'d> {
    stack: Stack<'d>,
    /// 接続ごとに乱数器を作る
    rng: &'d RngSource,
    /// Bufferの大きさ
    sizes: BufferSizes,
}

impl<'d> EmbassyConnector<'d> {
    pub fn new(stack: Stack<'d>, rng: &'d RngSource, sizes: BufferSizes) -> Self {
        assert!(sizes.tcp_rx > 0 && sizes.tcp_tx > 0);
        assert!(sizes.tls_read > TLS_RECORD_OVERHEAD);
        assert!(sizes.tls_write > TLS_RECORD_OVERHEAD);
        Self { stack, rng, sizes }
    }

    /// IPv4アドレスを1つ引く
    async fn resolve(&self, host: &str) -> Result<IpAddress, NetError> {
        let addrs = self
            .stack
            .dns_query(host, DnsQueryType::A)
            .await
            .map_err(NetError::Dns)?;

        addrs.first().copied().ok_or(NetError::NoAddress)
    }

    /// TCPでつなぎ、wss://ならTLSのハンドシェイクも行う
    async fn open_transport<'a>(
        &self,
        server: WsServer<'_>,
        buffers: &'a mut ConnectionBuffers,
    ) -> Result<Transport<'a>, NetError>
    where
        'd: 'a,
    {
        let addr = self.resolve(server.host).await?;

        let mut socket = TcpSocket::new(self.stack, &mut buffers.tcp_rx, &mut buffers.tcp_tx);
        socket
            .connect((addr, server.port))
            .await
            .map_err(NetError::Tcp)?;

        if !server.tls {
            return Ok(Transport::Plain(socket));
        }

        let mut tls = TlsConnection::new(socket, &mut buffers.tls_read, &mut buffers.tls_write);

        let config = TlsConfig::new()
            .enable_rsa_signatures()
            .with_server_name(server.host);

        // 証明書は検証しない
        let provider = UnsecureProvider::new::<Aes128GcmSha256>(self.rng.derive());

        tls.open(TlsContext::new(&config, provider))
            .await
            .map_err(NetError::Tls)?;

        Ok(Transport::Tls(tls))
    }
}

impl<'d> InternetConnector for EmbassyConnector<'d> {
    type Error = NetError;
    type Buffers = ConnectionBuffers;
    type Connection<'a>
        = RelayConnection<'a>
    where
        Self: 'a;

    fn new_buffers(&self) -> ConnectionBuffers {
        ConnectionBuffers::new(self.sizes)
    }

    async fn connect<'a>(
        &'a self,
        server: WsServer<'_>,
        buffers: &'a mut Self::Buffers,
    ) -> Result<Self::Connection<'a>, Self::Error> {
        // リンクが落ちている間は、ここで待つ
        self.stack.wait_config_up().await;

        let transport = with_timeout(CONNECT_TIMEOUT, self.open_transport(server, buffers))
            .await
            .map_err(|_| NetError::Timeout)??;

        let mut scratch = vec![0u8; ws::HANDSHAKE_BUF_LEN];

        let ws = WsConnection::open(
            transport,
            self.rng.derive(),
            server.host,
            server.path,
            &mut scratch,
        )
        .await
        .map_err(NetError::Ws)?;

        Ok(RelayConnection { ws })
    }
}
