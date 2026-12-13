#![no_std]
#![allow(async_fn_in_trait)]

/// 乱数を所得するためtrait
pub trait RngGenerator {
    /// 乱数で配列を埋める
    /// 真乱数を用いること
    fn fill(&mut self, dest: &mut [u8]);

    fn byte32(&mut self) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        self.fill(&mut bytes);
        bytes
    }
}

/// 現在の時間を取得するためのtrait
pub trait Clock {
    /// 現在時間をUNIX秒で返す
    /// 時間を取得できないときはNone
    fn now(&self) -> Option<u64>;

    fn set(&mut self, unix_secs: u64);
}

/// 接続先のサーバー
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Server<'a> {
    /// リレーなど（ws:// / wss://）
    /// URL は分割してから渡す（relay::server::parse_ws_url）
    WebSocket {
        /// wss:// なら true
        tls: bool,
        host: &'a str,
        port: u16,
        /// "/" から始まる。クエリも含む
        path: &'a str,
    },
    /// NTP など
    Udp { host: &'a str, port: u16 },
}

/// インターネットと接続するためのtrait
pub trait InternetConnector {
    type Error: core::fmt::Debug;

    /// 接続1本ぶんの作業領域（TCP・TLS のバッファなど）
    /// 呼び出し側が接続ごとに1つ用意し、再接続では使い回す
    type Buffers: Default;

    /// connect が返す接続。connector と Buffers を借りる
    type Connection<'a>: Connection<Error = Self::Error>
    where
        Self: 'a;

    /// サーバーに接続する
    /// server の文字列は connect の間だけ借りる
    async fn connect<'a>(
        &'a self,
        server: Server<'_>,
        buffers: &'a mut Self::Buffers,
    ) -> Result<Self::Connection<'a>, Self::Error>;
}

/// サーバーとの接続1本
pub trait Connection {
    type Error: core::fmt::Debug;

    /// 1件送る
    async fn send(&mut self, message: &[u8]) -> Result<(), Self::Error>;

    /// 1件届くまで待ち、bufに書き込んだ部分を返す
    /// bufに入らないメッセージは捨てる
    /// 途中で Future を捨てたら、接続し直すこと
    async fn receive<'a>(&mut self, buf: &'a mut [u8]) -> Result<&'a [u8], Self::Error>;
}

/// プログラムの状態
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// 初期設定待ち
    Setup,
    /// ネットワーク、リレーに接続中
    Connecting,
    /// リクエスト待ち
    Ready,
    /// ペアリング中
    Pairing,
    /// 署名した
    Sign,
    /// エラー
    Error,
}

/// 状態をLED等で示すためのtrait
pub trait StatusIndicator {
    fn show(&mut self, status: Status);
}

/// ユーザーの入力
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserAction {
    /// secretの発行
    StartPairing,
    /// ペアリングの全解除
    RevokeAll,
    /// Flashを消去し、再起動
    HardReset,
    /// 再起動
    Restart,
}
