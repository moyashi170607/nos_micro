#![allow(async_fn_in_trait)]

use crate::server::WsServer;

/// リレーと接続するためのtrait
pub trait InternetConnector {
    type Error: core::fmt::Debug;

    /// 接続1本ぶんの作業領域（TCP・TLS のバッファなど）
    /// 呼び出し側が接続ごとに new_buffers で1つ用意し、再接続では使い回す
    type Buffers;

    /// 接続1本ぶんの Buffers を作る
    fn new_buffers(&self) -> Self::Buffers;

    /// connect が返す接続。connector と Buffers を借りる
    type Connection<'a>: Connection<Error = Self::Error>
    where
        Self: 'a;

    /// リレーに接続する
    /// server の文字列は connect の間だけ借りる
    async fn connect<'a>(
        &'a self,
        server: WsServer<'_>,
        buffers: &'a mut Self::Buffers,
    ) -> Result<Self::Connection<'a>, Self::Error>;
}

/// リレーとの接続1本
/// - サーバーの ping に pong を返す
/// - 一定時間ごとに ping を送り、pong が返ってこなければ接続が死んだとみなす
/// - 実装がpingを受け持つこと
pub trait Connection {
    type Error: core::fmt::Debug;

    /// 1件送る
    async fn send(&mut self, message: &[u8]) -> Result<(), Self::Error>;

    /// 1件届くまで待ち、bufに書き込んだ部分を返す
    /// - bufに入らないメッセージは捨てる
    /// - 接続が死んだら（pong が返らない・相手が閉じた）Err を返す
    /// - 途中で Future を捨てたら、接続し直すこと
    async fn receive<'a>(&mut self, buf: &'a mut [u8]) -> Result<&'a [u8], Self::Error>;
}
