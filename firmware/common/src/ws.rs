use edge_http::ws::NONCE_LEN;
use edge_ws::FrameType;
use embedded_io_async::{Read, Write};
use rand_core::CryptoRngCore;

use crate::ws::{
    frame::{Incoming, Receiver},
    handshake::{HandshakeError, handshake},
};

mod frame;
pub mod handshake;

#[derive(Debug)]
pub enum WsError<E> {
    ///　ハンドシェイク関連
    Handshake(HandshakeError<E>),
    /// 送受信に関する失敗、もしくはフレームの形式の誤り
    Frame(edge_ws::Error<E>),
    /// 相手がCloseを送ってきた
    Close,
}

impl<E> From<HandshakeError<E>> for WsError<E> {
    fn from(value: HandshakeError<E>) -> Self {
        Self::Handshake(value)
    }
}

impl<E> From<edge_ws::Error<E>> for WsError<E> {
    fn from(value: edge_ws::Error<E>) -> Self {
        WsError::Frame(value)
    }
}

/// ハンドシェイクを済ませたWebSocketの接続1本
pub struct WsConnection<S, R> {
    io: S,
    /// nonceとフレームごとのマスク鍵用
    rng: R,
    receiver: Receiver,
}

impl<S: Read + Write, R: CryptoRngCore> WsConnection<S, R> {
    pub async fn open(
        mut io: S,
        mut rng: R,
        host: &str,
        path: &str,
        scratch: &mut [u8],
    ) -> Result<Self, WsError<S::Error>> {
        let mut nonce = [0u8; NONCE_LEN];
        rng.fill_bytes(&mut nonce);

        handshake(&mut io, host, path, &nonce, scratch).await?;

        Ok(Self {
            io,
            rng,
            receiver: Receiver::default(),
        })
    }

    /// テキストメッセージを1つにまとめて送る
    pub async fn send(&mut self, message: &[u8]) -> Result<(), WsError<S::Error>> {
        self.send_frame(FrameType::Text(false), message).await
    }

    /// メッセージが1つ届くまで待ち、bufに書いた部分を返す
    /// - ping には pong を返す
    /// - buf に入らないメッセージは捨てて、次を待つ
    /// - 相手が Close を送ってきたら Close を返し、Err(Close)
    /// - 途中で Futureを捨てたら、この接続はもう使わないこと（読みかけのフレームが失われる）
    pub async fn recv<'b>(&mut self, buf: &'b mut [u8]) -> Result<&'b [u8], WsError<S::Error>> {
        loop {
            match self.receiver.recv(&mut self.io, buf).await? {
                Incoming::Message(len) => return Ok(&buf[..len]),
                Incoming::Ping { payload, len } => {
                    self.send_frame(FrameType::Pong, &payload[..len]).await?;
                }
                Incoming::Pong | Incoming::TooLarge => {}
                Incoming::Close => {
                    // どのみち閉じるので、応答の結果に関係なく進める
                    let _ = self.send_frame(FrameType::Close, &[]).await;
                    return Err(WsError::Close);
                }
            }
        }
    }

    /// クライアントからのフレームは毎回新しい鍵でマスクする
    async fn send_frame(
        &mut self,
        frame_type: FrameType,
        payload: &[u8],
    ) -> Result<(), WsError<S::Error>> {
        let mask_key = self.rng.next_u32();
        frame::send(&mut self.io, frame_type, mask_key, payload).await?;

        Ok(())
    }
}
