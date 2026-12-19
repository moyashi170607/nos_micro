//! 自身でrelayサーバーと通信するマイコン向け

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

#[cfg(test)]
mod test_util;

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

/// WsConnection のテスト
#[cfg(test)]
mod tests {
    use edge_http::ws::{
        MAX_BASE64_KEY_LEN, MAX_BASE64_KEY_RESPONSE_LEN, upgrade_request_headers,
        upgrade_response_headers,
    };
    use mock::{future::ready, rng::CounterRng};
    use rand_core::RngCore;

    use super::test_util::{MockIo, client_frames};
    use super::*;

    /// ハンドシェイクを済ませた状態の接続
    fn connected(io: MockIo) -> WsConnection<MockIo, CounterRng> {
        WsConnection {
            io,
            rng: CounterRng::default(),
            receiver: Receiver::default(),
        }
    }

    /// nonce に合う 101 応答
    fn accept_response(nonce: &[u8; NONCE_LEN]) -> Vec<u8> {
        let mut key_buf = [0; MAX_BASE64_KEY_LEN];
        let request = upgrade_request_headers(None, None, None, nonce, &mut key_buf);
        let mut accept_buf = [0; MAX_BASE64_KEY_RESPONSE_LEN];
        let response = upgrade_response_headers(request, None, &mut accept_buf).unwrap();

        let mut text = String::from("HTTP/1.1 101 Switching Protocols\r\n");
        for (name, value) in response {
            text += &format!("{name}: {value}\r\n");
        }
        text += "\r\n";
        text.into_bytes()
    }

    /// 分割メッセージの途中の Ping に Pong を返し、メッセージは途切れずにつながること
    #[test]
    fn ping_inside_fragmented_message() {
        let mut io = MockIo::default();
        io.push_frame(FrameType::Text(true), b"ab");
        io.push_frame(FrameType::Ping, b"hi");
        io.push_frame(FrameType::Continue(true), b"cd");
        let mut conn = connected(io);

        let mut buf = [0; 16];
        assert_eq!(ready(conn.recv(&mut buf)).unwrap(), b"abcd");

        let sent = client_frames(&conn.io.tx);
        assert_eq!(sent.len(), 1);
        let (header, payload) = &sent[0];
        assert_eq!(header.frame_type, FrameType::Pong);
        assert!(header.mask_key.is_some());
        assert_eq!(payload, b"hi");
    }

    /// 101 応答のすぐ後ろに届いた最初のフレームが失われないこと
    /// handshake の receive(.., true) が応答の終わりで読むのを止めることに頼っている
    #[test]
    fn frame_right_after_handshake_is_kept() {
        // open と同じ乱数列から nonce を先に作り、それに合う 101 応答を用意する
        let mut nonce = [0; NONCE_LEN];
        CounterRng::default().fill_bytes(&mut nonce);

        let mut io = MockIo::default();
        io.push_bytes(&accept_response(&nonce));
        io.push_frame(FrameType::Text(false), b"hello");

        let mut scratch = [0; 512];
        let mut conn = ready(WsConnection::open(
            io,
            CounterRng::default(),
            "relay.example",
            "/",
            &mut scratch,
        ))
        .unwrap();

        let mut buf = [0; 16];
        assert_eq!(ready(conn.recv(&mut buf)).unwrap(), b"hello");
    }
}
