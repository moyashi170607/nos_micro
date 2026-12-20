//! 自身でrelayサーバーと通信するマイコン向け

use edge_http::ws::NONCE_LEN;
use edge_ws::FrameType;
use embassy_time::{Duration, with_timeout};
use embedded_io_async::{Read, Write};
use rand_core::CryptoRngCore;

use crate::ws::{
    frame::{Incoming, Receiver, recv_first_byte},
    handshake::{HandshakeError, handshake},
};

mod frame;
pub mod handshake;

/// ハンドシェイク（要求を送り、101 応答を受け取る）を終えるまでの上限
/// 要求の flush も応答待ちも、相手が死んでいると戻らない
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// これだけ何も届かなければ ping を送る
/// 送ってからまた同じだけ何も届かなければ、接続が死んだとみなす
const PING_INTERVAL: Duration = Duration::from_secs(30);
/// フレームが届き始めてから、届き終わるまでの上限
const FRAME_TIMEOUT: Duration = Duration::from_secs(30);
/// 送り終わるまでの上限
/// embassy-net の flush は相手の ACK を待つので、相手が死んでいると戻らない
const SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// Handshakeに使うbufferの大きさ
/// 101 応答の1行目とヘッダーがすべて入ること
pub const HANDSHAKE_BUF_LEN: usize = 2048;

#[derive(Debug)]
pub enum WsError<E> {
    ///　ハンドシェイク関連
    Handshake(HandshakeError<E>),
    /// 送受信に関する失敗、もしくはフレームの形式の誤り
    Frame(edge_ws::Error<E>),
    /// 決めた時間内に終わらなかった
    /// - ハンドシェイクが終わらない
    /// - pingの返信がこない
    /// - フレームが途中で止まった
    /// - 送り終わらない（相手の ACK が来ない）
    Timeout,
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
    /// pingを送ってから何も届いていない
    ping_sent: bool,
}

impl<S: Read + Write, R: CryptoRngCore> WsConnection<S, R> {
    /// io の上で WebSocket のハンドシェイクをする
    /// HANDSHAKE_TIMEOUT までに終わらなければ Err(Timeout)
    pub async fn open(
        mut io: S,
        mut rng: R,
        host: &str,
        path: &str,
        scratch: &mut [u8],
    ) -> Result<Self, WsError<S::Error>> {
        let mut nonce = [0u8; NONCE_LEN];
        rng.fill_bytes(&mut nonce);

        with_timeout(
            HANDSHAKE_TIMEOUT,
            handshake(&mut io, host, path, &nonce, scratch),
        )
        .await
        .map_err(|_| WsError::Timeout)??;

        Ok(Self {
            io,
            rng,
            receiver: Receiver::default(),
            ping_sent: false,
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
            let first = match with_timeout(PING_INTERVAL, recv_first_byte(&mut self.io)).await {
                // 1バイト届いた
                Ok(Ok(byte)) => byte,
                // 読み込みに失敗した（通信エラー・相手が閉じた）
                Ok(Err(e)) => return Err(e.into()),
                // 静かなまま PING_INTERVAL たった
                Err(_) => {
                    if self.ping_sent {
                        return Err(WsError::Timeout);
                    }
                    self.send_frame(FrameType::Ping, &[]).await?;
                    self.ping_sent = true;
                    continue;
                }
            };

            self.ping_sent = false;

            let incoming =
                with_timeout(FRAME_TIMEOUT, self.receiver.recv(first, &mut self.io, buf))
                    .await
                    .map_err(|_| WsError::Timeout)??;

            match incoming {
                Incoming::Message(len) => return Ok(&buf[..len]),
                Incoming::Ping { payload, len } => {
                    self.send_frame(FrameType::Pong, &payload[..len]).await?;
                }
                Incoming::Pong | Incoming::TooLarge | Incoming::Fragment => {}
                Incoming::Close => {
                    // どのみち閉じるので、応答の結果に関係なく進める
                    let _ = self.send_frame(FrameType::Close, &[]).await;
                    return Err(WsError::Close);
                }
            }
        }
    }

    /// クライアントからのフレームは毎回新しい鍵でマスクする
    /// 打ち切ると送りかけのフレームが残るので、Timeoutの後はこの接続を使わないこと
    async fn send_frame(
        &mut self,
        frame_type: FrameType,
        payload: &[u8],
    ) -> Result<(), WsError<S::Error>> {
        let mask_key = self.rng.next_u32();
        with_timeout(
            SEND_TIMEOUT,
            frame::send(&mut self.io, frame_type, mask_key, payload),
        )
        .await
        .map_err(|_| WsError::Timeout)??;

        Ok(())
    }
}

#[cfg(test)]
mod test_util;

/// WsConnection のテスト
#[cfg(test)]
mod tests {
    use edge_http::ws::{
        MAX_BASE64_KEY_LEN, MAX_BASE64_KEY_RESPONSE_LEN, upgrade_request_headers,
        upgrade_response_headers,
    };
    use embassy_time::MockDriver;
    use mock::{
        future::{Stepper, ready},
        rng::CounterRng,
    };
    use rand_core::RngCore;

    use super::test_util::{MockIo, client_frames};
    use super::*;
    use crate::test_util::mock_time;

    fn advance(d: Duration) {
        MockDriver::get().advance(d);
    }

    /// 送ったフレームのうち ping の数
    fn pings(tx: &[u8]) -> usize {
        client_frames(tx)
            .iter()
            .filter(|(header, _)| header.frame_type == FrameType::Ping)
            .count()
    }

    /// ハンドシェイクを済ませた状態の接続
    fn connected(io: MockIo) -> WsConnection<MockIo, CounterRng> {
        WsConnection {
            io,
            rng: CounterRng::default(),
            receiver: Receiver::default(),
            ping_sent: false,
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

    /// 相手が閉じたら（read が 0 を返したら）Err
    #[test]
    fn closed_connection_is_error() {
        let mut conn = connected(MockIo::default());

        let mut buf = [0; 16];
        assert!(matches!(
            ready(conn.recv(&mut buf)),
            Err(WsError::Frame(edge_ws::Error::Invalid))
        ));
    }

    /// 何も届かなければ ping を 1 回送り、それにも返事がなければ Timeout
    #[test]
    fn quiet_connection_times_out_after_ping() {
        let _t = mock_time();
        let mut io = MockIo::default();
        io.push_quiet();
        io.push_quiet();
        let mut conn = connected(io);

        let mut buf = [0; 16];
        let mut recv = Stepper::new(conn.recv(&mut buf));
        assert!(recv.step().is_none());
        advance(PING_INTERVAL);
        // ping を送って、また待つ
        assert!(recv.step().is_none());
        advance(PING_INTERVAL);
        assert!(matches!(recv.step(), Some(Err(WsError::Timeout))));
        drop(recv);

        let sent = client_frames(&conn.io.tx);
        assert_eq!(sent.len(), 1);
        let (header, payload) = &sent[0];
        assert_eq!(header.frame_type, FrameType::Ping);
        assert!(header.mask_key.is_some());
        assert!(payload.is_empty());
    }

    /// ping の後に何か届けば生きているとみなし、次に静かになったらまた ping から始めること
    #[test]
    fn reply_after_ping_resets_timeout() {
        let _t = mock_time();
        let mut io = MockIo::default();
        io.push_quiet();
        io.push_frame(FrameType::Pong, b"");
        io.push_quiet();
        io.push_quiet();
        let mut conn = connected(io);

        let mut buf = [0; 16];
        let mut recv = Stepper::new(conn.recv(&mut buf));
        assert!(recv.step().is_none());
        advance(PING_INTERVAL);
        // ping → pong が届く → また静か
        assert!(recv.step().is_none());
        advance(PING_INTERVAL);
        // ping_sent が戻っていれば、ここでは Timeout にならず 2 回目の ping を送る
        assert!(recv.step().is_none());
        advance(PING_INTERVAL);
        assert!(matches!(recv.step(), Some(Err(WsError::Timeout))));
        drop(recv);

        assert_eq!(pings(&conn.io.tx), 2);
    }

    /// 分割メッセージの断片の間で静かになっても ping を送り、メッセージは途切れずにつながること
    #[test]
    fn quiet_between_fragments() {
        let _t = mock_time();
        let mut io = MockIo::default();
        io.push_frame(FrameType::Text(true), b"ab");
        io.push_quiet();
        io.push_frame(FrameType::Continue(true), b"cd");
        let mut conn = connected(io);

        let mut buf = [0; 16];
        let mut recv = Stepper::new(conn.recv(&mut buf));
        assert!(recv.step().is_none());
        advance(PING_INTERVAL);
        assert_eq!(recv.step().unwrap().unwrap(), b"abcd");
        drop(recv);

        assert_eq!(pings(&conn.io.tx), 1);
    }

    /// フレームが途中で止まったら、ping は送らずに Timeout
    #[test]
    fn stalled_frame_times_out() {
        let _t = mock_time();
        let mut io = MockIo::default();
        // FIN + Text の 1 バイト目だけ届いて止まる
        io.push_bytes(&[0x81]);
        io.push_quiet();
        let mut conn = connected(io);

        let mut buf = [0; 16];
        let mut recv = Stepper::new(conn.recv(&mut buf));
        assert!(recv.step().is_none());
        advance(FRAME_TIMEOUT);
        assert!(matches!(recv.step(), Some(Err(WsError::Timeout))));
        drop(recv);

        assert!(conn.io.tx.is_empty());
    }

    /// 相手が ACK を返さなくなったら、send は SEND_TIMEOUT で Timeout
    #[test]
    fn send_times_out_without_ack() {
        let _t = mock_time();
        let mut io = MockIo::default();
        io.stop_acking();
        let mut conn = connected(io);

        let mut send = Stepper::new(conn.send(b"hi"));
        assert!(send.step().is_none());
        advance(SEND_TIMEOUT);
        assert!(matches!(send.step(), Some(Err(WsError::Timeout))));
    }

    /// 相手が死んでいて ping を送り終われなくても、止まらずに Timeout になること
    #[test]
    fn unacked_ping_times_out() {
        let _t = mock_time();
        let mut io = MockIo::default();
        io.push_quiet();
        io.stop_acking();
        let mut conn = connected(io);

        let mut buf = [0; 16];
        let mut recv = Stepper::new(conn.recv(&mut buf));
        assert!(recv.step().is_none());
        advance(PING_INTERVAL);
        // ping を書き、ACK を待つ
        assert!(recv.step().is_none());
        advance(SEND_TIMEOUT);
        assert!(matches!(recv.step(), Some(Err(WsError::Timeout))));
        drop(recv);

        assert_eq!(pings(&conn.io.tx), 1);
    }

    /// open を始め、HANDSHAKE_TIMEOUT たつと Timeout で終わること
    #[track_caller]
    fn assert_open_times_out(io: MockIo) {
        let mut scratch = [0; 512];
        let mut open = Stepper::new(WsConnection::open(
            io,
            CounterRng::default(),
            "relay.example",
            "/",
            &mut scratch,
        ));
        assert!(open.step().is_none());
        advance(HANDSHAKE_TIMEOUT);
        assert!(matches!(open.step(), Some(Err(WsError::Timeout))));
    }

    /// 101 応答が届かなければ、HANDSHAKE_TIMEOUT で Timeout
    #[test]
    fn handshake_times_out_without_response() {
        let _t = mock_time();
        let mut io = MockIo::default();
        io.push_quiet();
        assert_open_times_out(io);
    }

    /// 相手が ACK を返さず要求を送り終われなくても、HANDSHAKE_TIMEOUT で Timeout
    #[test]
    fn handshake_times_out_without_ack() {
        let _t = mock_time();
        let mut io = MockIo::default();
        io.stop_acking();
        assert_open_times_out(io);
    }
}
