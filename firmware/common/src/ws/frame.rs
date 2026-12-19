use edge_ws::{Error, FrameHeader, FrameType};
use embedded_io_async::{Read, Write};

/// 制御フレームのペイロードの上限
const MAX_CONTROL_LEN: usize = 125;

/// 届いたもの
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Incoming {
    /// 組み立て終わったメッセージ。
    /// buf の先頭から usize バイト
    Message(usize),
    /// メッセージの途中の断片をbufに追加した
    /// 続きを待つ
    Fragment,
    Ping {
        payload: [u8; MAX_CONTROL_LEN],
        len: usize,
    },
    Pong,
    Close,
    /// buf に入らなかったので読み捨てた
    TooLarge,
}

/// 組み立て中のメッセージの状態
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum State {
    #[default]
    /// メッセージの始まり
    Idle,
    /// usize まで buf に入れた
    Filling(usize),
    /// buf に入りきらないので残りを捨てた
    Discarding,
}

/// フレームを読み、メッセージに組み立てる
/// 持つのは組み立て中の状態だけ。
/// メッセージの途中で制御フレームが割り込んで戻ったら、次の recv にも同じ buf を渡すこと
#[derive(Debug, Default)]
pub(super) struct Receiver {
    state: State,
}

impl Receiver {
    /// メッセージか制御フレームを1つ読む
    /// firstはフレームの1byte目
    pub(super) async fn recv<R: Read>(
        &mut self,
        first: u8,
        io: &mut R,
        buf: &mut [u8],
    ) -> Result<Incoming, Error<R::Error>> {
        let header = recv_header(first, io).await?;

        // サーバーからのフレームはマスクされないので
        if header.mask_key.is_some() {
            return Err(Error::Invalid);
        }

        match header.frame_type {
            FrameType::Ping => {
                let mut payload = [0; MAX_CONTROL_LEN];
                let len = recv_control(&header, io, &mut payload).await?;

                return Ok(Incoming::Ping { payload, len });
            }

            FrameType::Pong => {
                recv_control(&header, io, &mut [0; MAX_CONTROL_LEN]).await?;

                return Ok(Incoming::Pong);
            }

            FrameType::Close => {
                recv_control(&header, io, &mut [0; MAX_CONTROL_LEN]).await?;

                return Ok(Incoming::Close);
            }

            // メッセージの始まり
            FrameType::Text(_) | FrameType::Binary(_) => {
                // 前のメッセージが終わってないならInvalid
                if self.state != State::Idle {
                    return Err(Error::Invalid);
                }
                self.state = State::Filling(0);
            }

            // メッセージの続き
            FrameType::Continue(_) => {
                // まだ始まってないならInvalid
                if self.state == State::Idle {
                    return Err(Error::Invalid);
                }
            }
        }

        self.recv_data(&header, io, buf).await?;

        if header.frame_type.is_final() {
            match core::mem::take(&mut self.state) {
                State::Filling(len) => return Ok(Incoming::Message(len)),
                State::Discarding => return Ok(Incoming::TooLarge),
                State::Idle => {}
            }
        }

        Ok(Incoming::Fragment)
    }

    /// データフレームのpayloadをbufの続きにいれる
    /// 入らなければ読み捨てる
    async fn recv_data<R: Read>(
        &mut self,
        header: &FrameHeader,
        io: &mut R,
        buf: &mut [u8],
    ) -> Result<(), Error<R::Error>> {
        if let State::Filling(len) = self.state {
            // 同じ buf を渡し続けるかぎり、Filling(len) の len は buf.len() 以下
            if header.payload_len <= (buf.len() - len) as u64 {
                let end = len + header.payload_len as usize;
                header.recv_payload(&mut *io, &mut buf[len..end]).await?;
                self.state = State::Filling(end);
                return Ok(());
            }

            self.state = State::Discarding;
        }

        skip(io, header.payload_len).await
    }
}

///　次のフレームの1byte目を読む
/// 接続が継続されているか確認するために使う
pub(super) async fn recv_first_byte<R: Read>(io: &mut R) -> Result<u8, Error<R::Error>> {
    let mut byte = [0u8; 1];

    match io.read(&mut byte).await.map_err(Error::Io)? {
        // 相手が閉じている
        0 => Err(Error::Invalid),
        _ => Ok(byte[0]),
    }
}

/// headerを読む
/// 1byte目はrecv_first_byteで読み済み
async fn recv_header<R: Read>(first: u8, io: &mut R) -> Result<FrameHeader, Error<R::Error>> {
    let mut header_buf = [0; FrameHeader::MAX_LEN];
    header_buf[0] = first;
    let mut read = 1;
    let mut need = FrameHeader::MIN_LEN;

    loop {
        io.read_exact(&mut header_buf[read..need]).await?;
        read = need;

        match FrameHeader::deserialize(&header_buf[..read]) {
            Ok((header, _)) => return Ok(header),
            Err(Error::Incomplete(more)) => need += more,
            Err(e) => return Err(e.recast()),
        }
    }
}

/// 制御フレームのpayloadを読み、長さを返す
async fn recv_control<R: Read>(
    header: &FrameHeader,
    io: &mut R,
    payload: &mut [u8; MAX_CONTROL_LEN],
) -> Result<usize, Error<R::Error>> {
    if header.payload_len > MAX_CONTROL_LEN as u64 {
        return Err(Error::Invalid);
    }

    Ok(header.recv_payload(io, payload).await?.len())
}

/// n バイト読み捨てる
async fn skip<R: Read>(io: &mut R, mut n: u64) -> Result<(), Error<R::Error>> {
    let mut scratch = [0u8; 64];
    while n > 0 {
        let len = n.min(scratch.len() as u64) as usize;
        io.read_exact(&mut scratch[..len]).await?;
        n -= len as u64;
    }

    Ok(())
}

/// フレームを1つ送る
pub(super) async fn send<W: Write>(
    io: &mut W,
    frame_type: FrameType,
    mask_key: u32,
    payload: &[u8],
) -> Result<(), Error<W::Error>> {
    edge_ws::io::send(&mut *io, frame_type, Some(mask_key), payload).await?;

    io.flush().await.map_err(Error::Io)
}

/// Receiver のテスト
/// 届くフレームを MockIo に積み、組み立てた結果を見る
#[cfg(test)]
mod tests {
    use mock::future::ready;

    use super::*;
    use crate::ws::test_util::MockIo;

    /// メッセージか制御フレームを 1 つ受け取る（断片は続けて読む）
    fn next(receiver: &mut Receiver, io: &mut MockIo, buf: &mut [u8]) -> Incoming {
        loop {
            let first = ready(recv_first_byte(io)).unwrap();
            match ready(receiver.recv(first, io, buf)).unwrap() {
                Incoming::Fragment => {}
                other => return other,
            }
        }
    }

    /// 断片が buf の先頭から順に並ぶこと
    #[test]
    fn fragments_are_joined() {
        let mut io = MockIo::default();
        io.push_frame(FrameType::Text(true), b"ab");
        io.push_frame(FrameType::Continue(false), b"cd");
        io.push_frame(FrameType::Continue(true), b"ef");

        let mut buf = [0; 16];
        assert_eq!(
            next(&mut Receiver::default(), &mut io, &mut buf),
            Incoming::Message(6)
        );
        assert_eq!(&buf[..6], b"abcdef");
    }

    /// 2 つ目以降の断片でも、残り容量ちょうどなら入り、1 バイト超えると TooLarge になること
    #[test]
    fn fragment_fits_up_to_remaining_capacity() {
        let mut io = MockIo::default();
        // 3 + 5 = 8: ちょうど入る
        io.push_frame(FrameType::Text(true), b"abc");
        io.push_frame(FrameType::Continue(true), b"defgh");
        // 3 + 6 = 9: 1 バイト超える
        io.push_frame(FrameType::Text(true), b"abc");
        io.push_frame(FrameType::Continue(true), b"defghi");

        let mut receiver = Receiver::default();
        let mut buf = [0; 8];
        assert_eq!(next(&mut receiver, &mut io, &mut buf), Incoming::Message(8));
        assert_eq!(&buf, b"abcdefgh");
        assert_eq!(next(&mut receiver, &mut io, &mut buf), Incoming::TooLarge);
    }

    /// 途中の断片から入らなくなったら、残りの断片も入れずに読み捨て、TooLarge を返すこと
    #[test]
    fn rest_of_message_is_discarded() {
        let mut io = MockIo::default();
        io.push_frame(FrameType::Text(true), b"abc");
        // ここで入らなくなる
        io.push_frame(FrameType::Continue(false), b"defghi");
        // 単独なら入る大きさでも捨てる
        io.push_frame(FrameType::Continue(true), b"x");

        let mut buf = [0; 8];
        assert_eq!(
            next(&mut Receiver::default(), &mut io, &mut buf),
            Incoming::TooLarge
        );
        assert!(io.is_drained());
    }

    /// TooLarge の後、次のメッセージを受け取れること
    /// 読み捨てる長さは 64 の倍数にせず、skip の端数も確かめる
    #[test]
    fn next_message_after_too_large() {
        let mut io = MockIo::default();
        io.push_frame(FrameType::Text(false), &[b'x'; 1000]);
        io.push_frame(FrameType::Text(false), b"ok");

        let mut receiver = Receiver::default();
        let mut buf = [0; 8];
        assert_eq!(next(&mut receiver, &mut io, &mut buf), Incoming::TooLarge);
        assert_eq!(next(&mut receiver, &mut io, &mut buf), Incoming::Message(2));
        assert_eq!(&buf[..2], b"ok");
    }
}
