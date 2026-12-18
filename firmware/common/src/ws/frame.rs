use core::default;

use edge_ws::{Error, FrameHeader, FrameType};
use embedded_io_async::{Read, Write};

/// 制御フレームのペイロードの上限
const MAX_CONTROL_LEN: usize = 125;

/// 届いたもの
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Incoming<'a> {
    /// 組み立て終わったメッセージ
    Message(&'a [u8]),
    Ping {
        payload: [u8; MAX_CONTROL_LEN],
        len: usize,
    },
    Pong,
    Close,
    TooLarge,
}

/// 組み立て中のメッセージの状態
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum State {
    #[default]
    /// メッセージの始まり
    Idle,
    /// usizeまでbuffにいれた
    Filling(usize),
    /// bufに入りきらないので残りを捨てた
    Discarding,
}

///フレームを読み、メッセージに組み立てる
#[derive(Debug)]
pub(super) struct Receiver<'b> {
    /// メッセージを組み立てる場所
    /// メッセージの途中で recv から戻っても、中身はここに残る
    buf: &'b mut [u8],
    state: State,
}

impl<'b> Receiver<'b> {
    pub(super) fn new(buf: &'b mut [u8]) -> Self {
        Self {
            buf,
            state: State::Idle,
        }
    }

    /// メッセージを1つ、届くまで待って読む
    pub(super) async fn recv<R: Read>(
        &mut self,
        io: &mut R,
    ) -> Result<Incoming<'_>, Error<R::Error>> {
        loop {
            let header = FrameHeader::recv(&mut *io).await?;

            if header.mask_key.is_some() {
                return Err(Error::Invalid);
            }

            match header.frame_type {
                FrameType::Ping => {
                    let mut payload = [0; MAX_CONTROL_LEN];
                    let len = self.recv_control(&header, io, &mut payload).await?;

                    return Ok(Incoming::Ping {
                        payload: payload,
                        len,
                    });
                }

                FrameType::Pong => {
                    self.recv_control(&header, io, &mut [0; MAX_CONTROL_LEN])
                        .await?;

                    return Ok(Incoming::Pong);
                }

                FrameType::Close => {
                    self.recv_control(&header, io, &mut [0; MAX_CONTROL_LEN])
                        .await?;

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

            self.recv_data(&header, io).await?;

            if header.frame_type.is_final() {
                match core::mem::take(&mut self.state) {
                    State::Filling(len) => return Ok(Incoming::Message(&self.buf[..len])),
                    State::Discarding => return Ok(Incoming::TooLarge),
                    State::Idle => {}
                }
            }
        }
    }

    /// データフレームのpayloadをbufの続きにいれる
    /// 入らなければ読み捨てる
    async fn recv_data<R: Read>(
        &mut self,
        header: &FrameHeader,
        io: &mut R,
    ) -> Result<(), Error<R::Error>> {
        if let State::Filling(len) = self.state {
            // Filling(len) の len は常に buf.len() 以下
            if header.payload_len <= (self.buf.len() - len) as u64 {
                let end = len + header.payload_len as usize;
                header.recv_payload(&mut *io, &mut self.buf[len..end]).await?;
                self.state = State::Filling(end);
                return Ok(());
            }

            self.state = State::Discarding;
        }

        self.skip(io, header.payload_len).await
    }

    /// 制御フレームのpayloadを読み、長さを返す
    async fn recv_control<R: Read>(
        &mut self,
        header: &FrameHeader,
        io: &mut R,
        payload: &mut [u8; MAX_CONTROL_LEN],
    ) -> Result<usize, Error<R::Error>> {
        if header.payload_len > MAX_CONTROL_LEN as u64 {
            return Err(Error::Invalid);
        }

        Ok(header.recv_payload(io, payload).await?.len())
    }

    async fn skip<R: Read>(&mut self, io: &mut R, mut n: u64) -> Result<(), Error<R::Error>> {
        let mut scratch = [0u8; 64];
        while n > 0 {
            let len = n.min(scratch.len() as u64) as usize;
            io.read_exact(&mut scratch[..len]).await?;
            n -= len as u64;
        }

        Ok(())
    }

    ///フレームを1つ送る
    pub(super) async fn send<W: Write>(
        io: &mut W,
        frame_type: FrameType,
        mask_key: u32,
        payload: &[u8],
    ) -> Result<(), Error<W::Error>> {
        edge_ws::io::send(&mut *io, frame_type, Some(mask_key), payload).await?;

        io.flush().await.map_err(Error::Io)
    }
}
