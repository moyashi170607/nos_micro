//! ws のテストで共有するもの

use core::convert::Infallible;
use std::collections::VecDeque;

use edge_ws::{FrameHeader, FrameType};
use embedded_io_async::{ErrorType, Read, Write};

/// サーバーから届くもの
enum Rx {
    Byte(u8),
    /// 何も届かない時間
    /// read はここで止まる。時間切れで捨てられたら、次の read は続きを読む
    Quiet,
}

/// サーバーとの通信路の代わり
/// Quiet を積まず、stop_acking も呼ばなければ待つことはないので、Future は 1 回の poll で終わる
#[derive(Default)]
pub(super) struct MockIo {
    /// サーバーから届くもの。空になったら切断（read が 0 を返す）
    rx: VecDeque<Rx>,
    /// クライアントが書いたバイト列
    pub(super) tx: Vec<u8>,
    /// true なら flush が戻らない
    acking_stopped: bool,
}

impl MockIo {
    /// 届くバイト列を後ろに積む
    pub(super) fn push_bytes(&mut self, bytes: &[u8]) {
        self.rx.extend(bytes.iter().map(|&b| Rx::Byte(b)));
    }

    /// 何も届かない時間を後ろに積む
    pub(super) fn push_quiet(&mut self) {
        self.rx.push_back(Rx::Quiet);
    }

    /// 相手が ACK を返さなくなる（相手が死んだ）
    /// write は送信バッファに入るので終わるが、flush は戻らなくなる
    pub(super) fn stop_acking(&mut self) {
        self.acking_stopped = true;
    }

    /// サーバーからのフレーム（マスクなし）を後ろに積む
    pub(super) fn push_frame(&mut self, frame_type: FrameType, payload: &[u8]) {
        let header = FrameHeader {
            frame_type,
            payload_len: payload.len() as u64,
            mask_key: None,
        };
        let mut buf = [0; FrameHeader::MAX_LEN];
        let len = header.serialize(&mut buf).unwrap();
        self.push_bytes(&buf[..len]);
        self.push_bytes(payload);
    }

    /// 届いたものを全部読み終えたか
    pub(super) fn is_drained(&self) -> bool {
        self.rx.is_empty()
    }
}

impl ErrorType for MockIo {
    type Error = Infallible;
}

impl Read for MockIo {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Infallible> {
        if buf.is_empty() {
            return Ok(0);
        }

        if let Some(Rx::Quiet) = self.rx.front() {
            // 待つ前に取り除くので、待っている read が捨てられたら、次の read は続きを読む
            // embassy-net の TcpSocket と同じく、待っている間は何も読んでいない
            self.rx.pop_front();
            return core::future::pending().await;
        }

        let mut len = 0;
        while len < buf.len() {
            let Some(Rx::Byte(b)) = self.rx.front() else {
                break;
            };
            buf[len] = *b;
            self.rx.pop_front();
            len += 1;
        }
        Ok(len)
    }
}

impl Write for MockIo {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, Infallible> {
        self.tx.extend_from_slice(buf);
        Ok(buf.len())
    }

    async fn flush(&mut self) -> Result<(), Infallible> {
        if self.acking_stopped {
            // embassy-net の TcpSocket と同じく、flush は相手の ACK を待つ
            return core::future::pending().await;
        }
        Ok(())
    }
}

/// クライアントが書いたフレームを、マスクを外して読む
pub(super) fn client_frames(mut bytes: &[u8]) -> Vec<(FrameHeader, Vec<u8>)> {
    let mut frames = Vec::new();
    while !bytes.is_empty() {
        let (header, offset) = FrameHeader::deserialize(bytes).unwrap();
        let end = offset + header.payload_len as usize;
        let mut payload = bytes[offset..end].to_vec();
        header.mask(&mut payload, 0);
        bytes = &bytes[end..];
        frames.push((header, payload));
    }
    frames
}
