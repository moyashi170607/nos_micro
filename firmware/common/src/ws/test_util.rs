//! ws のテストで共有するもの

use core::convert::Infallible;
use std::collections::VecDeque;

use edge_ws::{FrameHeader, FrameType};
use embedded_io_async::{ErrorType, Read, Write};

/// サーバーとの通信路の代わり
/// 待つことはないので、Future は 1 回の poll で終わる
#[derive(Default)]
pub(super) struct MockIo {
    /// サーバーから届くバイト列。空になったら切断（read が 0 を返す）
    rx: VecDeque<u8>,
    /// クライアントが書いたバイト列
    pub(super) tx: Vec<u8>,
}

impl MockIo {
    /// 届くバイト列を後ろに積む
    pub(super) fn push_bytes(&mut self, bytes: &[u8]) {
        self.rx.extend(bytes);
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
        let len = buf.len().min(self.rx.len());
        for (dst, src) in buf.iter_mut().zip(self.rx.drain(..len)) {
            *dst = src;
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
