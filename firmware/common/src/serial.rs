//! シリアルで届く設定の要求に答える
//!
//! 1行が1メッセージ（`\n` で区切る）
//! 鍵やパスワードが通るので、受け取ったバイト列は使い終わったらゼロ化する

use alloc::vec::Vec;

use embassy_time::{Duration, with_timeout};
use embedded_io_async::{Error as _, ErrorKind, Read, Write};
use setup::{ErrorCode, Request, Response};
use zeroize::{Zeroize, Zeroizing};

/// 再起動する前の返答を送り終わるまでの上限
/// 確実にリセットを実行するため
const RESTART_SEND_TIMEOUT: Duration = Duration::from_secs(1);

/// 1行の上限
pub const MAX_LINE: usize = 2048;

/// 1回に読む大きさ
const CHUNK: usize = 128;

#[derive(Debug, PartialEq, Eq)]
pub enum Exit {
    /// RestartかFactoryResetを受理した
    /// 呼び出し側で再起動する
    Restart,
    /// シリアル通信に関するエラーが起きた
    /// 呼び出し側で繋がるのを待つ
    Io(ErrorKind),
}

/// 要求を1行ずつ読み、返答を1行ずつ返す
pub async fn serve<Rx, Tx, H>(rx: &mut Rx, tx: &mut Tx, mut handle: H) -> Exit
where
    Rx: Read,
    Tx: Write,
    H: FnMut(Request) -> Response,
{
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_LINE));
    let mut chunk = Zeroizing::new([0u8; CHUNK]);
    let mut too_long = false;

    loop {
        let n = match rx.read(&mut chunk[..]).await {
            Ok(0) => continue,
            Ok(n) => n,
            Err(e) => return Exit::Io(e.kind()),
        };

        for i in 0..n {
            let b = chunk[i];
            if b != b'\n' {
                if line.len() < MAX_LINE {
                    line.push(b);
                } else {
                    too_long = true;
                }
                continue;
            }
            let exit = answer(&line, core::mem::take(&mut too_long), tx, &mut handle).await;
            line.zeroize();

            if let Some(exit) = exit {
                return exit;
            }
        }
        chunk.zeroize();
    }
}

async fn send<Tx: Write>(tx: &mut Tx, response: &Response) -> Result<(), Exit> {
    let io = |e: Tx::Error| Exit::Io(e.kind());
    let json = Zeroizing::new(response.to_json());

    tx.write_all(json.as_bytes()).await.map_err(io)?;

    tx.write_all(b"\n").await.map_err(io)?;
    tx.flush().await.map_err(io)
}

/// 1行分答える
async fn answer<Tx, H>(line: &[u8], too_long: bool, tx: &mut Tx, handle: &mut H) -> Option<Exit>
where
    Tx: Write,
    H: FnMut(Request) -> Response,
{
    if too_long {
        return send(tx, &Response::Error(ErrorCode::TooLarge)).await.err();
    }

    // 空白が送られてきたとき
    if line.trim_ascii().is_empty() {
        return None;
    }

    let Some(request) = Request::parse(line) else {
        return send(tx, &Response::Error(ErrorCode::BadRequest))
            .await
            .err();
    };

    let restart = request.needs_restart();
    let response = handle(request);

    if restart && response == Response::Success {
        let _ = with_timeout(RESTART_SEND_TIMEOUT, send(tx, &response)).await;
        return Some(Exit::Restart);
    }

    let sent = send(tx, &response).await;
    sent.err()
}
