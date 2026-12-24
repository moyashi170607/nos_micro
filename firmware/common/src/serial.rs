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
const SEND_TIMEOUT: Duration = Duration::from_secs(1);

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

#[allow(async_fn_in_trait)]
pub trait SetupPort {
    /// 要求に答え続け、再起動が必要になったら返る
    /// 最後の返答が PC に届いてから返ること
    async fn run<H>(self, handle: H)
    where
        H: FnMut(Request) -> Response;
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
    let json = Zeroizing::new(response.to_json());
    let write = async {
        tx.write_all(json.as_bytes()).await?;
        tx.write_all(b"\n").await?;
        tx.flush().await
    };

    match with_timeout(SEND_TIMEOUT, write).await {
        Ok(r) => r.map_err(|e: Tx::Error| Exit::Io(e.kind())),
        Err(_) => Err(Exit::Io(ErrorKind::TimedOut)),
    }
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
        let _ = with_timeout(SEND_TIMEOUT, send(tx, &response)).await;
        return Some(Exit::Restart);
    }

    let sent = send(tx, &response).await;
    sent.err()
}

/// serve のテスト
/// 届くバイト列を渡し、書かれた返答を見る
#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::string::{String, ToString};
    use alloc::vec;

    use embedded_io_async::ErrorType;
    use mock::future::ready;

    /// PC から届くもの。読み終えたら切断になる
    /// ws の MockIo は最後に 0 を返し続けるので、serve が終わらない
    struct MockRx<'a> {
        bytes: &'a [u8],
        /// 1回の read で届く長さの上限
        step: usize,
    }

    impl ErrorType for MockRx<'_> {
        type Error = ErrorKind;
    }

    impl Read for MockRx<'_> {
        async fn read(&mut self, buf: &mut [u8]) -> Result<usize, ErrorKind> {
            if self.bytes.is_empty() {
                return Err(ErrorKind::NotConnected);
            }
            let n = self.bytes.len().min(self.step).min(buf.len());
            let (head, rest) = self.bytes.split_at(n);
            buf[..n].copy_from_slice(head);
            self.bytes = rest;
            Ok(n)
        }
    }

    /// マイコンが書いたバイト列
    struct MockTx(Vec<u8>);

    impl ErrorType for MockTx {
        type Error = ErrorKind;
    }

    impl Write for MockTx {
        async fn write(&mut self, buf: &[u8]) -> Result<usize, ErrorKind> {
            self.0.extend_from_slice(buf);
            Ok(buf.len())
        }

        async fn flush(&mut self) -> Result<(), ErrorKind> {
            Ok(())
        }
    }

    /// SetRelays には受け取ったリレーをそのまま返し、ほかは Success を返す
    fn echo(request: Request) -> Response {
        match request {
            Request::SetRelays(relays) => echoed(relays),
            _ => Response::Success,
        }
    }

    fn echoed(relays: Vec<String>) -> Response {
        Response::Status {
            wifi: false,
            relays,
            pubkey: None,
            running: None,
        }
    }

    /// bytes を step バイトずつ届け、切断されるまでの返答を順に返す
    fn responses(bytes: &[u8], step: usize) -> Vec<Response> {
        let mut rx = MockRx { bytes, step };
        let mut tx = MockTx(Vec::new());
        let exit = ready(serve(&mut rx, &mut tx, echo));
        assert_eq!(exit, Exit::Io(ErrorKind::NotConnected));

        let text = String::from_utf8(tx.0).unwrap();
        assert!(text.ends_with('\n'), "返答が改行で終わっていない: {text}");
        text.lines()
            .map(|line| Response::parse(line.as_bytes()).expect("返答を読めない"))
            .collect()
    }

    /// どこで区切られて届いても、1行ずつ順に答えること
    /// 壊れた行があっても、次の行には影響しない
    #[test]
    fn answers_each_line_however_split() {
        // 1行目は CHUNK をまたぐ。残りの2行は、1行目の終わりと同じ塊で届く
        let long = vec![format!("wss://{}.example.com", "a".repeat(CHUNK))];
        let short = vec!["wss://b.example.com".to_string()];

        let mut bytes = Vec::new();
        bytes.extend_from_slice(Request::SetRelays(long.clone()).to_json().as_bytes());
        bytes.extend_from_slice(b"\n{\"set_relays\":\n");
        bytes.extend_from_slice(Request::SetRelays(short.clone()).to_json().as_bytes());
        bytes.push(b'\n');

        let want = [
            echoed(long),
            Response::Error(ErrorCode::BadRequest),
            echoed(short),
        ];
        for step in [1, CHUNK - 1, CHUNK] {
            assert_eq!(responses(&bytes, step), want, "{step} バイトずつ");
        }
    }

    /// MAX_LINE ちょうどの行には答え、1バイトでも超えたら TooLarge を返すこと
    /// 長すぎた行の次の行には、いつもどおり答える
    #[test]
    fn line_length_limit() {
        let mut bytes = Vec::new();
        for len in [MAX_LINE, MAX_LINE + 1, 0] {
            // 後ろの空白は JSON として無視される
            let json = Request::Status.to_json();
            bytes.extend_from_slice(format!("{:len$}\n", json.as_str()).as_bytes());
        }

        assert_eq!(
            responses(&bytes, CHUNK),
            [
                Response::Success,
                Response::Error(ErrorCode::TooLarge),
                Response::Success,
            ]
        );
    }
}
