use edge_http::{
    RequestHeaders, ResponseHeaders,
    io::Error as HttpError,
    ws::{MAX_BASE64_KEY_LEN, MAX_BASE64_KEY_RESPONSE_LEN, NONCE_LEN},
};
use embedded_io_async::{Read, Write};

#[derive(Debug)]
pub enum HandshakeError<E> {
    /// 送受信に失敗した、または応答を HTTP として読めなかった
    Http(HttpError<E>),
    /// 応答は読めたが、WebSocket への切り替えが認められなかった
    /// 中身は HTTP のステータスコード
    Rejected(u16),
}

impl<E> From<HttpError<E>> for HandshakeError<E> {
    fn from(e: HttpError<E>) -> Self {
        Self::Http(e)
    }
}

pub(super) async fn handshake<S: Read + Write>(
    io: &mut S,
    host: &str,
    path: &str,
    nonce: &[u8; NONCE_LEN],
    buf: &mut [u8],
) -> Result<(), HandshakeError<S::Error>> {
    let mut key_buf = [0u8; MAX_BASE64_KEY_LEN];

    let mut req = RequestHeaders::<8>::new();
    req.path = path;
    req.headers
        .set_ws_upgrade_request_headers(Some(host), None, None, nonce, &mut key_buf);

    req.send(false, &mut *io).await?;
    io.flush().await.map_err(HttpError::Io)?;

    let mut resp = ResponseHeaders::<32>::new();
    resp.receive(buf, &mut *io, true).await?;

    let mut accept_buf = [0u8; MAX_BASE64_KEY_RESPONSE_LEN];
    if !resp.is_ws_upgrade_accepted(nonce, &mut accept_buf) {
        return Err(HandshakeError::Rejected(resp.code));
    }

    Ok(())
}
