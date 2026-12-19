use core::fmt;
use embassy_net::tcp::{self, TcpSocket};
use embedded_io_async::{Error, ErrorKind, ErrorType, Read, Write};
use embedded_tls::{Aes128GcmSha256, TlsConnection, TlsError};

/// WebSocket の下に敷く通信路
pub enum Transport<'a> {
    Plain(TcpSocket<'a>),
    Tls(TlsConnection<'a, TcpSocket<'a>, Aes128GcmSha256>),
}

#[derive(Debug)]
pub enum TransportError {
    Tcp(tcp::Error),
    Tls(TlsError),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp(e) => write!(f, "TCP: {e}"),
            Self::Tls(e) => write!(f, "TLS: {e}"),
        }
    }
}

impl core::error::Error for TransportError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Tcp(e) => Some(e),
            Self::Tls(e) => Some(e),
        }
    }
}

impl Error for TransportError {
    fn kind(&self) -> ErrorKind {
        match self {
            Self::Tcp(e) => e.kind(),
            Self::Tls(e) => e.kind(),
        }
    }
}

impl ErrorType for Transport<'_> {
    type Error = TransportError;
}

impl Read for Transport<'_> {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, TransportError> {
        match self {
            Self::Plain(s) => s.read(buf).await.map_err(TransportError::Tcp),
            Self::Tls(s) => s.read(buf).await.map_err(TransportError::Tls),
        }
    }
}

impl Write for Transport<'_> {
    async fn write(&mut self, buf: &[u8]) -> Result<usize, TransportError> {
        match self {
            Self::Plain(s) => s.write(buf).await.map_err(TransportError::Tcp),
            Self::Tls(s) => s.write(buf).await.map_err(TransportError::Tls),
        }
    }

    /// TLS ならレコードを閉じて送り、どちらも相手の ACK まで待つ
    async fn flush(&mut self) -> Result<(), TransportError> {
        match self {
            Self::Plain(s) => s.flush().await.map_err(TransportError::Tcp),
            Self::Tls(s) => s.flush().await.map_err(TransportError::Tls),
        }
    }
}
