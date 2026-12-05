#[derive(Debug)]
pub enum Error {
    /// Nostr関連のエラー
    Nostr(nostr::error::Error),
    /// serde_json関連のエラー
    Json(serde_json::error::Error),
    /// NIP-44のペイロードが大きすぎる
    PayloadTooLarge,
    /// 自分宛ではないイベント
    NotForUs,
    /// 既に対応したイベント
    Duplicate,
    /// 不正なパラメータ―
    InvalidParams,
    /// 未認可の要求
    Unauthorized,
    /// 未対応のメソッド
    UnsupportedMethod,
    /// NIP-04には対応していないことを明示
    Nip04Unsupported,
    /// created_atが許容範囲外
    InvalidCreatedAt,
}

impl From<nostr::error::Error> for Error {
    fn from(value: nostr::error::Error) -> Self {
        Self::Nostr(value)
    }
}

impl From<serde_json::error::Error> for Error {
    fn from(value: serde_json::error::Error) -> Self {
        Self::Json(value)
    }
}

impl Error {
    /// クライアントに通知するメッセージ
    pub fn message(&self) -> &'static str {
        match self {
            Self::InvalidParams => "invalid params",
            Self::Unauthorized => "unauthorized",
            Self::UnsupportedMethod => "unsupported method",
            Self::PayloadTooLarge => "payload too large",
            Self::Nip04Unsupported => "nip04 not supported",
            _ => "internal error",
        }
    }
}
