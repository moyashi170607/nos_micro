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
    /// 接続できるセッションの数が上限に達している
    TooManySessions,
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
            Self::TooManySessions => "too many sessions",
            // nostr・serde_json の失敗（nip44 の入力が不正なときも、今はここに入る）
            Self::Nostr(_) | Self::Json(_) => "internal error",
            // 返信を作る前に捨てるので、クライアントには届かない
            Self::NotForUs | Self::Duplicate | Self::InvalidCreatedAt => "internal error",
        }
    }
}
