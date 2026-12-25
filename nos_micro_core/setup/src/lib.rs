//! PC とシリアルでやり取りする、設定用の要求と応答
//!
//! 1メッセージが1つの JSON
//! ```text
//! "status"
//! {"set_wifi":{"ssid":"home","password":"secret"}}
//! ```

#![cfg_attr(not(test), no_std)]
extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use nostr::key::{PublicKey, SecretKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

mod nsec;

/// ボードの USB の VID / PID。PC 側がポートを探すのに使う
/// pid.codes のテスト用の番号なので、適切なものに変更すること
pub const USB_ID: (u16, u16) = (0x1209, 0x0001);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// 要求の形式が違う。鍵として不正な値もここに入る
    BadRequest,
    /// 要求が長すぎる、または保存領域に収まらない
    TooLarge,
    /// このボードにはない機能
    Unsupported,
    /// リレーの URL が不正
    InvalidRelay,
    /// ユーザーの鍵はすでに取り込んである
    AlreadyImported,
    /// ユーザーの鍵をまだ取り込んでいない
    NoKey,
    /// 時刻がまだ合っていない
    ClockNotReady,
    /// 鍵はあるが、署名の処理（App）がまだ動いていない
    /// 足りない設定を入れて、再起動すると動く
    NotRunning,
    /// Flash の読み書きに失敗した
    Storage,
}

/// 署名の処理（App）が動いているときの状況
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Running {
    /// IP アドレスをもらえているか
    pub network: bool,
    /// 時刻が合っているか
    pub clock: bool,
    /// 今つながっているリレー
    /// 起動時の設定でつなぐので、あとから変えたリレーは再起動するまで入らない
    pub connected_relays: Vec<String>,
}

/// PCからマイコンへの要求
/// Debugで表示しても、パスワードと鍵は表示されない
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Request {
    /// 今の設定状況を尋ねる
    Status,
    SetWifi {
        ssid: String,
        /// 空ならパスワードのないWi-Fi
        password: Zeroizing<String>,
    },
    /// 接続するリレーを全て入力したものに置き換える
    /// 重複したものは1つにまとめる
    SetRelays(Vec<String>),
    /// ユーザーの鍵を取り込む
    ImportKey(#[serde(with = "nsec")] SecretKey),
    /// ペアリングを始め、bunker URIを受け取る
    StartPairing,
    /// 現在出ているbunker URIを無効にする
    CancelPairing,
    /// 接続済みクライアントを全て切る
    RevokeAll,
    /// 再起動
    Restart,
    /// 鍵・Wi-Fi設定・リレー・セッションを全て消す
    FactoryReset,
}

impl Request {
    /// 届いたJSONを読む
    /// 形式が違えばNone
    /// 鍵やパスワードが含まれるので、読み終えたら呼び出し側でゼロ化すること
    pub fn parse(json: &[u8]) -> Option<Self> {
        serde_json::from_slice(json).ok()
    }

    /// PC側で使う
    pub fn to_json(&self) -> Zeroizing<String> {
        Zeroizing::new(serde_json::to_string(self).expect("JSONにできない値は持たない"))
    }

    /// Success を返したら再起動するもの
    /// FactoryReset のあとも、動いている Bunkerは消した鍵をメモリに持ち続けるので再起動する
    pub fn needs_restart(&self) -> bool {
        matches!(self, Self::Restart | Self::FactoryReset)
    }
}

/// マイコンからPCへ
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Response {
    Success,
    Status {
        /// Wi-Fiを設定済みか
        wifi: bool,
        relays: Vec<String>,
        ///ユーザーの公開鍵
        pubkey: Option<PublicKey>,
        /// 動作の状況
        running: Option<Running>,
    },
    BunkerUri(String),
    Error(ErrorCode),
}

impl Response {
    /// PC側で使う
    /// 形式が違えばNone
    pub fn parse(json: &[u8]) -> Option<Self> {
        serde_json::from_slice(json).ok()
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("JSONにできない値は持たない")
    }
}
