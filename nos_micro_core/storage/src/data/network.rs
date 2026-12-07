//! ネットワーク設定の領域
//!
//! 形式
//! ```text
//! wifi          タグ: u8 (+ 下の2つ)  Wi-Fi のないマイコンや未設定なら None
//!   ssid        長さ: u16, UTF-8
//!   password    長さ: u16, UTF-8      空ならオープンなネットワーク
//! relay数       u16
//!   relay       長さ: u16, UTF-8
//! ```
//! 形式を変えるときは MAGIC を上げること

use alloc::string::String;
use alloc::vec::Vec;
use zeroize::Zeroizing;

use crate::codec::{Reader, Writer};

pub(crate) const MAGIC: [u8; 4] = *b"NSN1";

/// Flash に保存するネットワークの設定
/// 未設定なら Default（Wi-Fi なし等）
#[derive(Debug, Default, PartialEq, Eq)]
pub struct NetworkConfig {
    /// Wi-Fi のないマイコンや、まだ設定していないときは None
    pub wifi: Option<WifiConfig>,
    /// 接続するリレーの URL
    pub bunker_relays: Vec<String>,
}

/// Debug で表示しても password は出ない
/// Zeroizing の Debug が中身を隠す
#[derive(Debug, PartialEq, Eq)]
pub struct WifiConfig {
    pub ssid: String,
    /// 空ならオープンなネットワーク
    pub password: Zeroizing<String>,
}

pub(crate) fn encode(config: &NetworkConfig) -> Option<Zeroizing<Vec<u8>>> {
    let mut w = Writer::new();
    w.option(config.wifi.as_ref(), put_wifi)?;
    w.list(&config.bunker_relays, |w, relay| w.bytes(relay.as_bytes()))?;
    Some(w.finish())
}

/// 途中で失敗したら、読み終えた password は drop 時にゼロ化される
pub(crate) fn decode(payload: &[u8]) -> Option<NetworkConfig> {
    let mut r = Reader::new(payload);
    let wifi = r.option(read_wifi)?;
    let bunker_relays = r.list(|r| r.string())?;
    r.finish(NetworkConfig {
        wifi,
        bunker_relays,
    })
}

fn put_wifi(w: &mut Writer, wifi: &WifiConfig) -> Option<()> {
    w.bytes(wifi.ssid.as_bytes())?;
    w.bytes(wifi.password.as_bytes())
}

fn read_wifi(r: &mut Reader<'_>) -> Option<WifiConfig> {
    let ssid = r.string()?;
    // string() は長さぴったりで確保するので、Zeroizing で包むまでに再確保は起きない
    let password = Zeroizing::new(r.string()?);
    Some(WifiConfig { ssid, password })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn wifi(ssid: &str, password: &str) -> Option<WifiConfig> {
        Some(WifiConfig {
            ssid: ssid.into(),
            password: Zeroizing::new(password.into()),
        })
    }

    #[test]
    fn roundtrip() {
        let cases = [
            // Wi-Fi なし・リレーなし
            NetworkConfig::default(),
            NetworkConfig {
                wifi: wifi("home", "secret"),
                bunker_relays: vec!["wss://a.example".into(), "wss://b.example".into()],
            },
            // パスワードが空 = オープンなネットワーク
            NetworkConfig {
                wifi: wifi("cafe", ""),
                bunker_relays: vec![],
            },
            // 長さは文字数ではなくバイト数で入ること
            NetworkConfig {
                wifi: wifi("自宅のWi-Fi", "パスワード"),
                bunker_relays: vec!["wss://リレー.example".into()],
            },
        ];

        for want in cases {
            let got = decode(&encode(&want).unwrap());
            assert_eq!(got, Some(want));
        }
    }
}
