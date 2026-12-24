//! 秘密鍵を nsec 形式で読み書きする
//!
//! SecretKey の Deserialize や from_bech32は、
//! 途中で鍵の写しをヒープに残すので使わない

use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32, Hrp};
use nostr::key::SecretKey;
use nostr::nips::nip19::ToBech32;
use serde::de::Error;
use serde::{Deserialize, Deserializer, Serializer};
use zeroize::Zeroizing;

const HRP: Hrp = Hrp::parse_unchecked("nsec");

/// PC 側で使う
pub(super) fn serialize<S>(sk: &SecretKey, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    let Ok(nsec) = sk.to_bech32();
    serializer.serialize_str(&Zeroizing::new(nsec))
}

pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<SecretKey, D::Error>
where
    D: Deserializer<'de>,
{
    let nsec = <&str>::deserialize(deserializer)?;
    decode(nsec).ok_or_else(|| D::Error::custom("invalid nsec"))
}

fn decode(nsec: &str) -> Option<SecretKey> {
    let checked = CheckedHrpstring::new::<Bech32>(nsec).ok()?;
    if checked.hrp() != HRP {
        return None;
    }

    let mut bytes = checked.byte_iter();
    let mut key = Zeroizing::new([0u8; SecretKey::LEN]);

    for b in key.iter_mut() {
        *b = bytes.next()?;
    }

    if bytes.next().is_some() {
        return None;
    }

    SecretKey::from_slice(&key[..]).ok()
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;
    use crate::Request;

    const NPUB: Hrp = Hrp::parse_unchecked("npub");

    /// bytes を bech32 にして、ImportKey の要求として読む
    fn import(hrp: Hrp, bytes: &[u8]) -> Option<Request> {
        let key = bech32::encode::<Bech32>(hrp, bytes).unwrap();
        Request::parse(format!(r#"{{"import_key":"{key}"}}"#).as_bytes())
    }

    /// PC 側が書いた鍵を、マイコン側で読めること
    #[test]
    fn roundtrip() {
        let want = Request::ImportKey(SecretKey::from_slice(&[7; 32]).unwrap());
        assert_eq!(Request::parse(want.to_json().as_bytes()), Some(want));
    }

    /// nsec 以外と、32 バイトでないものは読まないこと
    /// npub も 32 バイトなので、接頭辞を見ないと公開鍵を秘密鍵として取り込んでしまう
    #[test]
    fn rejects_other_prefix_and_length() {
        assert!(import(HRP, &[7; 32]).is_some());

        assert_eq!(import(NPUB, &[7; 32]), None);
        assert_eq!(import(HRP, &[7; 31]), None);
        assert_eq!(import(HRP, &[7; 33]), None);
    }
}
