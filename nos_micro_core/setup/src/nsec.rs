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
