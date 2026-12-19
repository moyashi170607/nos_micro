use alloc::format;
use alloc::string::String;
use core::fmt::Write;

use nostr::key::PublicKey;
use nostr::types::Timestamp;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use rand_core::CryptoRngCore;

/// RFC 3986 の unreserved（英数字と - _ . ~）以外をエンコードする
const QUERY: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// uriのsecretの有効期限
const PAIRING_WINDOW_SECS: u64 = 10 * 60;

struct Secret {
    value: String,
    expires_at: Timestamp,
}

/// ペアリング用の使い捨て secret
#[derive(Default)]
pub(super) struct Pairing(Option<Secret>);

impl Pairing {
    pub(super) fn issue<R: CryptoRngCore>(&mut self, rng: &mut R, now: Timestamp) -> &str {
        let mut bytes = [0u8; 16];
        rng.fill_bytes(&mut bytes);

        let mut value = String::with_capacity(32);
        for b in bytes {
            let _ = write!(value, "{b:02x}");
        }

        &self
            .0
            .insert(Secret {
                value,
                expires_at: now + PAIRING_WINDOW_SECS,
            })
            .value
    }

    pub(super) fn cancel(&mut self) {
        self.0 = None;
    }

    /// 有効な secret を返す（未発行・期限切れなら None）
    fn secret(&self, now: Timestamp) -> Option<&str> {
        self.0
            .as_ref()
            .filter(|s| now < s.expires_at)
            .map(|s| s.value.as_str())
    }

    pub(super) fn is_open(&self, now: Timestamp) -> bool {
        self.secret(now).is_some()
    }

    /// 一致したら使い捨てにして true を返す
    pub(super) fn consume(&mut self, given: Option<&str>, now: Timestamp) -> bool {
        // given が None のとき、期限切れの None == None で通ってしまわないようにする
        let ok = given.is_some() && self.secret(now) == given;
        if ok {
            self.0 = None;
        }
        ok
    }

    pub(super) fn bunker_uri(
        &self,
        signer: &PublicKey,
        relays: &[String],
        now: Timestamp,
    ) -> Option<String> {
        let secret = self.secret(now)?;

        let mut uri = format!("bunker://{}", signer.to_hex());

        let mut sep = '?';
        for r in relays {
            let _ = write!(uri, "{sep}relay={}", utf8_percent_encode(r, QUERY));
            sep = '&';
        }

        let _ = write!(uri, "{sep}secret={secret}");

        Some(uri)
    }
}
