use alloc::string::String;
use core::fmt;

use nostr::event::Event;
use serde::de::{self, Deserialize, Deserializer, IgnoredAny, SeqAccess, Visitor};

use crate::event::RawEvent;

/// CLOSED の理由（NIP-01 の機械向けの接頭辞）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClosedReason {
    /// auth-required: AUTH してから REQ し直す
    AuthRequired,
    /// rate-limited: 長めに待ってからつなぎ直す
    RateLimited,
    /// それ以外
    Other,
}

impl ClosedReason {
    /// "auth-required: ..." の ':' より前で分ける
    fn from_message(message: &str) -> Self {
        match message.split_once(':').map(|(prefix, _)| prefix) {
            Some("auth-required") => Self::AuthRequired,
            Some("rate-limited") => Self::RateLimited,
            _ => Self::Other,
        }
    }
}

#[derive(Debug)]
pub enum RelayMessage<'a> {
    /// `["EVENT", <subscription_id>, <event>]`
    Event { sub_id: &'a str, event: Event },
    /// `["CLOSED", <subscription_id>, <message>]`
    Closed {
        sub_id: &'a str,
        reason: ClosedReason,
        message: String,
    },
    /// それ以外（EOSE・OK・NOTICE・AUTH など）。中身は読まない
    Other,
}

impl<'a> RelayMessage<'a> {
    /// リレーから届いた JSON を読む。形式が違えば None
    pub fn parse(json: &'a [u8]) -> Option<Self> {
        serde_json::from_slice(json).ok()
    }
}

impl<'de> Deserialize<'de> for RelayMessage<'de> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_seq(MessageVisitor)
    }
}

struct MessageVisitor;

impl<'de> Visitor<'de> for MessageVisitor {
    type Value = RelayMessage<'de>;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a relay message array")
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let kind: &str = next(&mut seq)?;

        let message = match kind {
            "EVENT" => {
                let sub_id = next(&mut seq)?;
                let raw: RawEvent = next(&mut seq)?;
                let event = raw
                    .into_event()
                    .ok_or_else(|| <A::Error as de::Error>::custom("invalid event"))?;
                RelayMessage::Event { sub_id, event }
            }
            "CLOSED" => {
                let sub_id = next(&mut seq)?;
                let message: String = next(&mut seq)?;
                let reason = ClosedReason::from_message(&message);

                RelayMessage::Closed {
                    sub_id,
                    reason,
                    message,
                }
            }
            _ => RelayMessage::Other,
        };

        // 余った要素を読み捨てる
        while seq.next_element::<IgnoredAny>()?.is_some() {}

        Ok(message)
    }
}

/// 次の要素を読む。なければエラー
fn next<'de, T, A>(seq: &mut A) -> Result<T, A::Error>
where
    T: Deserialize<'de>,
    A: SeqAccess<'de>,
{
    seq.next_element()?
        .ok_or_else(|| <A::Error as de::Error>::custom("missing element"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subscription::SUBSCRIPTION_ID;
    use serde_json::json;

    /// 秘密鍵 1 の公開鍵
    const PK: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    /// EVENT からサブスクリプション ID とイベントを読むこと
    #[test]
    fn reads_event() {
        let event = json!({
            "id": "11".repeat(32),
            "pubkey": PK,
            "created_at": 1_700_000_000u64,
            "kind": 24133,
            "tags": [["p", PK]],
            "content": "hello",
            "sig": "22".repeat(64),
        });
        let json = json!(["EVENT", SUBSCRIPTION_ID, event]).to_string();

        match RelayMessage::parse(json.as_bytes()) {
            Some(RelayMessage::Event { sub_id, event }) => {
                assert_eq!(sub_id, SUBSCRIPTION_ID);
                assert_eq!(event.content, "hello");
            }
            other => panic!("{other:?}"),
        }
    }

    /// CLOSED からサブスクリプション ID と理由を読むこと
    #[test]
    fn reads_closed_reason() {
        for (message, want) in [
            (
                "auth-required: we only serve authenticated users",
                ClosedReason::AuthRequired,
            ),
            ("rate-limited: slow down", ClosedReason::RateLimited),
            ("error: shutting down", ClosedReason::Other),
            // 接頭辞がない
            ("", ClosedReason::Other),
        ] {
            let json = json!(["CLOSED", SUBSCRIPTION_ID, message]).to_string();
            match RelayMessage::parse(json.as_bytes()) {
                Some(RelayMessage::Closed {
                    sub_id,
                    reason,
                    message: got,
                }) => {
                    assert_eq!(sub_id, SUBSCRIPTION_ID);
                    assert_eq!(reason, want, "{message}");
                    assert_eq!(got, message);
                }
                other => panic!("{other:?}"),
            }
        }
    }
    /// EVENT・CLOSED 以外は Other
    /// 後ろに残った要素も読み捨てること（残すと serde_json が trailing characters のエラーにする）
    #[test]
    fn other_messages() {
        for json in [
            r#"["EOSE","nip46"]"#,
            r#"["OK","b1a649ebe8b435ec71d3784793f3bbf4b93e64e17568a741aecd4c7ddeafce30",true,""]"#,
            r#"["COUNT","nip46",{"count":3}]"#,
        ] {
            assert!(
                matches!(
                    RelayMessage::parse(json.as_bytes()),
                    Some(RelayMessage::Other)
                ),
                "{json}"
            );
        }
    }
}
