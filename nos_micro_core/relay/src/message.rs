use alloc::string::String;
use core::fmt;

use nostr::event::Event;
use serde::de::{self, Deserialize, Deserializer, IgnoredAny, SeqAccess, Visitor};

use crate::event::RawEvent;

#[derive(Debug)]
pub enum RelayMessage<'a> {
    /// `["EVENT", <subscription_id>, <event>]`
    Event { sub_id: &'a str, event: Event },
    /// `["CLOSED", <subscription_id>, <message>]`
    Closed { sub_id: &'a str, message: String },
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
                let message = next(&mut seq)?;
                RelayMessage::Closed { sub_id, message }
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
