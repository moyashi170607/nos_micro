use alloc::string::String;
use alloc::vec::Vec;

use nostr::{
    event::{Event, EventId, Kind, Signature, Tags},
    key::PublicKey,
    types::Timestamp,
};
use serde::Deserialize;

/// リレーから取得したイベントのJSON
///
/// nostr::event::Event::from_jsonを用いると、
/// ICUがビルドに含まれ、バイナリがマイコンに対して
/// 大きくなりすぎてしまうから。
///
/// 代わりにid・pubkey・sigを&strのまま受け取り、hex形式として読む。
/// EventId や PublicKey 型にするとICU が入るので、&str のままにすること。
#[derive(Deserialize)]
pub(crate) struct RawEvent<'a> {
    id: &'a str,
    pubkey: &'a str,
    created_at: u64,
    kind: u16,
    tags: Vec<Vec<String>>,
    content: String,
    sig: &'a str,
}

impl RawEvent<'_> {
    pub fn into_event(self) -> Option<Event> {
        Some(Event::new(
            EventId::from_hex(self.id).ok()?,
            PublicKey::from_hex(self.pubkey).ok()?,
            Timestamp::from_secs(self.created_at),
            Kind::from(self.kind),
            Tags::parse(self.tags).ok()?.to_vec(),
            self.content,
            Signature::from_hex(self.sig).ok()?,
        ))
    }
}

pub fn parse_event_message(msg: &[u8]) -> Option<(&str, Event)> {
    // ["EVENT", <subscription_id>, <event JSON as defined above>]などのパース
    let (message_type, sub_id, raw): (&str, &str, RawEvent) = serde_json::from_slice(msg).ok()?;

    if message_type != "EVENT" {
        return None;
    }

    Some((sub_id, raw.into_event()?))
}
