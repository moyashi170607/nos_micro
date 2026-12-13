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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// 秘密鍵 1 の公開鍵
    const PK: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    /// NIP-01 の JSON から、フィールドを取り違えずに Event にすること
    /// id は中身から計算した本物なので、verify_id が通れば pubkey・created_at・kind・tags・content は合っている
    #[test]
    fn into_event_keeps_fields() {
        let tags = [["p", PK]];
        let id = EventId::compute(
            &PublicKey::from_hex(PK).unwrap(),
            &Timestamp::from_secs(1_700_000_000),
            &Kind::NostrConnect,
            &Tags::parse(tags).unwrap(),
            "hello",
        );
        let sig = "ab".repeat(64);
        let json = json!({
            "id": id.to_hex(),
            "pubkey": PK,
            "created_at": 1_700_000_000u64,
            "kind": 24133,
            "tags": tags,
            "content": "hello",
            "sig": sig,
        })
        .to_string();

        let ev = serde_json::from_str::<RawEvent>(&json)
            .unwrap()
            .into_event()
            .unwrap();
        assert_eq!(ev.id, id);
        assert_eq!(ev.sig.to_hex(), sig);
        assert!(ev.verify_id());
    }
}
