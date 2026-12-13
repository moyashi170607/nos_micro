use nostr::event::Kind;
use nostr::filter::Filter;
use nostr::key::PublicKey;
use nostr::message::{ClientMessage, SubscriptionId};
use nostr::types::Timestamp;

pub const SUBSCRIPTION_ID: &str = "nip46";

/// NIP-46 のリクエストを受け取る REQ
/// `["REQ","nip46",{"kinds":[24133],"since":<now>,"#p":["<transport pubkey>"]}]`
pub fn nip46_req(transport_pk: PublicKey, now: Timestamp) -> ClientMessage<'static> {
    let filter = Filter::new()
        .kind(Kind::NostrConnect)
        .pubkey(transport_pk)
        .since(now);

    ClientMessage::req(SubscriptionId::new(SUBSCRIPTION_ID), filter)
}
