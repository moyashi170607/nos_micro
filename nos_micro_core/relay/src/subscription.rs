use nostr::event::{Event, Kind};
use nostr::filter::Filter;
use nostr::key::PublicKey;
use nostr::message::{ClientMessage, SubscriptionId};
use nostr::types::Timestamp;

use crate::connector::{Connection, InternetConnector};
use crate::message::RelayMessage;
use crate::server::WsServer;

pub const SUBSCRIPTION_ID: &str = "nip46";

#[derive(Debug)]
pub enum Error<E> {
    /// 送受信に失敗した
    ConnectionFail(E),
    /// 送るメッセージをJSONにできなかった
    JsonFail,
}

/// NIP-46 のリクエストを受け取る REQ
/// `["REQ","nip46",{"kinds":[24133],"since":<now>,"#p":["<transport pubkey>"]}]`
pub fn nip46_req(transport_pk: PublicKey, now: Timestamp) -> ClientMessage<'static> {
    let filter = Filter::new()
        .kind(Kind::NostrConnect)
        .pubkey(transport_pk)
        .since(now);

    ClientMessage::req(SubscriptionId::new(SUBSCRIPTION_ID), filter)
}

/// リレー1本の上で生きている NIP-46 の購読
pub struct Subscription<C> {
    conn: C,
}

pub async fn open<'a, I: InternetConnector>(
    connector: &'a I,
    server: WsServer<'_>,
    buffers: &'a mut I::Buffers,
    transport_pk: PublicKey,
    now: Timestamp,
) -> Result<Subscription<I::Connection<'a>>, Error<I::Error>> {
    let mut conn = connector
        .connect(server, buffers)
        .await
        .map_err(Error::ConnectionFail)?;

    let req = nip46_req(transport_pk, now)
        .try_as_json()
        .map_err(|_| Error::JsonFail)?;

    conn.send(req.as_bytes())
        .await
        .map_err(Error::ConnectionFail)?;

    Ok(Subscription { conn })
}

impl<C: Connection> Subscription<C> {
    pub async fn next<'b>(
        &mut self,
        buf: &'b mut [u8],
    ) -> Result<RelayMessage<'b>, Error<C::Error>> {
        let json = self
            .conn
            .receive(buf)
            .await
            .map_err(Error::ConnectionFail)?;

        Ok(match RelayMessage::parse(json) {
            Some(RelayMessage::Event { sub_id, .. } | RelayMessage::Closed { sub_id, .. })
                if sub_id != SUBSCRIPTION_ID =>
            {
                RelayMessage::Other
            }
            Some(m) => m,
            None => RelayMessage::Other,
        })
    }

    /// 届いた要求への返信
    pub async fn reply(&mut self, event: Event) -> Result<(), Error<C::Error>> {
        let msg = ClientMessage::event(event)
            .try_as_json()
            .map_err(|_| Error::JsonFail)?;

        self.conn
            .send(msg.as_bytes())
            .await
            .map_err(Error::ConnectionFail)
    }
}
