//! subscription を MockRelays の上で確かめる
//! デバイス役は open した購読、クライアント役は MockRelays::publish
//!
//! MockRelays は relay のトレイトを実装していて relay に依存するので、
//! src の中の単体テストからは使えない（relay が二重にビルドされて型が合わない）。そのため結合テストにしている

use mock::future::{poll_once, ready};
use mock::relays::{MockBuffers, MockConnection, MockRelays};
use nostr::event::{Event, EventId, Kind, Signature, Tag};
use nostr::key::PublicKey;
use nostr::types::Timestamp;
use relay::message::RelayMessage;
use relay::server::WsServer;
use relay::subscription::{SUBSCRIPTION_ID, Subscription, open};

const RELAY: &str = "relay.example.com";

/// 秘密鍵 1 の公開鍵（デバイスの通信用の鍵の役）
const DEVICE: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
/// 秘密鍵 2 の公開鍵（クライアントの役）
const CLIENT: &str = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";

/// open した時刻（REQ の since）
const T0: u64 = 1_700_000_000;

type Sub<'a> = Subscription<MockConnection<'a>>;

fn pk(hex: &str) -> PublicKey {
    PublicKey::from_hex(hex).unwrap()
}

fn server(host: &str) -> WsServer<'_> {
    WsServer {
        tls: true,
        host,
        port: 443,
        path: "/",
    }
}

/// from から to（p タグ）へのイベント
/// id は n で区別する。relay も MockRelays も id と署名を検証しない
fn event(n: u8, kind: Kind, from: &str, to: &str, created_at: u64) -> Event {
    Event::new(
        EventId::from_byte_array([n; 32]),
        pk(from),
        Timestamp::from_secs(created_at),
        kind,
        [Tag::parse(["p", to]).unwrap()],
        "暗号文の代わり",
        Signature::from_byte_array([0; 64]),
    )
}

/// クライアントからデバイスへの NIP-46 のリクエスト
fn request(n: u8) -> Event {
    event(n, Kind::NostrConnect, CLIENT, DEVICE, T0)
}

/// host のリレーで購読を始めて、最初の EOSE まで読む
fn subscribe<'a>(relays: &'a MockRelays, host: &str, buffers: &'a mut MockBuffers) -> Sub<'a> {
    let mut sub = ready(open(
        relays,
        server(host),
        buffers,
        pk(DEVICE),
        Timestamp::from_secs(T0),
    ))
    .unwrap();
    assert_other(&mut sub); // EOSE
    sub
}

/// 次に届くのが Other であること
#[track_caller]
fn assert_other(sub: &mut Sub<'_>) {
    let mut buf = [0u8; 2048];
    let got = ready(sub.next(&mut buf));
    assert!(matches!(got, Ok(RelayMessage::Other)), "{got:?}");
}

/// 次に届くのがこの購読へのイベントで、want と同じであること
#[track_caller]
fn assert_event(sub: &mut Sub<'_>, want: &Event) {
    let mut buf = [0u8; 2048];
    match ready(sub.next(&mut buf)) {
        Ok(RelayMessage::Event { sub_id, event }) => {
            assert_eq!(sub_id, SUBSCRIPTION_ID);
            assert_eq!(&event, want);
        }
        other => panic!("{other:?}"),
    }
}

/// まだ何も届いていないこと
#[track_caller]
fn assert_nothing(sub: &mut Sub<'_>) {
    let mut buf = [0u8; 2048];
    assert!(poll_once(sub.next(&mut buf)).is_none());
}

/// デバイス宛ての NIP-46 リクエストだけが届くこと
/// REQ のフィルタ（kinds・#p・since）がリレーの上で効いているかを見る
#[test]
fn receives_only_requests_to_device() {
    let relays = MockRelays::new([RELAY]);
    let mut buffers = MockBuffers;
    let mut sub = subscribe(&relays, RELAY, &mut buffers);

    relays.publish(RELAY, event(1, Kind::NostrConnect, CLIENT, CLIENT, T0)); // 宛先が違う
    relays.publish(RELAY, event(2, Kind::NostrConnect, CLIENT, DEVICE, T0 - 1)); // open より前
    relays.publish(RELAY, event(3, Kind::TextNote, CLIENT, DEVICE, T0)); // kind が違う
    relays.publish(RELAY, request(4));

    assert_event(&mut sub, &request(4));
    assert_nothing(&mut sub);
}

/// 返信はリレーに届き、自分の購読には戻ってこないこと
/// 返信の宛先はクライアントなので、デバイスの購読（#p）に合わない。届くのは OK だけ
#[test]
fn reply_does_not_come_back() {
    let relays = MockRelays::new([RELAY]);
    let mut buffers = MockBuffers;
    let mut sub = subscribe(&relays, RELAY, &mut buffers);
    let reply = event(1, Kind::NostrConnect, DEVICE, CLIENT, T0);

    ready(sub.reply(reply.clone())).unwrap();

    assert_eq!(relays.events(RELAY), [reply]);
    assert_other(&mut sub); // OK
    assert_nothing(&mut sub);
}

/// 1 つの connector で、2 つのリレーの購読を同時に持てること（複数リレーへの同時接続）
/// それぞれのリレーに来たリクエストは、そのリレーの購読にだけ届く
#[test]
fn subscriptions_on_two_relays_at_once() {
    const OTHER_RELAY: &str = "other.example.com";
    let relays = MockRelays::new([RELAY, OTHER_RELAY]);
    let (mut buf_a, mut buf_b) = (MockBuffers, MockBuffers);
    let mut a = subscribe(&relays, RELAY, &mut buf_a);
    let mut b = subscribe(&relays, OTHER_RELAY, &mut buf_b);

    relays.publish(RELAY, request(1));
    relays.publish(OTHER_RELAY, request(2));

    assert_event(&mut a, &request(1));
    assert_event(&mut b, &request(2));
    assert_nothing(&mut a);
    assert_nothing(&mut b);
}

/// ほかの購読 ID あての EVENT と CLOSED は Other になること
/// CLOSED を自分の購読が閉じられたと取り違えると、要らない再接続をしてしまう
#[test]
fn ignores_other_subscription_ids() {
    let relays = MockRelays::new([RELAY]);
    let mut buffers = MockBuffers;
    let mut sub = subscribe(&relays, RELAY, &mut buffers);

    let raw_event = |sub_id: &str, event: Event| {
        serde_json::json!(["EVENT", sub_id, event]).to_string()
    };

    relays.send_raw(RELAY, &raw_event("other", request(1)));
    relays.send_raw(RELAY, r#"["CLOSED","other","error: shutting down"]"#);
    // 同じ組み立て方で自分の購読あてなら届く
    // 上の 2 つが Other になったのは購読 ID のせいで、JSON の形のせいではない
    relays.send_raw(RELAY, &raw_event(SUBSCRIPTION_ID, request(2)));

    assert_other(&mut sub);
    assert_other(&mut sub);
    assert_event(&mut sub, &request(2));
    assert_nothing(&mut sub);
}
