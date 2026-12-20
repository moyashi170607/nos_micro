//! テスト用のリレー
//!
//! host ごとにリレーがあるインターネットのモック。relay の `InternetConnector` を実装する。
//! メッセージの読み書きとフィルタの判定は nostr に任せる（ホストのテスト専用なので `from_json` も使う）。
//!
//! リレーとしての動き（NIP-01 のうち、今のテストで使うものだけ）
//! - REQ: 購読を登録して EOSE を返す。保存してあるイベントは送らない
//! - EVENT: OK を返し、そのリレーの購読のうちフィルタに合うものに流す
//! - それ以外のメッセージや知らない host は panic（テストの書き間違いか relay の不具合）
//!
//! NIP-01 の決まりどおりに組み立てられないメッセージ（ほかの購読あての EVENT など）は、
//! `send_raw` で生の JSON のまま送る
//!
//! receive は、届いているものがなければ Pending を返し、届いたときに waker を起こす

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cell::RefCell;
use core::convert::Infallible;
use core::future::poll_fn;
use core::task::{Poll, Waker};

use nostr::event::Event;
use nostr::filter::{Filter, MatchEventOptions};
use nostr::message::{ClientMessage, RelayMessage, SubscriptionId};
use relay::connector::{Connection, InternetConnector};
use relay::server::WsServer;

/// host ごとにリレーがあるインターネット
pub struct MockRelays {
    state: RefCell<State>,
}

/// 接続 1 本ぶんの作業領域
/// 受信箱はリレー側が持つので中身はない
#[derive(Default)]
pub struct MockBuffers;

/// リレーとの接続 1 本
pub struct MockConnection<'a> {
    relays: &'a MockRelays,
    id: usize,
}

struct State {
    /// host → 届いたイベント（届いた順）
    relays: BTreeMap<String, Vec<Event>>,
    /// 今までの接続すべて。添字が接続の番号
    conns: Vec<Conn>,
}

struct Conn {
    host: String,
    /// 購読 ID → フィルタ
    subs: BTreeMap<SubscriptionId, Vec<Filter>>,
    /// リレーから送るメッセージ
    inbox: VecDeque<String>,
    /// receive が待っているときの waker
    waker: Option<Waker>,
}

impl MockRelays {
    /// host のリレーを並べて作る
    pub fn new<'h>(hosts: impl IntoIterator<Item = &'h str>) -> Self {
        let relays = hosts
            .into_iter()
            .map(|host| (host.to_string(), Vec::new()))
            .collect();
        Self {
            state: RefCell::new(State {
                relays,
                conns: Vec::new(),
            }),
        }
    }

    /// クライアント役が host のリレーにイベントを投稿する
    /// 購読している接続のうち、フィルタに合うものに流れる
    pub fn publish(&self, host: &str, event: Event) {
        self.state.borrow_mut().publish(host, event);
    }

    /// host のリレーに届いたイベント（届いた順）
    /// デバイスが送った返信もここで見る
    pub fn events(&self, host: &str) -> Vec<Event> {
        let s = self.state.borrow();
        s.relays.get(host).unwrap_or_else(|| no_relay(host)).clone()
    }

    /// host のリレーとの接続すべてに、生の JSON を送る
    /// リレーの不具合や、NIP-01 の決まりどおりに組み立てられないメッセージを試すのに使う
    pub fn send_raw(&self, host: &str, json: &str) {
        let mut s = self.state.borrow_mut();
        if !s.relays.contains_key(host) {
            no_relay(host);
        }
        for conn in s.conns.iter_mut().filter(|c| c.host == host) {
            conn.push_raw(json.to_string());
        }
    }

    /// host のリレーに今までつないだ回数（切れたものも数える）
    pub fn connections(&self, host: &str) -> usize {
        let s = self.state.borrow();
        if !s.relays.contains_key(host) {
            no_relay(host);
        }
        s.conns.iter().filter(|c| c.host == host).count()
    }
}

impl State {
    /// host のリレーにイベントが届いた。残して、合う購読に流す
    fn publish(&mut self, host: &str, event: Event) {
        let State { relays, conns } = self;
        let events = relays.get_mut(host).unwrap_or_else(|| no_relay(host));

        for conn in conns.iter_mut().filter(|c| c.host == host) {
            let hits: Vec<SubscriptionId> = conn
                .subs
                .iter()
                .filter(|(_, filters)| matches(filters, &event))
                .map(|(id, _)| id.clone())
                .collect();
            for id in hits {
                conn.push(RelayMessage::event(id, event.clone()));
            }
        }
        events.push(event);
    }

    /// 接続 id からクライアントのメッセージが届いた
    fn handle(&mut self, id: usize, json: &[u8]) {
        match ClientMessage::from_json(json).expect("クライアントのメッセージが読めない") {
            ClientMessage::Req {
                subscription_id,
                filters,
            } => {
                let conn = &mut self.conns[id];
                let sub_id = subscription_id.into_owned();
                conn.push(RelayMessage::eose(sub_id.clone()));
                let filters = filters.into_iter().map(|f| f.into_owned()).collect();
                conn.subs.insert(sub_id, filters);
            }
            ClientMessage::Event(event) => {
                let event = event.into_owned();
                let host = self.conns[id].host.clone();
                self.conns[id].push(RelayMessage::ok(event.id, true, ""));
                self.publish(&host, event);
            }
            other => panic!("未対応のメッセージ: {other:?}"),
        }
    }
}

impl Conn {
    fn push(&mut self, msg: RelayMessage<'_>) {
        self.push_raw(msg.as_json());
    }

    fn push_raw(&mut self, json: String) {
        self.inbox.push_back(json);
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }
}

/// フィルタのどれか 1 つに合えば合う（NIP-01）
fn matches(filters: &[Filter], event: &Event) -> bool {
    filters
        .iter()
        .any(|f| f.match_event(event, MatchEventOptions::new()))
}

fn no_relay(host: &str) -> ! {
    panic!("{host} というリレーはない")
}

impl InternetConnector for MockRelays {
    type Error = Infallible;
    type Buffers = MockBuffers;
    type Connection<'a> = MockConnection<'a>;

    fn new_buffers(&self) -> MockBuffers {
        MockBuffers
    }

    async fn connect<'a>(
        &'a self,
        server: WsServer<'_>,
        _buffers: &'a mut MockBuffers,
    ) -> Result<MockConnection<'a>, Infallible> {
        let mut s = self.state.borrow_mut();
        if !s.relays.contains_key(server.host) {
            no_relay(server.host);
        }

        s.conns.push(Conn {
            host: server.host.to_string(),
            subs: BTreeMap::new(),
            inbox: VecDeque::new(),
            waker: None,
        });
        Ok(MockConnection {
            relays: self,
            id: s.conns.len() - 1,
        })
    }
}

impl Connection for MockConnection<'_> {
    type Error = Infallible;

    async fn send(&mut self, message: &[u8]) -> Result<(), Infallible> {
        self.relays.state.borrow_mut().handle(self.id, message);
        Ok(())
    }

    async fn receive<'b>(&mut self, buf: &'b mut [u8]) -> Result<&'b [u8], Infallible> {
        loop {
            let msg = poll_fn(|cx| {
                let mut s = self.relays.state.borrow_mut();
                let conn = &mut s.conns[self.id];
                match conn.inbox.pop_front() {
                    Some(msg) => Poll::Ready(msg),
                    None => {
                        conn.waker = Some(cx.waker().clone());
                        Poll::Pending
                    }
                }
            })
            .await;

            let n = msg.len();
            if n <= buf.len() {
                buf[..n].copy_from_slice(msg.as_bytes());
                return Ok(&buf[..n]);
            }
            // buf に入らないメッセージは捨てる（Connection の約束）
        }
    }
}
