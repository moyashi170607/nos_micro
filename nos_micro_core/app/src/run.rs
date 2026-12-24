use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};
use embedded_hal_async::delay::DelayNs;
use embedded_storage::nor_flash::NorFlash;
use futures_util::future::join_all;
use nostr::event::Event;
use setup::{Request, Response, Running};

use nostr::types::Timestamp;
use rand_core::CryptoRngCore;
use relay::connector::{Connection, InternetConnector};
use relay::message::{ClosedReason, RelayMessage};
use relay::server::WsServer;
use relay::subscription::{self, Subscription};
use signer::bunker::Bunker;
use storage::{SessionRecord, Store};

use crate::settings::SetupLimit;
use crate::{Clock, settings};

/// 時刻が合うのを待つ間隔
const CLOCK_POLL_MS: u32 = 1_000;
/// つなぎ直すまでの待ち時間。失敗が続くたびに倍にする
const RETRY_MIN_MS: u32 = 1_000;
const RETRY_MAX_MS: u32 = 60_000;
/// rate-limited で閉じられたときの待ち時間
const RATE_LIMITED_MS: u32 = 5 * 60_000;

/// これだけ続いた接続は、うまくつながっていたとみなして待ち時間を戻す
const STABLE_SECS: u64 = 60;

/// リレー接続まわりの上限
/// ファームウェア側のコードで値は設定する
#[derive(Clone, Copy, Debug)]
pub struct RelayLimit {
    /// 受信バッファの大きさ（リレー1本あたり）
    /// これより大きいメッセージは Connection が捨てる
    /// ボードの WebSocket 実装が組み立てられる長さ以下にすること
    pub recv_buf_len: usize,
}

impl RelayLimit {
    pub const DEFAULT: Self = Self {
        recv_buf_len: 16 * 1024,
    };
}

impl Default for RelayLimit {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// つなぐリレー1本の状態
struct RelayState {
    url: String,
    /// 今繋がっているか？
    connected: Cell<bool>,
}

pub struct App<F: NorFlash, R> {
    bunker: RefCell<Bunker>,
    store: RefCell<Store<F>>,
    rng: RefCell<R>,
    relays: Vec<RelayState>,
    relay_limit: RelayLimit,
}

impl<F: NorFlash, R: CryptoRngCore> App<F, R> {
    pub fn new(
        bunker: Bunker,
        store: Store<F>,
        rng: R,
        relays: Vec<String>,
        relay_limit: RelayLimit,
    ) -> Self {
        Self {
            bunker: RefCell::new(bunker),
            store: RefCell::new(store),
            rng: RefCell::new(rng),
            relays: relays
                .into_iter()
                .map(|url| RelayState {
                    url,
                    connected: Cell::new(false),
                })
                .collect(),
            relay_limit,
        }
    }

    /// 設定の要求に答える
    pub fn handle_setup<C: Clock>(
        &self,
        request: Request,
        clock: &C,
        network_up: bool,
        limit: SetupLimit,
    ) -> Response {
        match request {
            Request::Status => settings::status(
                &mut self.store.borrow_mut(),
                &mut *self.rng.borrow_mut(),
                Some(self.running(clock, network_up)),
            )
            .unwrap_or_else(Response::Error),

            Request::StartPairing => match self.start_pairing(clock) {
                Some(uri) => Response::BunkerUri(uri),
                None => Response::Error(setup::ErrorCode::ClockNotReady),
            },

            Request::CancelPairing => {
                self.cancel_pairing();
                Response::Success
            }

            Request::RevokeAll => match self.revoke_all() {
                Ok(()) => Response::Success,
                Err(e) => Response::Error(settings::error_code(e)),
            },

            request => settings::handle(
                &mut self.store.borrow_mut(),
                &mut *self.rng.borrow_mut(),
                limit,
                request,
            ),
        }
    }

    /// ペアリングを始め、配る bunker URI を返す
    /// 時刻がまだ合っていなければ None
    pub fn start_pairing<C: Clock>(&self, clock: &C) -> Option<String> {
        let now = clock.now()?;
        let mut bunker = self.bunker.borrow_mut();
        bunker.issue_secret(&mut *self.rng.borrow_mut(), now);
        bunker.bunker_uri(now)
    }

    pub fn cancel_pairing(&self) {
        self.bunker.borrow_mut().cancel_secret();
    }

    /// 接続済みのクライアントをすべて切り、ペアリングも閉じる
    pub fn revoke_all(&self) -> Result<(), storage::Error<F::Error>> {
        let mut bunker = self.bunker.borrow_mut();
        bunker.revoke_all();
        self.save_sessions(&mut bunker).map(|_| ())
    }

    /// すべてのリレーにつなぎ、リクエストに答え続ける
    /// 原則止まらない
    pub async fn run<I, C, D>(&self, connector: &I, clock: &C, delay: D)
    where
        I: InternetConnector,
        C: Clock,
        D: DelayNs + Clone,
    {
        let loops = self
            .relays
            .iter()
            .map(|relay| self.relay_loop(connector, clock, delay.clone(), relay));

        join_all(loops).await;

        // ここに来るのは、リレーが 0 本か、すべての URL が不正なときだけ
        core::future::pending::<()>().await;
    }

    fn running<C: Clock>(&self, clock: &C, network_up: bool) -> Running {
        Running {
            network: network_up,
            clock: clock.now().is_some(),
            connected_relays: self
                .relays
                .iter()
                .filter(|r| r.connected.get())
                .map(|r| r.url.clone())
                .collect(),
        }
    }

    /// リレー1本ぶん。切れたらつなぎ直す
    /// URL が不正なときだけ終わる
    async fn relay_loop<I, C, D>(&self, connector: &I, clock: &C, mut delay: D, relay: &RelayState)
    where
        I: InternetConnector,
        C: Clock,
        D: DelayNs,
    {
        let Some(server) = WsServer::parse(&relay.url) else {
            return;
        };
        let transport_pk = self.bunker.borrow().transport_pubkey();
        let mut connector_buffers = connector.new_buffers();
        let mut relay_buffer = vec![0u8; self.relay_limit.recv_buf_len];
        let mut retry = Backoff::new();

        loop {
            let opened = wait_clock(clock, &mut delay).await;

            let wait = match subscription::open(
                connector,
                server,
                &mut connector_buffers,
                transport_pk,
                opened,
            )
            .await
            {
                Ok(mut sub) => {
                    relay.connected.set(true);
                    let closed = self.serve(&mut sub, clock, &mut relay_buffer).await;
                    relay.connected.set(false);

                    // しばらく続いた接続なら、待ち時間を最初に戻す
                    // すぐ切られる・すぐ CLOSED が返るリレーには、だんだん間をあけてつなぎ直す
                    if clock.now().is_some_and(|now| {
                        now.as_secs().saturating_sub(opened.as_secs()) >= STABLE_SECS
                    }) {
                        retry.reset();
                    }

                    match closed {
                        Some(ClosedReason::RateLimited) => RATE_LIMITED_MS,
                        // AUTH（NIP-42）には未対応
                        Some(ClosedReason::AuthRequired) => RETRY_MAX_MS,
                        Some(ClosedReason::Other) | None => retry.next(),
                    }
                }
                Err(_) => retry.next(),
            };

            delay.delay_ms(wait).await;
        }
    }

    /// 購読が終わるまでリクエストに答える
    /// CLOSED で閉じられたら理由を、接続が切れたら None を返す
    async fn serve<Conn, C>(
        &self,
        sub: &mut Subscription<Conn>,
        clock: &C,
        buf: &mut [u8],
    ) -> Option<ClosedReason>
    where
        Conn: Connection,
        C: Clock,
    {
        loop {
            let Ok(msg) = sub.next(buf).await else {
                return None;
            };

            match msg {
                RelayMessage::Event { event, .. } => {
                    let Some(reply) = self.answer(&event, clock) else {
                        continue;
                    };

                    if sub.reply(reply).await.is_err() {
                        return None;
                    }
                }

                RelayMessage::Closed { reason, .. } => return Some(reason),
                RelayMessage::Other => {}
            }
        }
    }

    fn answer<C: Clock>(&self, event: &Event, clock: &C) -> Option<Event> {
        let now = clock.now()?;
        let mut bunker = self.bunker.borrow_mut();
        let reply = bunker.handle(event, now, &mut *self.rng.borrow_mut());

        // ack を返したのに、電源断でセッションを忘れることがないように
        // 返信より先に保存する
        let _ = self.save_sessions(&mut bunker);

        reply.ok()
    }

    /// セッションが増減してたらFlashに書き込む
    fn save_sessions(&self, bunker: &mut Bunker) -> Result<bool, storage::Error<F::Error>> {
        bunker.save_sessions_with(|b| {
            let records: Vec<SessionRecord> = b
                .sessions()
                .map(|(client, permissions)| SessionRecord {
                    client,
                    permissions: permissions.to_vec(),
                })
                .collect();

            self.store
                .borrow_mut()
                .save_sessions(&b.transport_pubkey(), &records)
        })
    }
}

/// 時刻が合うまで待つ
async fn wait_clock<C: Clock, D: DelayNs>(clock: &C, delay: &mut D) -> Timestamp {
    loop {
        if let Some(now) = clock.now() {
            return now;
        }
        delay.delay_ms(CLOCK_POLL_MS).await;
    }
}

/// つなぎ直すまでの待ち時間
struct Backoff(u32);

impl Backoff {
    fn new() -> Self {
        Self(RETRY_MIN_MS)
    }

    fn reset(&mut self) {
        self.0 = RETRY_MIN_MS;
    }

    /// 今回の待ち時間を返し、次回の分を倍にする
    fn next(&mut self) -> u32 {
        let wait = self.0;
        self.0 = (self.0 * 2).min(RETRY_MAX_MS);
        wait
    }
}

#[cfg(test)]
mod tests;
