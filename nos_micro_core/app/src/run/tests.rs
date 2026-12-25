//! App のテスト
//! MockRelays の上で run を動かし、クライアント役が NIP-46 の要求を投稿する
//! 時計と待ちは MockTime。run は Stepper で、止まるところまで少しずつ進める

use super::*;
use alloc::format;
use alloc::string::ToString;

use mock::client::Client;
use mock::future::Stepper;
use mock::relays::MockRelays;
use mock::time::MockTime;
use nostr::key::PublicKey;
use serde_json::Value;
use setup::ErrorCode;
use signer::bunker::SessionLimit;

use crate::boot::{boot, import_user_key};
use crate::test_util::{CounterRng, Flash, layout, new_flash, sk};

const HOST: &str = "relay.example.com";
const URL: &str = "wss://relay.example.com";
const OTHER_HOST: &str = "other.example.com";
const OTHER_URL: &str = "wss://other.example.com";

/// 時刻を合わせたときの UNIX 時刻
const T0: u64 = 1_700_000_000;

const LIMIT: SetupLimit = SetupLimit {
    wifi: true,
    max_relays: 1,
};

type TestApp<'f> = App<&'f mut Flash, CounterRng>;

/// ユーザーの鍵を取り込んだ直後の App と、通信用の公開鍵
fn new_app<'f>(f: &'f mut Flash, urls: &[&str]) -> (TestApp<'f>, PublicKey) {
    let mut store = Store::new(f, layout());
    let mut rng = CounterRng::default();
    let relays: Vec<String> = urls.iter().map(|u| u.to_string()).collect();
    let bunker = import_user_key(
        &mut store,
        &mut rng,
        sk(2),
        relays.clone(),
        SessionLimit::DEFAULT,
    )
    .unwrap();
    let transport = bunker.transport_pubkey();
    let app = App::new(bunker, store, rng, relays, RelayLimit::DEFAULT);
    (app, transport)
}

/// 再起動して、Flash から戻したセッションのクライアントを返す
fn saved_clients(f: &mut Flash) -> Vec<PublicKey> {
    let mut rng = CounterRng::default();
    let b = boot(
        &mut Store::new(f, layout()),
        &mut rng,
        SessionLimit::DEFAULT,
    )
    .unwrap();
    b.bunker
        .expect("Bunker がない")
        .sessions()
        .map(|(pk, _)| pk)
        .collect()
}

/// ペアリングを始めて、connect の params（通信用の公開鍵, secret）を作る
fn connect_params(app: &TestApp<'_>, time: &MockTime, transport: PublicKey) -> [String; 2] {
    let uri = app.start_pairing(time).expect("時刻を合わせていない");
    let secret = uri.split_once("secret=").expect("secret がない").1;
    [transport.to_hex(), secret.to_string()]
}

/// 今の時刻（合わせてあること）
fn now(time: &MockTime) -> Timestamp {
    time.timestamp().expect("時刻を合わせていない")
}

/// host のリレーに届いた、c への返信をすべて復号する
fn replies(relays: &MockRelays, host: &str, c: &Client) -> Vec<Value> {
    relays
        .events(host)
        .iter()
        .filter(|e| e.pubkey != c.pubkey() && e.tags.public_keys().any(|p| p == c.pubkey()))
        .map(|e| c.open(e))
        .collect()
}

/// c が host のリレーに要求を投稿し、run を進めて返信を探す。返信がなければ None
fn call<F: Future>(
    run: &mut Stepper<F>,
    relays: &MockRelays,
    host: &str,
    c: &mut Client,
    method: &str,
    params: &[&str],
    now: Timestamp,
) -> Option<Value> {
    let (req, id) = c.request(method, params, now);
    relays.publish(host, req);
    assert!(run.step().is_none(), "run が終わった");

    let mut found = replies(relays, host, c)
        .into_iter()
        .filter(|v| v["id"] == id.as_str());
    let v = found.next();
    assert!(found.next().is_none(), "返信が 2 つある");
    v
}

/// 自分の購読あての CLOSED
fn closed(message: &str) -> String {
    format!(
        r#"["CLOSED","{}","{message}"]"#,
        subscription::SUBSCRIPTION_ID
    )
}

// ---- 要求への返信と保存 ----

/// リレーで受けた connect に ack を返し、そのセッションを Flash に保存すること
/// 再起動すると、同じクライアントのセッションが戻る
#[test]
fn connect_is_answered_and_saved() {
    let mut f = new_flash();
    let relays = MockRelays::new([HOST]);
    let time = MockTime::at(T0);

    let client = {
        let (app, transport) = new_app(&mut f, &[URL]);
        let mut c = Client::new(sk(10), transport);
        let p = connect_params(&app, &time, transport);
        let mut run = Stepper::new(app.run(&relays, &time, time.delay()));
        run.step();
        assert_eq!(relays.connections(HOST), 1);

        let r = call(
            &mut run,
            &relays,
            HOST,
            &mut c,
            "connect",
            &[&p[0], &p[1]],
            now(&time),
        );
        assert_eq!(r.expect("返信がない")["result"], "ack");
        c.pubkey()
    };

    assert_eq!(saved_clients(&mut f), [client]);
}

/// 2 本のリレーに同時につなぎ、受けたリレーで答えること
/// セッションはリレーをまたいで使える（connect と違うリレーからの ping にも答える）
#[test]
fn serves_every_relay() {
    let mut f = new_flash();
    let relays = MockRelays::new([HOST, OTHER_HOST]);
    let time = MockTime::at(T0);
    let (app, transport) = new_app(&mut f, &[URL, OTHER_URL]);
    let mut c = Client::new(sk(10), transport);
    let p = connect_params(&app, &time, transport);
    let mut run = Stepper::new(app.run(&relays, &time, time.delay()));
    run.step();
    assert_eq!(relays.connections(HOST), 1);
    assert_eq!(relays.connections(OTHER_HOST), 1);

    let r = call(
        &mut run,
        &relays,
        HOST,
        &mut c,
        "connect",
        &[&p[0], &p[1]],
        now(&time),
    );
    assert_eq!(r.expect("返信がない")["result"], "ack");

    let r = call(
        &mut run,
        &relays,
        OTHER_HOST,
        &mut c,
        "ping",
        &[],
        now(&time),
    );
    assert_eq!(
        r.expect("もう 1 本のリレーで答えていない")["result"],
        "pong"
    );
    // ping の返信は HOST には送らない
    assert_eq!(replies(&relays, HOST, &c).len(), 1);
}

/// 形式の正しくない URL は飛ばし、ほかのリレーにはつなぐこと
/// MockRelays は知らない host につなぐと panic するので、飛ばしたこともそれで分かる
#[test]
fn skips_invalid_url() {
    let mut f = new_flash();
    let relays = MockRelays::new([HOST]);
    let time = MockTime::at(T0);
    let (app, transport) = new_app(&mut f, &["https://bad.example.com", URL]);
    let mut c = Client::new(sk(10), transport);
    let p = connect_params(&app, &time, transport);
    let mut run = Stepper::new(app.run(&relays, &time, time.delay()));
    run.step();
    assert_eq!(relays.connections(HOST), 1);

    let r = call(
        &mut run,
        &relays,
        HOST,
        &mut c,
        "connect",
        &[&p[0], &p[1]],
        now(&time),
    );
    assert_eq!(r.expect("返信がない")["result"], "ack");
}

/// 時刻が合うまではリレーにつながず、CLOCK_POLL_MS ごとに確かめること
/// 時刻が合っていなければ start_pairing も None
#[test]
fn waits_for_clock() {
    let mut f = new_flash();
    let relays = MockRelays::new([HOST]);
    let time = MockTime::new();
    let (app, transport) = new_app(&mut f, &[URL]);
    assert!(app.start_pairing(&time).is_none());

    let mut run = Stepper::new(app.run(&relays, &time, time.delay()));
    run.step();
    time.advance_ms(CLOCK_POLL_MS);
    run.step();
    assert_eq!(relays.connections(HOST), 0);
    assert_eq!(time.take_waits(), [CLOCK_POLL_MS, CLOCK_POLL_MS]);

    // 合わせても、今の待ちが終わるまではつながない
    time.set(T0);
    run.step();
    assert_eq!(relays.connections(HOST), 0);
    time.advance_ms(CLOCK_POLL_MS);
    run.step();
    assert_eq!(relays.connections(HOST), 1);

    let mut c = Client::new(sk(10), transport);
    let p = connect_params(&app, &time, transport);
    let r = call(
        &mut run,
        &relays,
        HOST,
        &mut c,
        "connect",
        &[&p[0], &p[1]],
        now(&time),
    );
    assert_eq!(r.expect("返信がない")["result"], "ack");
}

// ---- ペアリングと切断 ----

/// StartPairing に、時刻が合うまでは ClockNotReady を、合ってからは bunker URI を返すこと
#[test]
fn start_pairing_returns_uri_once_clock_is_set() {
    let mut f = new_flash();
    let time = MockTime::new();
    let (app, transport) = new_app(&mut f, &[URL]);
    let start = || app.handle_setup(Request::StartPairing, &time, true, LIMIT);

    assert_eq!(start(), Response::Error(ErrorCode::ClockNotReady));

    time.set(T0);
    let Response::BunkerUri(uri) = start() else {
        panic!("bunker URI が返らない");
    };
    let head = format!(
        "bunker://{}?relay=wss%3A%2F%2Frelay.example.com&secret=",
        transport.to_hex()
    );
    assert!(uri.starts_with(&head), "{uri}");
}

/// 取り消したペアリングの secret では connect できないこと（返信もしない）
#[test]
fn cancelled_secret_is_rejected() {
    let mut f = new_flash();
    let relays = MockRelays::new([HOST]);
    let time = MockTime::at(T0);
    let (app, transport) = new_app(&mut f, &[URL]);
    let mut c = Client::new(sk(10), transport);
    let p = connect_params(&app, &time, transport);
    let r = app.handle_setup(Request::CancelPairing, &time, true, LIMIT);
    assert_eq!(r, Response::Success);

    let mut run = Stepper::new(app.run(&relays, &time, time.delay()));
    run.step();
    let r = call(
        &mut run,
        &relays,
        HOST,
        &mut c,
        "connect",
        &[&p[0], &p[1]],
        now(&time),
    );
    assert!(r.is_none());

    drop(run);
    drop(app);
    assert!(saved_clients(&mut f).is_empty());
}

/// RevokeAll で切ったクライアントには答えず、Flash からも消えること
#[test]
fn revoke_all_forgets_clients() {
    let mut f = new_flash();
    let relays = MockRelays::new([HOST]);
    let time = MockTime::at(T0);
    let (app, transport) = new_app(&mut f, &[URL]);
    let mut c = Client::new(sk(10), transport);
    let p = connect_params(&app, &time, transport);
    let mut run = Stepper::new(app.run(&relays, &time, time.delay()));
    run.step();
    let r = call(
        &mut run,
        &relays,
        HOST,
        &mut c,
        "connect",
        &[&p[0], &p[1]],
        now(&time),
    );
    assert_eq!(r.expect("返信がない")["result"], "ack");

    let r = app.handle_setup(Request::RevokeAll, &time, true, LIMIT);
    assert_eq!(r, Response::Success);
    assert!(call(&mut run, &relays, HOST, &mut c, "ping", &[], now(&time)).is_none());

    drop(run);
    drop(app);
    assert!(saved_clients(&mut f).is_empty());
}

/// FactoryReset から再起動までの間に connect されても、そのセッションは戻らないこと
/// 動いている Bunker は消した鍵を持ち続けるので、消したあとの Flash にセッションを書く
#[test]
fn session_saved_after_factory_reset_is_dropped() {
    let mut f = new_flash();
    let relays = MockRelays::new([HOST]);
    let time = MockTime::at(T0);
    let (app, transport) = new_app(&mut f, &[URL]);
    let mut c = Client::new(sk(10), transport);
    let p = connect_params(&app, &time, transport);
    let mut run = Stepper::new(app.run(&relays, &time, time.delay()));
    run.step();

    let r = app.handle_setup(Request::FactoryReset, &time, true, LIMIT);
    assert_eq!(r, Response::Success);
    let r = call(
        &mut run,
        &relays,
        HOST,
        &mut c,
        "connect",
        &[&p[0], &p[1]],
        now(&time),
    );
    assert_eq!(r.expect("返信がない")["result"], "ack");
    drop(run);
    drop(app);

    let mut store = Store::new(&mut f, layout());
    let written = store.load_sessions(&transport).unwrap();
    assert_eq!(written.len(), 1, "消したあとにセッションが書かれていない");

    // 同じ乱数からは同じ通信用の鍵ができるので、1つ進めておく
    let mut rng = CounterRng::default();
    let _ = signer::byte32(&mut rng);

    // 再起動して、鍵を取り込み直す
    boot(&mut store, &mut rng, SessionLimit::DEFAULT).unwrap();
    import_user_key(&mut store, &mut rng, sk(2), vec![], SessionLimit::DEFAULT).unwrap();
    assert!(saved_clients(&mut f).is_empty());
}

// ---- 動作の状況 ----

/// ネットワーク・時刻・リレーの状況が、進むたびに Status に出ること
/// 閉じられたリレーだけが、つなぎ直すまで connected_relays から外れる
#[test]
fn status_follows_progress() {
    let mut f = new_flash();
    let relays = MockRelays::new([HOST, OTHER_HOST]);
    let time = MockTime::new();
    let (app, _) = new_app(&mut f, &[URL, OTHER_URL]);
    let running = |network_up| match app.handle_setup(Request::Status, &time, network_up, LIMIT) {
        Response::Status { running, .. } => running.expect("動いていないことになっている"),
        r => panic!("Status でない: {r:?}"),
    };
    let state = |network, clock, connected: &[&str]| Running {
        network,
        clock,
        connected_relays: connected.iter().map(|u| u.to_string()).collect(),
    };

    let mut run = Stepper::new(app.run(&relays, &time, time.delay()));
    run.step();
    assert_eq!(running(false), state(false, false, &[]));
    assert_eq!(running(true), state(true, false, &[]));

    time.set(T0);
    time.advance_ms(CLOCK_POLL_MS);
    run.step();
    assert_eq!(running(true), state(true, true, &[URL, OTHER_URL]));

    relays.send_raw(HOST, &closed("error: shutting down"));
    run.step();
    assert_eq!(running(true), state(true, true, &[OTHER_URL]));

    time.advance_ms(RETRY_MIN_MS);
    run.step();
    assert_eq!(running(true), state(true, true, &[URL, OTHER_URL]));
}

// ---- つなぎ直し ----

/// CLOSED の理由に合わせた時間だけ待ってから、つなぎ直すこと
/// つなぎ直したあとの要求にも答える
#[test]
fn reconnects_after_closed() {
    for (message, wait) in [
        ("rate-limited: slow down", RATE_LIMITED_MS),
        ("auth-required: sign in", RETRY_MAX_MS),
        ("error: shutting down", RETRY_MIN_MS),
    ] {
        let mut f = new_flash();
        let relays = MockRelays::new([HOST]);
        let time = MockTime::at(T0);
        let (app, transport) = new_app(&mut f, &[URL]);
        let mut run = Stepper::new(app.run(&relays, &time, time.delay()));
        run.step();

        relays.send_raw(HOST, &closed(message));
        run.step();
        assert_eq!(time.take_waits(), [wait], "{message}");

        time.advance_ms(wait - 1);
        run.step();
        assert_eq!(
            relays.connections(HOST),
            1,
            "{message}: 待ち終わる前につないだ"
        );
        time.advance_ms(1);
        run.step();
        assert_eq!(relays.connections(HOST), 2, "{message}: つなぎ直していない");

        let mut c = Client::new(sk(10), transport);
        let p = connect_params(&app, &time, transport);
        let r = call(
            &mut run,
            &relays,
            HOST,
            &mut c,
            "connect",
            &[&p[0], &p[1]],
            now(&time),
        );
        assert_eq!(
            r.expect("つなぎ直したあとに答えていない")["result"],
            "ack",
            "{message}"
        );
    }
}

/// すぐ閉じられるたびに待ち時間を倍にし、STABLE_SECS 続いた接続のあとは最初に戻すこと
#[test]
fn backoff_resets_after_stable_connection() {
    let mut f = new_flash();
    let relays = MockRelays::new([HOST]);
    let time = MockTime::at(T0);
    let (app, _) = new_app(&mut f, &[URL]);
    let mut run = Stepper::new(app.run(&relays, &time, time.delay()));
    run.step();

    // つないですぐ閉じられる
    for wait in [1_000, 2_000, 4_000] {
        relays.send_raw(HOST, &closed("error: down"));
        run.step();
        assert_eq!(time.take_waits(), [wait]);
        time.advance_ms(wait);
        run.step();
    }

    // STABLE_SECS に 1 秒足りずに閉じられたら、倍にし続ける
    time.advance_ms((STABLE_SECS as u32 - 1) * 1_000);
    relays.send_raw(HOST, &closed("error: down"));
    run.step();
    assert_eq!(time.take_waits(), [8_000]);
    time.advance_ms(8_000);
    run.step();

    // STABLE_SECS 続いてから閉じられたら、最初の待ち時間に戻る
    time.advance_ms(STABLE_SECS as u32 * 1_000);
    relays.send_raw(HOST, &closed("error: down"));
    run.step();
    assert_eq!(time.take_waits(), [RETRY_MIN_MS]);
}

/// 待ち時間は倍ずつ増えて RETRY_MAX_MS で止まり、reset で最初に戻ること
#[test]
fn backoff_doubles_up_to_max() {
    let mut b = Backoff::new();
    let waits: Vec<u32> = (0..8).map(|_| b.next()).collect();
    assert_eq!(
        waits,
        [1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000]
    );

    b.reset();
    assert_eq!(b.next(), RETRY_MIN_MS);
}
