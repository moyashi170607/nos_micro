//! 届いた設定の要求に答える
//! Flash に書くだけで、動いている接続には反映しない
//! 再起動するとboot が読み込む

use alloc::string::String;
use alloc::vec::Vec;
use core::ops::RangeInclusive;
use signer::signer::public_key;

use embedded_storage::nor_flash::NorFlash;
use nostr::key::SecretKey;
use rand_core::CryptoRngCore;
use relay::server::WsServer;
use setup::{
    ErrorCode, Request,
    Response::{self},
    Running,
};
use storage::{Error, NetworkConfig, Store, WifiConfig};

use crate::boot::{ImportError, load_network, save_user_key};

/// SSID の長さの範囲（バイト）
const SSID_LEN: RangeInclusive<usize> = 1..=32;
/// WPA のパスワードの長さの範囲（バイト）
const PASSWORD_LEN: RangeInclusive<usize> = 8..=63;

/// 接続できるリレーの上限
/// ボード側のコードで値を設定する
#[derive(Debug, Clone, Copy)]
pub struct SetupLimit {
    /// Wi-Fiがあるボードか
    pub wifi: bool,
    /// リレーの本数の上限
    pub max_relays: usize,
}

/// App が動いていないとき（設定がそろう前など）はこれを直接使う
/// 動いているときは App::handle_setup を使う
pub fn handle<F: NorFlash, R: CryptoRngCore>(
    store: &mut Store<F>,
    rng: &mut R,
    limit: SetupLimit,
    request: Request,
) -> Response {
    let done = match request {
        Request::Status => return status(store, rng, None).unwrap_or_else(Response::Error),
        Request::StartPairing | Request::CancelPairing | Request::RevokeAll => {
            Err(not_running(store))
        }
        Request::SetWifi { ssid, password } => {
            set_wifi(store, limit, WifiConfig { ssid, password })
        }
        Request::SetRelays(relays) => set_relays(store, limit, relays),
        Request::ImportKey(user) => import_key(store, rng, user),
        Request::FactoryReset => store.erase_all().map_err(error_code),
        Request::Restart => Ok(()),
    };

    match done {
        Ok(()) => Response::Success,
        Err(code) => Response::Error(code),
    }
}

///　起動に必要な設定が揃っているか
pub fn is_ready(network: &NetworkConfig, limit: SetupLimit) -> bool {
    !network.bunker_relays.is_empty() && (!limit.wifi || network.wifi.is_some())
}

pub(crate) fn error_code<E>(e: Error<E>) -> ErrorCode {
    match e {
        Error::TooLarge => ErrorCode::TooLarge,
        Error::Flash(_) | Error::Corrupted => ErrorCode::Storage,
    }
}

/// runningはAppが動いていなければNone
pub(crate) fn status<F: NorFlash, R: CryptoRngCore>(
    store: &mut Store<F>,
    rng: &mut R,
    running: Option<Running>,
) -> Result<Response, ErrorCode> {
    let network = load_network(store).map_err(error_code)?;
    let user = load_user(store)?.map(|sk| public_key(sk, rng));

    Ok(Response::Status {
        wifi: network.wifi.is_some(),
        relays: network.bunker_relays,
        pubkey: user,
        running: running,
    })
}

fn load_user<F: NorFlash>(store: &mut Store<F>) -> Result<Option<SecretKey>, ErrorCode> {
    let keys = store.load_seckey().map_err(error_code)?;
    Ok(keys.and_then(|k| k.user))
}

///Appが動いていない理由
fn not_running<F: NorFlash>(store: &mut Store<F>) -> ErrorCode {
    match load_user(store) {
        Ok(Some(_)) => ErrorCode::NotRunning,
        Ok(None) => ErrorCode::NoKey,
        Err(code) => code,
    }
}

fn update_network<F: NorFlash>(
    store: &mut Store<F>,
    change: impl FnOnce(&mut NetworkConfig),
) -> Result<(), ErrorCode> {
    let mut network = load_network(store).map_err(error_code)?;
    change(&mut network);
    store.save_network(&network).map_err(error_code)
}

fn set_wifi<F: NorFlash>(
    store: &mut Store<F>,
    limit: SetupLimit,
    wifi: WifiConfig,
) -> Result<(), ErrorCode> {
    if !limit.wifi {
        return Err(ErrorCode::Unsupported);
    }

    let password_ok = wifi.password.is_empty() || PASSWORD_LEN.contains(&wifi.password.len());
    if !SSID_LEN.contains(&wifi.ssid.len()) || !password_ok {
        return Err(ErrorCode::BadRequest);
    }

    update_network(store, |n| n.wifi = Some(wifi))
}

fn set_relays<F: NorFlash>(
    store: &mut Store<F>,
    limit: SetupLimit,
    relays: Vec<String>,
) -> Result<(), ErrorCode> {
    // 同じリレーに何本もつながないように、重複は最初の1つだけ残す
    let mut servers: Vec<WsServer> = Vec::new();
    let mut unique: Vec<String> = Vec::new();

    for url in &relays {
        let server = WsServer::parse(url).ok_or(ErrorCode::InvalidRelay)?;
        if servers.iter().any(|s| s.is_same(&server)) {
            continue;
        }
        servers.push(server);
        unique.push(url.clone());
    }

    if unique.len() > limit.max_relays {
        return Err(ErrorCode::TooLarge);
    }

    update_network(store, |n| n.bunker_relays = unique)
}

fn import_key<F: NorFlash, R: CryptoRngCore>(
    store: &mut Store<F>,
    rng: &mut R,
    user: SecretKey,
) -> Result<(), ErrorCode> {
    match save_user_key(store, rng, user) {
        Ok(_) => Ok(()),
        Err(ImportError::AlreadyImported) => Err(ErrorCode::AlreadyImported),
        Err(ImportError::Storage(e)) => Err(error_code(e)),
    }
}

/// handle のテスト
#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    use crate::test_util::{CounterRng, Flash, layout, new_flash, sk};

    const URL: &str = "wss://relay.example.com";
    const LIMIT: SetupLimit = SetupLimit {
        wifi: true,
        max_relays: 2,
    };

    fn send(f: &mut Flash, request: Request) -> Response {
        handle(
            &mut Store::new(f, layout()),
            &mut CounterRng::default(),
            LIMIT,
            request,
        )
    }

    /// SetRelays を送る
    fn send_relays(f: &mut Flash, urls: &[&str]) -> Response {
        let relays = urls.iter().map(|u| u.to_string()).collect();
        send(f, Request::SetRelays(relays))
    }

    /// Flash に保存されているリレー
    fn saved_relays(f: &mut Flash) -> Vec<String> {
        Store::new(f, layout())
            .load_network()
            .unwrap()
            .bunker_relays
    }

    /// 不正な URL が1つでもあれば InvalidRelay を返し、前の設定を残すこと
    #[test]
    fn invalid_relay_keeps_saved_relays() {
        let mut f = new_flash();
        assert_eq!(send_relays(&mut f, &[URL]), Response::Success);

        let r = send_relays(
            &mut f,
            &["wss://other.example.com", "https://relay.example.com"],
        );
        assert_eq!(r, Response::Error(ErrorCode::InvalidRelay));
        assert_eq!(saved_relays(&mut f), [URL]);
    }

    /// 表記が違っても同じリレーなら、最初の1つにまとめること
    /// 本数の上限は、まとめたあとの数で見る
    #[test]
    fn duplicate_relays_are_merged() {
        // パスが違えば別のリレー
        const OTHER_PATH: &str = "wss://relay.example.com/a";

        let mut f = new_flash();
        let r = send_relays(&mut f, &[URL, "wss://RELAY.example.com:443/", OTHER_PATH]);
        assert_eq!(r, Response::Success);
        assert_eq!(saved_relays(&mut f), [URL, OTHER_PATH]);
    }

    /// Status の pubkey が、取り込んだユーザーの鍵の公開鍵になること
    /// 通信用の鍵と取り違えると、違う公開鍵になる
    #[test]
    fn status_shows_user_pubkey() {
        /// 秘密鍵 1 の公開鍵
        const G_X: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

        fn status_pubkey(f: &mut Flash) -> Option<String> {
            match send(f, Request::Status) {
                Response::Status { pubkey, .. } => pubkey.map(|pk| pk.to_hex()),
                r => panic!("Status でない: {r:?}"),
            }
        }

        let mut f = new_flash();
        assert_eq!(status_pubkey(&mut f), None);

        assert_eq!(send(&mut f, Request::ImportKey(sk(1))), Response::Success);
        assert_eq!(status_pubkey(&mut f).as_deref(), Some(G_X));
    }

    /// App が動いていないと答えられない要求には、鍵がなければ NoKey、あれば NotRunning を返すこと
    #[test]
    fn app_requests_need_running_app() {
        let requests = || [Request::StartPairing, Request::CancelPairing, Request::RevokeAll];

        let mut f = new_flash();
        for request in requests() {
            assert_eq!(send(&mut f, request), Response::Error(ErrorCode::NoKey));
        }

        assert_eq!(send(&mut f, Request::ImportKey(sk(1))), Response::Success);
        for request in requests() {
            assert_eq!(send(&mut f, request), Response::Error(ErrorCode::NotRunning));
        }
    }

    /// リレーがあり、Wi-Fi のあるボードなら Wi-Fi も設定してあるときだけ、起動できること
    #[test]
    fn ready_needs_relay_and_wifi() {
        // (Wi-Fi のあるボードか, Wi-Fi を設定したか, リレーを設定したか, 起動できるか)
        let cases = [
            (true, true, true, true),
            (true, false, true, false),
            (true, true, false, false),
            // Wi-Fi のないボードは、リレーだけでよい
            (false, false, true, true),
            (false, false, false, false),
        ];

        for (has_wifi, wifi_set, relay_set, want) in cases {
            let network = NetworkConfig {
                wifi: wifi_set.then(|| WifiConfig {
                    ssid: "home".to_string(),
                    password: "password".to_string().into(),
                }),
                bunker_relays: relay_set.then(|| URL.to_string()).into_iter().collect(),
            };
            let limit = SetupLimit {
                wifi: has_wifi,
                ..LIMIT
            };
            assert_eq!(
                is_ready(&network, limit),
                want,
                "ボード: {has_wifi}, Wi-Fi: {wifi_set}, リレー: {relay_set}"
            );
        }
    }
}
