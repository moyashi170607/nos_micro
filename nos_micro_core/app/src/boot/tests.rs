//! boot と import_user_key のテスト
//! 同じ MockFlash を Store で開き直して、再起動をまねる

use super::*;
use alloc::string::ToString;
use alloc::vec;
use core::ops::Range;

use embedded_storage::nor_flash::NorFlashErrorKind;
use mock::client::Client;
use nostr::key::PublicKey;
use nostr::types::Timestamp;
use signer::bunker::Permission;
use storage::SessionRecord;

use crate::test_util::{CounterRng, Flash, layout, new_flash, sk};

const RELAY: &str = "wss://relay.example.com";

/// 起動し直す
fn reboot(f: &mut Flash, rng: &mut CounterRng) -> Result<Boot, Error<NorFlashErrorKind>> {
    boot(&mut Store::new(f, layout()), rng, SessionLimit::DEFAULT)
}

/// ユーザーの鍵 user を取り込む
fn import(
    f: &mut Flash,
    rng: &mut CounterRng,
    user: SecretKey,
) -> Result<Bunker, ImportError<NorFlashErrorKind>> {
    let relays = vec![RELAY.to_string()];
    import_user_key(&mut Store::new(f, layout()), rng, user, relays, SessionLimit::DEFAULT)
}

/// Flash に保存されている鍵
fn saved_keys(f: &mut Flash) -> SecretKeys {
    Store::new(f, layout())
        .load_seckey()
        .unwrap()
        .expect("鍵が保存されていない")
}

/// 領域を 0 で埋めて壊す（A/B どちらのスロットも読めなくなる）
fn corrupt(f: &mut Flash, region: Range<u32>) {
    f.mem[region.start as usize..region.end as usize].fill(0);
}

/// 秘密鍵 n のクライアントの公開鍵
fn client(n: u8, transport: PublicKey) -> PublicKey {
    Client::new(sk(n), transport).pubkey()
}

/// 初回起動では通信用の鍵だけを作って保存し、Bunker は作らないこと
#[test]
fn first_boot_creates_only_transport_key() {
    let mut f = new_flash();
    let b = reboot(&mut f, &mut CounterRng::default()).unwrap();

    assert!(b.bunker.is_none());
    assert_eq!(b.network, NetworkConfig::default());
    assert!(saved_keys(&mut f).user.is_none());
}

/// 再起動しても通信用の鍵を作り直さないこと
/// 作り直すと、ペアリング済みのクライアントがつながらなくなる
#[test]
fn transport_key_is_kept_across_reboots() {
    let mut f = new_flash();
    let mut rng = CounterRng::default();
    reboot(&mut f, &mut rng).unwrap();
    let first = saved_keys(&mut f).transport;

    reboot(&mut f, &mut rng).unwrap();
    assert_eq!(saved_keys(&mut f).transport, first);
}

/// 取り込んだユーザーの鍵は保存され、次の起動から Bunker が作られること
/// 通信用の鍵は取り込みの前後で変わらない
#[test]
fn imported_key_survives_reboot() {
    let mut f = new_flash();
    let mut rng = CounterRng::default();
    reboot(&mut f, &mut rng).unwrap();
    let transport = saved_keys(&mut f).transport;

    let bunker = import(&mut f, &mut rng, sk(2)).unwrap();
    let saved = saved_keys(&mut f);
    assert_eq!(saved.transport, transport);
    assert_eq!(saved.user, Some(sk(2)));

    let rebooted = reboot(&mut f, &mut rng).unwrap().bunker.expect("Bunker がない");
    assert_eq!(rebooted.transport_pubkey(), bunker.transport_pubkey());
}

/// まだ何もない Flash でも取り込めること（通信用の鍵もそこで作る）
#[test]
fn import_on_blank_flash() {
    let mut f = new_flash();
    let mut rng = CounterRng::default();
    let bunker = import(&mut f, &mut rng, sk(2)).unwrap();

    let rebooted = reboot(&mut f, &mut rng).unwrap().bunker.expect("Bunker がない");
    assert_eq!(rebooted.transport_pubkey(), bunker.transport_pubkey());
}

/// 取り込み済みなら上書きせずに AlreadyImported を返すこと
#[test]
fn second_import_is_rejected() {
    let mut f = new_flash();
    let mut rng = CounterRng::default();
    import(&mut f, &mut rng, sk(2)).unwrap();

    assert!(matches!(
        import(&mut f, &mut rng, sk(5)),
        Err(ImportError::AlreadyImported)
    ));
    assert_eq!(saved_keys(&mut f).user, Some(sk(2)));
}

/// 保存してあるセッションを、保存した順に Bunker へ戻すこと
#[test]
fn boot_restores_sessions() {
    let mut f = new_flash();
    let mut rng = CounterRng::default();
    let transport = import(&mut f, &mut rng, sk(2)).unwrap().transport_pubkey();

    let want = vec![
        (client(10, transport), vec![Permission::SignEvent(Some(1))]),
        (
            client(11, transport),
            vec![Permission::Nip44Encrypt, Permission::Nip44Decrypt],
        ),
    ];
    let records: Vec<SessionRecord> = want
        .iter()
        .map(|(client, permissions)| SessionRecord {
            client: *client,
            permissions: permissions.clone(),
        })
        .collect();
    Store::new(&mut f, layout())
        .save_sessions(&transport, &records)
        .unwrap();

    let bunker = reboot(&mut f, &mut rng).unwrap().bunker.expect("Bunker がない");
    let got: Vec<_> = bunker.sessions().map(|(pk, p)| (pk, p.to_vec())).collect();
    assert!(got == want); // Permission は Debug を持たない
}

/// セッションの領域が壊れていても起動は続け、セッションなしで始めること
#[test]
fn corrupted_sessions_are_dropped() {
    let mut f = new_flash();
    let mut rng = CounterRng::default();
    let transport = import(&mut f, &mut rng, sk(2)).unwrap().transport_pubkey();
    let record = SessionRecord {
        client: client(10, transport),
        permissions: vec![Permission::SignEvent(None)],
    };
    Store::new(&mut f, layout())
        .save_sessions(&transport, &[record])
        .unwrap();
    corrupt(&mut f, layout().session);

    let bunker = reboot(&mut f, &mut rng).unwrap().bunker.expect("Bunker がない");
    assert_eq!(bunker.sessions().count(), 0);
}

/// ネットワークの設定が壊れていたら、空の設定で起動すること
#[test]
fn corrupted_network_falls_back_to_default() {
    let mut f = new_flash();
    let net = NetworkConfig {
        wifi: None,
        bunker_relays: vec![RELAY.to_string()],
    };
    Store::new(&mut f, layout()).save_network(&net).unwrap();
    corrupt(&mut f, layout().network);

    let b = reboot(&mut f, &mut CounterRng::default()).unwrap();
    assert_eq!(b.network, NetworkConfig::default());
}

/// 鍵の領域が壊れていたら作り直さずに Corrupted を返すこと（取り込みも同じ）
/// 作り直すと通信用の鍵が変わり、ペアリング済みのクライアントがつながらなくなる
#[test]
fn corrupted_seckey_is_not_recreated() {
    let mut f = new_flash();
    let mut rng = CounterRng::default();
    reboot(&mut f, &mut rng).unwrap();
    corrupt(&mut f, layout().seckey);

    assert!(matches!(reboot(&mut f, &mut rng), Err(Error::Corrupted)));
    assert!(matches!(
        import(&mut f, &mut rng, sk(2)),
        Err(ImportError::Storage(Error::Corrupted))
    ));

    let r = layout().seckey;
    assert!(
        f.mem[r.start as usize..r.end as usize].iter().all(|&b| b == 0),
        "鍵の領域に書き込んだ"
    );
}

/// 保存してあるリレーを Bunker に渡すこと（bunker URI に入る）
#[test]
fn bunker_gets_saved_relays() {
    let mut f = new_flash();
    let mut rng = CounterRng::default();
    let net = NetworkConfig {
        wifi: None,
        bunker_relays: vec![RELAY.to_string()],
    };
    Store::new(&mut f, layout()).save_network(&net).unwrap();
    import(&mut f, &mut rng, sk(2)).unwrap();

    let b = reboot(&mut f, &mut rng).unwrap();
    assert_eq!(b.network, net);

    let mut bunker = b.bunker.expect("Bunker がない");
    let now = Timestamp::from_secs(1_700_000_000);
    bunker.issue_secret(&mut rng, now);
    let uri = bunker.bunker_uri(now).unwrap();
    assert!(uri.contains("relay=wss%3A%2F%2Frelay.example.com"), "{uri}");
}
