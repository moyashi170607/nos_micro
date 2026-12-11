//! Bunker のテスト
//! デバイス役（Bunker）とクライアント役を用意し、handle を通して NIP-46 のやりとりを確かめる

use super::*;
use alloc::format;
use alloc::string::ToString;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use nostr::event::{Tag, UnsignedEvent};
use nostr::key::{Keys, SecretKey};
use nostr::nips::nip44::{self, Nonce, v2};
use secp256k1::{All, Secp256k1};
use serde_json::{Value, json};

// ---- ヘルパー ----

/// テストの基準の時刻
const T0: u64 = 1_700_000_000;

/// nip44 の相手役の秘密鍵（末尾 1 バイト）
const PEER: u8 = 20;

/// kind:1 の署名テンプレート
const NOTE: &str = r#"{"kind":1,"content":"hello","tags":[]}"#;

/// kind:7 の署名テンプレート
const REACTION: &str = r#"{"kind":7,"content":"+","tags":[]}"#;

/// ping のリクエスト（暗号化前の平文）
const PING: &str = r#"{"id":"1","method":"ping","params":[]}"#;

/// T0 から `offset` 秒後
fn ts(offset: u64) -> Timestamp {
    Timestamp::from(T0 + offset)
}

/// 末尾 1 バイトだけが `n` の秘密鍵
fn sk(n: u8) -> SecretKey {
    let mut b = [0u8; 32];
    b[31] = n;
    SecretKey::from_slice(&b).unwrap()
}

/// nip44 の相手役の公開鍵
fn peer_pubkey() -> PublicKey {
    Keys::new_with_ctx(&Secp256k1::new(), sk(PEER)).public_key()
}

/// 相手役がユーザー宛てに標準の nip44 で暗号化したもの
fn payload_from_peer(user: &PublicKey, text: &str) -> String {
    nip44::encrypt_with_nonce(&sk(PEER), user, text, Nonce::V2([1; 32])).unwrap()
}

/// 返信の error（なければ None）
fn error_of(v: &Value) -> Option<&str> {
    v.get("error").and_then(Value::as_str)
}

/// sign_event の結果をイベントとして読む
fn signed_event(v: &Value) -> Event {
    serde_json::from_str(v["result"].as_str().unwrap()).unwrap()
}

/// 決定的な乱数
/// 呼ぶたびに値が変わるので、ノンスや secret が重複しない
struct CounterRng(u64);

impl RngGenerator for CounterRng {
    fn fill(&mut self, dest: &mut [u8]) {
        self.0 += 1;
        dest.fill(0x5a);
        let n = self.0.to_le_bytes();
        let len = dest.len().min(n.len());
        dest[..len].copy_from_slice(&n[..len]);
    }
}

/// デバイス役: user = 1, transport = 3
struct Device {
    bunker: Bunker,
    rng: CounterRng,
}

impl Device {
    fn new(relays: &[&str]) -> Self {
        Self::with_limit(relays, SessionLimit::DEFAULT)
    }

    /// 上限を指定して作る（上限まわりのテストを小さい値で書くため）
    fn with_limit(relays: &[&str], limit: SessionLimit) -> Self {
        let signer = Signer::new(sk(1), sk(3), &[7; 32]);
        let relays = relays.iter().map(|r| r.to_string()).collect();
        Self {
            bunker: Bunker::new(signer, relays, limit),
            rng: CounterRng(0),
        }
    }

    fn user(&self) -> PublicKey {
        self.bunker.signer.user_pubkey()
    }

    fn transport(&self) -> PublicKey {
        self.bunker.signer.transport_pubkey()
    }

    fn issue(&mut self, now: Timestamp) -> String {
        self.bunker.issue_secret(&mut self.rng, now).to_string()
    }

    fn handle(&mut self, event: &Event, now: Timestamp) -> Result<Event, Error> {
        self.bunker.handle(event, now, &mut self.rng)
    }

    /// 保存に成功したことにしてフラグを下ろす。フラグが立っていたら true
    fn take_changed(&mut self) -> bool {
        self.bunker.save_sessions_with(|_| Ok::<_, ()>(())).unwrap()
    }

    /// 今のセッションを、比べられる形で写す
    fn snapshot(&self) -> Vec<(PublicKey, Vec<Permission>)> {
        self.bunker
            .sessions()
            .map(|(pk, p)| (pk, p.to_vec()))
            .collect()
    }

    /// op の前後でセッションが変わったかと、フラグが一致すること
    /// 変わったのに立っていない → 立て忘れ
    /// 変わっていないのに立っている → 余計な書き込み
    fn check_flag<T>(&mut self, op: impl FnOnce(&mut Self) -> T) -> T {
        self.take_changed(); // 前の操作の分を下ろしておく
        let before = self.snapshot();
        let r = op(self);
        let changed = self.snapshot() != before;
        assert_eq!(
            self.take_changed(),
            changed,
            "フラグとセッションの変化が合わない"
        );
        r
    }

    /// リクエストを送り、復号した返信を返す
    /// 返信があることと、返信の id がリクエストと一致することも確かめる
    fn call(&mut self, c: &mut Client, method: &str, params: &[&str], now: Timestamp) -> Value {
        let (req, id) = c.request(method, params, now);
        let res = self.handle(&req, now).expect("返信があるはず");
        let v = c.open(&res);
        assert_eq!(v["id"], id.as_str());
        v
    }

    /// 要求が権限で弾かれずに通るか（unauthorized にならないか）
    fn allowed(&mut self, c: &mut Client, method: &str, params: &[&str], now: Timestamp) -> bool {
        error_of(&self.call(c, method, params, now)) != Some("unauthorized")
    }

    /// secret を発行し、それを使って connect したクライアントを返す
    fn connected(&mut self, n: u8, perms: &str, now: Timestamp) -> Client {
        let secret = self.issue(now);
        let t = self.transport().to_hex();
        let mut c = Client::new(n, self.transport());
        let r = self.call(&mut c, "connect", &[&t, &secret, perms], now);
        assert_eq!(r["result"], "ack");
        c
    }
}

/// クライアント役（NIP-46 のアプリ）
struct Client {
    secp: Secp256k1<All>,
    keys: Keys,
    /// 宛先（デバイスの通信用の鍵）
    remote: PublicKey,
    conv: ConversationKey,
    /// リクエストの id に使う
    next_id: u64,
    /// ノンスに使う
    next_nonce: u64,
}

impl Client {
    fn new(n: u8, remote: PublicKey) -> Self {
        let secp = Secp256k1::new();
        let keys = Keys::new_with_ctx(&secp, sk(n));
        let conv = ConversationKey::derive(&sk(n), &remote).unwrap();
        Self {
            secp,
            keys,
            remote,
            conv,
            next_id: 0,
            next_nonce: 0,
        }
    }

    fn pubkey(&self) -> PublicKey {
        self.keys.public_key()
    }

    /// 平文を会話鍵で暗号化する（ノンスは毎回変える）
    fn encrypt(&mut self, plain: &str) -> String {
        self.next_nonce += 1;
        let mut nonce = [0u8; 32];
        nonce[..8].copy_from_slice(&self.next_nonce.to_le_bytes());
        let bytes = v2::encrypt_to_bytes_with_nonce(&self.conv, plain.as_bytes(), nonce).unwrap();
        STANDARD.encode(bytes)
    }

    /// 任意の kind・タグ・content で署名済みのイベントを作る
    fn event(&self, kind: Kind, tags: Vec<Tag>, content: String, created_at: Timestamp) -> Event {
        let unsigned = UnsignedEvent::new(self.pubkey(), created_at, kind, tags, content);
        let id = unsigned.compute_id();
        let sig = self
            .keys
            .sign_schnorr_with_aux_rand(&self.secp, id.as_bytes(), &[0; 32]);
        unsigned.add_signature_with_ctx(&self.secp, sig).unwrap()
    }

    /// content をデバイス宛ての kind:24133 にする
    fn wrap(&self, content: String, created_at: Timestamp) -> Event {
        let tags = vec![Tag::public_key(self.remote)];
        self.event(Kind::NostrConnect, tags, content, created_at)
    }

    /// NIP-46 のリクエストを作る。リクエストの id も返す
    fn request(&mut self, method: &str, params: &[&str], created_at: Timestamp) -> (Event, String) {
        self.next_id += 1;
        let id = format!("req-{}", self.next_id);
        let json = json!({ "id": id, "method": method, "params": params }).to_string();
        let content = self.encrypt(&json);
        (self.wrap(content, created_at), id)
    }

    /// 返信の content を会話鍵で復号し、JSON として読む
    fn open(&self, res: &Event) -> Value {
        let bytes = STANDARD.decode(&res.content).unwrap();
        let plain = v2::decrypt_to_bytes(&self.conv, &bytes).unwrap();
        serde_json::from_slice(&plain).unwrap()
    }
}

// ---- 宛先・時刻・重複（返信せずに捨てるもの） ----

/// 未接続のクライアントからの要求は、ペアリング中でなければ NotForUs で捨てること
/// 署名の検証や ECDH より先に判定するので、署名が壊れていても NotForUs になる
#[test]
fn drops_unknown_client_when_not_pairing() {
    let mut d = Device::new(&[]);
    let mut c = Client::new(10, d.transport());
    let (req, _) = c.request("ping", &[], ts(0));
    assert!(matches!(d.handle(&req, ts(0)), Err(Error::NotForUs)));

    let mut broken = req.clone();
    broken.content.push('A');
    assert!(matches!(d.handle(&broken, ts(0)), Err(Error::NotForUs)));
}

/// created_at と now のずれは前後 MAX_CLOCK_SKEW_SECS 秒まで受け付け、
/// 1 秒でも超えたら InvalidCreatedAt で捨てること（過去側・未来側の境界値）
#[test]
fn created_at_skew_boundary() {
    let mut d = Device::new(&[]);
    let mut c = d.connected(10, "", ts(100));
    let skew = MAX_CLOCK_SKEW_SECS;

    // ちょうど許容幅なら通る
    let (req, _) = c.request("ping", &[], ts(100));
    assert!(d.handle(&req, ts(100 + skew)).is_ok());
    let (req, _) = c.request("ping", &[], ts(100 + skew));
    assert!(d.handle(&req, ts(100)).is_ok());

    // 1 秒でも超えたら捨てる
    let (req, _) = c.request("ping", &[], ts(100));
    assert!(matches!(
        d.handle(&req, ts(100 + skew + 1)),
        Err(Error::InvalidCreatedAt)
    ));
    let (req, _) = c.request("ping", &[], ts(100 + skew + 1));
    assert!(matches!(
        d.handle(&req, ts(100)),
        Err(Error::InvalidCreatedAt)
    ));
}

/// created_at の判定は署名の検証より先に行うこと（古いイベントに検証のコストをかけない）
/// 署名が壊れていても InvalidCreatedAt になる
#[test]
fn stale_event_is_rejected_before_verify() {
    let mut d = Device::new(&[]);
    let mut c = d.connected(10, "", ts(0));
    let (mut req, _) = c.request("ping", &[], ts(0));
    req.content.push('A');
    assert!(matches!(
        d.handle(&req, ts(MAX_CLOCK_SKEW_SECS + 1)),
        Err(Error::InvalidCreatedAt)
    ));
}

/// id はそのままで中身を改ざんしたイベントは署名の検証で弾き、Seen に登録しないこと
/// 登録してしまうと、後から届く本物が重複扱いで捨てられてしまう
#[test]
fn forged_copy_does_not_poison_seen() {
    let mut d = Device::new(&[]);
    let mut c = d.connected(10, "", ts(0));
    let (req, _) = c.request("ping", &[], ts(1));

    let mut forged = req.clone();
    forged.content.push('A');
    assert!(matches!(d.handle(&forged, ts(1)), Err(Error::Nostr(_))));

    // 本物は重複扱いされずに通る
    assert!(d.handle(&req, ts(1)).is_ok());
}

/// Seen は直近 32 件（seen.rs の MAX_SEEN）を覚えていて、それより古いものは忘れること
/// 忘れた後の再送は created_at の判定で弾く前提
#[test]
fn seen_remembers_latest_32() {
    let mut d = Device::new(&[]);
    let mut c = d.connected(10, "", ts(0));
    let (first, _) = c.request("ping", &[], ts(1));
    assert!(d.handle(&first, ts(1)).is_ok());

    // first を含めて 32 件までは覚えている
    for _ in 0..31 {
        let (req, _) = c.request("ping", &[], ts(1));
        assert!(d.handle(&req, ts(1)).is_ok());
    }
    assert!(matches!(d.handle(&first, ts(1)), Err(Error::Duplicate)));

    // 33 件目で first が押し出され、もう一度処理される
    let (req, _) = c.request("ping", &[], ts(1));
    assert!(d.handle(&req, ts(1)).is_ok());
    assert!(d.handle(&first, ts(1)).is_ok());
}

// ---- 読めないリクエスト（返信せずに捨てるもの） ----

/// 復号できない content やリクエストとして読めない平文は、返信せずにエラーを返すこと
/// （リクエストの id が分からないので返信を作れない）
#[test]
fn unreadable_requests_get_no_response() {
    let mut d = Device::new(&[]);
    let mut c = d.connected(10, "", ts(0));
    let mut other = Client::new(11, d.transport());

    // 別のクライアントの会話鍵で暗号化されていて、復号できない
    let ev = c.wrap(other.encrypt(PING), ts(1));
    assert!(matches!(d.handle(&ev, ts(1)), Err(Error::Nostr(_))));

    // JSON として読めない
    let content = c.encrypt("not json");
    let ev = c.wrap(content, ts(1));
    assert!(matches!(d.handle(&ev, ts(1)), Err(Error::Json(_))));
}

// ---- connect とペアリング ----

/// secret は一度しか使えないこと
/// 使用済みになるとペアリングが閉じるので、同じ secret を使う 2 人目は返信なしで捨てられる
#[test]
fn secret_is_single_use() {
    let mut d = Device::new(&[]);
    let secret = d.issue(ts(0));
    let t = d.transport().to_hex();

    let mut a = Client::new(10, d.transport());
    assert_eq!(
        d.call(&mut a, "connect", &[&t, &secret], ts(1))["result"],
        "ack"
    );

    let mut b = Client::new(11, d.transport());
    let (req, _) = b.request("connect", &[&t, &secret], ts(2));
    assert!(matches!(d.handle(&req, ts(2)), Err(Error::NotForUs)));
    assert!(!d.bunker.session_vec.contains(&b.pubkey()));
}

/// 間違った secret・secret なし・空文字の secret では unauthorized を返し、secret を消費しないこと
/// その後、正しい secret なら接続できる
#[test]
fn wrong_secret_is_unauthorized_and_not_consumed() {
    let mut d = Device::new(&[]);
    let secret = d.issue(ts(0));
    let t = d.transport().to_hex();
    let mut c = Client::new(10, d.transport());

    let cases = [
        vec![t.as_str(), "wrong"],
        vec![t.as_str()],
        vec![t.as_str(), ""],
    ];
    for params in cases {
        let r = d.call(&mut c, "connect", &params, ts(1));
        assert_eq!(error_of(&r), Some("unauthorized"), "{params:?}");
    }

    assert_eq!(
        d.call(&mut c, "connect", &[&t, &secret], ts(1))["result"],
        "ack"
    );
}

/// connect の第 1 引数が通信用の鍵でなければ invalid params を返し、secret を消費しないこと
/// ユーザーの鍵を指定してしまう取り違えを想定
#[test]
fn connect_rejects_non_transport_signer_pubkey() {
    let mut d = Device::new(&[]);
    let secret = d.issue(ts(0));
    let mut c = Client::new(10, d.transport());

    let user = d.user().to_hex();
    let r = d.call(&mut c, "connect", &[&user, &secret], ts(1));
    assert_eq!(error_of(&r), Some("invalid params"));

    let t = d.transport().to_hex();
    assert_eq!(
        d.call(&mut c, "connect", &[&t, &secret], ts(1))["result"],
        "ack"
    );
}

/// 接続済みのクライアントがもう一度 connect すると、secret なしでも ack を返すこと
/// ただし権限は最初の connect のまま変わらない（再 connect で権限を広げられない）
#[test]
fn reconnect_keeps_original_permissions() {
    let mut d = Device::new(&[]);
    let mut c = d.connected(10, "nip44_encrypt", ts(0));
    let t = d.transport().to_hex();

    // ペアリングは閉じているが、セッションがあるので通る
    // 権限の空文字は「全部許可」の意味だが、反映されない
    let r = d.call(&mut c, "connect", &[&t, "", ""], ts(1));
    assert_eq!(r["result"], "ack");
    assert!(!d.allowed(&mut c, "sign_event", &[NOTE], ts(2)));
}

/// secret の有効期限は発行から 600 秒（pairing.rs の PAIRING_WINDOW_SECS）であること（境界値）
/// 599 秒後までは connect でき、bunker URI も返る
/// 600 秒後にはペアリングが閉じているので、URI は None で、connect は返信なしで捨てられる
#[test]
fn secret_expires_after_600_secs() {
    // 599 秒後
    let mut d = Device::new(&[]);
    let secret = d.issue(ts(0));
    let t = d.transport().to_hex();
    assert!(d.bunker.bunker_uri(ts(599)).is_some());
    let mut c = Client::new(10, d.transport());
    assert_eq!(
        d.call(&mut c, "connect", &[&t, &secret], ts(599))["result"],
        "ack"
    );

    // 600 秒後
    let mut d = Device::new(&[]);
    let secret = d.issue(ts(0));
    assert!(d.bunker.bunker_uri(ts(600)).is_none());
    let mut c = Client::new(10, d.transport());
    let (req, _) = c.request("connect", &[&t, &secret], ts(600));
    assert!(matches!(d.handle(&req, ts(600)), Err(Error::NotForUs)));
}

/// cancel_secret でペアリングを閉じると、URI は None になり、その secret では接続できないこと
#[test]
fn cancel_secret_closes_pairing() {
    let mut d = Device::new(&[]);
    let secret = d.issue(ts(0));
    d.bunker.cancel_secret();
    assert!(d.bunker.bunker_uri(ts(1)).is_none());

    let t = d.transport().to_hex();
    let mut c = Client::new(10, d.transport());
    let (req, _) = c.request("connect", &[&t, &secret], ts(1));
    assert!(matches!(d.handle(&req, ts(1)), Err(Error::NotForUs)));
}

/// secret を発行し直すと古い secret は使えなくなり、新しい secret だけが通ること
#[test]
fn reissue_invalidates_old_secret() {
    let mut d = Device::new(&[]);
    let old = d.issue(ts(0));
    let new = d.issue(ts(0));
    assert_ne!(old, new);

    let t = d.transport().to_hex();
    let mut c = Client::new(10, d.transport());
    let r = d.call(&mut c, "connect", &[&t, &old], ts(1));
    assert_eq!(error_of(&r), Some("unauthorized"));
    assert_eq!(
        d.call(&mut c, "connect", &[&t, &new], ts(1))["result"],
        "ack"
    );
}

/// 接続済みのクライアントは、secret の取り消し・再発行・期限切れの後も使い続けられること
#[test]
fn session_survives_pairing_changes() {
    let mut d = Device::new(&[]);
    let mut c = d.connected(10, "", ts(0));
    d.bunker.cancel_secret();
    d.issue(ts(1000));

    // 再発行した secret も期限切れになった後
    assert_eq!(d.call(&mut c, "ping", &[], ts(2000))["result"], "pong");
}

/// セッションが上限に達していたら、正しい secret でも too many sessions で断ること
/// 接続済みのクライアントの再 connect は、満杯でも ack
/// secret は使い切らないので、枠を空ければ同じ secret で接続できる
#[test]
fn connect_rejects_when_sessions_full() {
    let limit = SessionLimit {
        max_sessions: 1,
        max_permissions: 32,
    };
    let mut d = Device::with_limit(&[], limit);
    let mut first = d.connected(10, "", ts(0));

    let secret = d.issue(ts(0));
    let t = d.transport().to_hex();
    let mut c = Client::new(11, d.transport());
    let r = d.call(&mut c, "connect", &[&t, &secret, ""], ts(0));
    assert_eq!(error_of(&r), Some("too many sessions"));

    let r = d.call(&mut first, "connect", &[&t, "", ""], ts(0));
    assert_eq!(r["result"], "ack");

    d.call(&mut first, "logout", &[], ts(0));
    let r = d.call(&mut c, "connect", &[&t, &secret, ""], ts(0));
    assert_eq!(r["result"], "ack");
}

// ---- 権限とセッション ----

/// 権限の引数がない・空文字なら、sign_event・nip44_encrypt・nip44_decrypt をすべて許可すること
/// （secret を知っていることをユーザーの承認とみなす）
#[test]
fn missing_permissions_grant_all() {
    let mut d = Device::new(&[]);
    let peer = peer_pubkey().to_hex();
    let payload = payload_from_peer(&d.user(), "hi");

    // 権限の引数なし
    let secret = d.issue(ts(0));
    let t = d.transport().to_hex();
    let mut a = Client::new(10, d.transport());
    assert_eq!(
        d.call(&mut a, "connect", &[&t, &secret], ts(0))["result"],
        "ack"
    );

    // 権限が空文字
    let mut b = d.connected(11, "", ts(0));

    for c in [&mut a, &mut b] {
        assert!(d.allowed(c, "sign_event", &[NOTE], ts(1)));
        assert!(d.allowed(c, "nip44_encrypt", &[&peer, "hi"], ts(1)));
        assert!(d.allowed(c, "nip44_decrypt", &[&peer, &payload], ts(1)));
    }
}

/// sign_event:<kind> を指定すると、その kind の署名だけを許可すること
/// 他の kind の署名や、指定していない nip44 は unauthorized
#[test]
fn kind_limited_sign_event() {
    let mut d = Device::new(&[]);
    let mut c = d.connected(10, "sign_event:1", ts(0));
    let peer = peer_pubkey().to_hex();

    assert!(d.allowed(&mut c, "sign_event", &[NOTE], ts(1)));
    assert!(!d.allowed(&mut c, "sign_event", &[REACTION], ts(1)));
    assert!(!d.allowed(&mut c, "nip44_encrypt", &[&peer, "hi"], ts(1)));
}

/// 権限はカンマ区切りで複数指定でき、指定したものだけを許可すること
/// nip44_encrypt と nip44_decrypt も別々に扱う
#[test]
fn comma_separated_permissions() {
    let mut d = Device::new(&[]);
    let mut c = d.connected(10, "sign_event:7,nip44_decrypt", ts(0));
    let peer = peer_pubkey().to_hex();
    let payload = payload_from_peer(&d.user(), "hi");

    assert!(d.allowed(&mut c, "sign_event", &[REACTION], ts(1)));
    assert!(!d.allowed(&mut c, "sign_event", &[NOTE], ts(1)));
    assert!(d.allowed(&mut c, "nip44_decrypt", &[&peer, &payload], ts(1)));
    assert!(!d.allowed(&mut c, "nip44_encrypt", &[&peer, "hi"], ts(1)));
}

/// 知らない権限しか指定されていなければ、権限なしのセッションになること
/// sign_event・nip44 は unauthorized で、権限の要らない ping・get_public_key は通る
#[test]
fn unknown_permissions_grant_nothing() {
    let mut d = Device::new(&[]);
    let perms = "nip04_encrypt,foo,sign_event:abc";
    let mut c = d.connected(10, perms, ts(0));
    let peer = peer_pubkey().to_hex();
    let payload = payload_from_peer(&d.user(), "hi");

    assert!(!d.allowed(&mut c, "sign_event", &[NOTE], ts(1)));
    assert!(!d.allowed(&mut c, "nip44_encrypt", &[&peer, "hi"], ts(1)));
    assert!(!d.allowed(&mut c, "nip44_decrypt", &[&peer, &payload], ts(1)));
    assert_eq!(d.call(&mut c, "ping", &[], ts(1))["result"], "pong");
    assert!(d.allowed(&mut c, "get_public_key", &[], ts(1)));
}

/// 権限は重複を除いて max_permissions 個まで受け付け、超えたら invalid params で断ること
/// パースの段階で断るので secret は残り、権限を減らせば同じ secret で接続できる
#[test]
fn permissions_limit_counts_unique() {
    let limit = SessionLimit {
        max_sessions: 16,
        max_permissions: 3,
    };
    let mut d = Device::with_limit(&[], limit);

    // 重複を除けば 3 個なので通り、保存されるのも 3 個
    let a = d.connected(
        10,
        "sign_event:1,sign_event:1,nip44_encrypt,nip44_decrypt",
        ts(0),
    );
    let (_, perms) = d
        .bunker
        .sessions()
        .find(|(pk, _)| *pk == a.pubkey())
        .unwrap();
    assert_eq!(perms.len(), 3);

    let secret = d.issue(ts(0));
    let t = d.transport().to_hex();
    let mut c = Client::new(11, d.transport());
    let perms = "sign_event:1,sign_event:7,nip44_encrypt,nip44_decrypt";
    let r = d.call(&mut c, "connect", &[&t, &secret, perms], ts(0));
    assert_eq!(error_of(&r), Some("invalid params"));

    let r = d.call(&mut c, "connect", &[&t, &secret, "nip44_encrypt"], ts(0));
    assert_eq!(r["result"], "ack");
}

/// 未接続のクライアントは、ペアリング中でも connect 以外は unauthorized になること（ping も含む）
#[test]
fn unconnected_client_is_unauthorized() {
    let mut d = Device::new(&[]);
    d.issue(ts(0));
    let mut c = Client::new(10, d.transport());

    let cases = [
        ("ping", vec![]),
        ("get_public_key", vec![]),
        ("sign_event", vec![NOTE]),
    ];
    for (method, params) in cases {
        let r = d.call(&mut c, method, &params, ts(1));
        assert_eq!(error_of(&r), Some("unauthorized"), "{method}");
    }
}

/// logout するとセッションが消え、ack を返すこと
/// その後の要求は、ペアリング中でなければ返信なしで捨てられる
#[test]
fn logout_removes_session() {
    let mut d = Device::new(&[]);
    let mut c = d.connected(10, "", ts(0));

    assert_eq!(d.call(&mut c, "logout", &[], ts(1))["result"], "ack");
    assert!(!d.bunker.session_vec.contains(&c.pubkey()));

    let (req, _) = c.request("ping", &[], ts(2));
    assert!(matches!(d.handle(&req, ts(2)), Err(Error::NotForUs)));
}

/// クライアントごとにセッションが分かれていること
/// B の権限は B のもので、A の logout は B に影響しない
#[test]
fn sessions_are_isolated() {
    let mut d = Device::new(&[]);
    let mut a = d.connected(10, "", ts(0));
    let mut b = d.connected(11, "nip44_encrypt", ts(0));

    // A は全部許可だが、B は sign_event を許可されていない
    assert!(d.allowed(&mut a, "sign_event", &[NOTE], ts(1)));
    assert!(!d.allowed(&mut b, "sign_event", &[NOTE], ts(1)));

    assert_eq!(d.call(&mut a, "logout", &[], ts(2))["result"], "ack");
    assert_eq!(d.call(&mut b, "ping", &[], ts(3))["result"], "pong");
}

/// revoke_all で全クライアントのセッションが消え、開いていたペアリングも閉じること
/// その後の要求は返信なしで捨てられる
#[test]
fn revoke_all_removes_every_session_and_closes_pairing() {
    let mut d = Device::new(&[]);
    let mut a = d.connected(10, "", ts(0));
    let mut b = d.connected(11, "", ts(0));
    d.issue(ts(1));

    d.bunker.revoke_all();

    assert!(!d.bunker.session_vec.contains(&a.pubkey()));
    assert!(!d.bunker.session_vec.contains(&b.pubkey()));
    assert!(d.bunker.bunker_uri(ts(2)).is_none());
    for c in [&mut a, &mut b] {
        let (req, _) = c.request("ping", &[], ts(2));
        assert!(matches!(d.handle(&req, ts(2)), Err(Error::NotForUs)));
    }
}

/// revoke_all の後でも、新しい secret で接続し直せること
#[test]
fn can_pair_again_after_revoke_all() {
    let mut d = Device::new(&[]);
    d.connected(10, "", ts(0));
    d.bunker.revoke_all();

    let mut c = d.connected(10, "", ts(1));
    assert_eq!(d.call(&mut c, "ping", &[], ts(2))["result"], "pong");
}

/// revoke で指定したクライアントだけが切断されること
/// ほかのクライアントのセッションと、開いているペアリングは残ること
#[test]
fn revoke_removes_only_that_client() {
    let mut d = Device::new(&[]);
    let mut a = d.connected(10, "", ts(0));
    let mut b = d.connected(11, "", ts(0));
    d.issue(ts(1));

    d.bunker.revoke(&a.pubkey());

    assert!(!d.bunker.session_vec.contains(&a.pubkey()));
    assert!(d.bunker.session_vec.contains(&b.pubkey()));
    assert!(d.bunker.bunker_uri(ts(2)).is_some());

    // ペアリング中なので捨てられずに返信は来るが、セッションがないので unauthorized
    assert!(!d.allowed(&mut a, "ping", &[], ts(2)));
    assert_eq!(d.call(&mut b, "ping", &[], ts(2))["result"], "pong");
}

/// 保存したセッションを新しい Bunker に戻せば、ペアリングし直さずに使えること
/// 権限もそのまま戻ること
#[test]
fn restored_session_works_without_pairing() {
    let mut d = Device::new(&[]);
    let mut c = d.connected(10, "nip44_encrypt", ts(0));

    // 再起動を模して、sessions() の中身だけを新しい Bunker に移す
    let saved: Vec<_> = d
        .bunker
        .sessions()
        .map(|(pk, p)| (pk, p.to_vec()))
        .collect();
    let mut d = Device::new(&[]);
    for (client, perms) in saved {
        d.bunker.restore_session(client, perms);
    }

    // ペアリングは閉じたままだが、セッションがあるので通る
    let peer = peer_pubkey().to_hex();
    assert!(d.allowed(&mut c, "nip44_encrypt", &[&peer, "hi"], ts(1)));
    assert!(!d.allowed(&mut c, "sign_event", &[NOTE], ts(2)));
}

/// 接続済みのクライアントは上書きしない（restore で権限を広げられない）
/// 不正な公開鍵は無視する
#[test]
fn restore_session_ignores_existing_and_invalid() {
    let mut d = Device::new(&[]);
    let mut c = d.connected(10, "nip44_encrypt", ts(0));

    d.bunker
        .restore_session(c.pubkey(), vec![Permission::SignEvent(None)]);
    assert!(!d.allowed(&mut c, "sign_event", &[NOTE], ts(1)));

    // x 座標が体の位数以上なので、点にならない
    d.bunker
        .restore_session(PublicKey::from_byte_array([0xFF; 32]), vec![]);
    assert_eq!(d.bunker.sessions().count(), 1);
}

/// restore_session も上限を超える分は戻さないこと（上限を下げたファームウェアに更新したとき）
/// 権限はちょうど max_permissions 個なら戻す
#[test]
fn restore_session_respects_limit() {
    let limit = SessionLimit {
        max_sessions: 1,
        max_permissions: 3,
    };
    let mut d = Device::with_limit(&[], limit);
    let a = Client::new(10, d.transport()).pubkey();
    let b = Client::new(11, d.transport()).pubkey();

    // 権限が多すぎるセッションは戻さない
    let too_many = vec![
        Permission::SignEvent(None),
        Permission::SignEvent(Some(1)),
        Permission::Nip44Encrypt,
        Permission::Nip44Decrypt,
    ];
    d.bunker.restore_session(a, too_many);
    assert_eq!(d.bunker.sessions().count(), 0);

    // ちょうど上限なら戻す
    let just = vec![
        Permission::SignEvent(None),
        Permission::Nip44Encrypt,
        Permission::Nip44Decrypt,
    ];
    d.bunker.restore_session(a, just);

    // 満杯なら 2 件目は戻さない
    d.bunker
        .restore_session(b, vec![Permission::SignEvent(None)]);
    let clients: Vec<_> = d.bunker.sessions().map(|(pk, _)| pk).collect();
    assert_eq!(clients, vec![a]);
}

/// どの操作でも、フラグはセッションの変化と一致すること
/// セッションに触れる処理を足したら、ここに足すこと
#[test]
fn flag_matches_session_changes() {
    let mut d = Device::new(&[]);
    assert!(!d.take_changed());
    let t = d.transport().to_hex();

    let mut a = d.check_flag(|d| d.connected(10, "", ts(0)));
    let mut b = d.check_flag(|d| d.connected(11, "nip44_encrypt", ts(0)));
    d.check_flag(|d| d.call(&mut a, "connect", &[&t, "", ""], ts(1))); // 再 connect
    d.check_flag(|d| d.call(&mut a, "ping", &[], ts(2)));
    d.check_flag(|d| d.call(&mut b, "sign_event", &[NOTE], ts(2))); // 権限なし
    d.check_flag(|d| d.bunker.restore_session(a.pubkey(), vec![])); // すでにある
    d.check_flag(|d| d.call(&mut b, "logout", &[], ts(3)));
    let c = d.check_flag(|d| d.connected(12, "", ts(3)));
    d.check_flag(|d| d.bunker.revoke(&c.pubkey()));
    d.check_flag(|d| d.bunker.revoke(&c.pubkey())); // 既に接続が切れている場合
    d.check_flag(|d| d.bunker.revoke_all());
    d.check_flag(|d| d.bunker.revoke_all()); // 既に空の状態
}

/// セッションが 0 件でも、revoke_all でペアリングは閉じること
#[test]
fn revoke_all_closes_pairing_without_sessions() {
    let mut d = Device::new(&[]);
    d.issue(ts(0));
    d.bunker.revoke_all();
    assert!(d.bunker.bunker_uri(ts(1)).is_none());
}

/// restore はセッションが増えても、フラグを立てないこと
/// restore_sessionは起動時にFlashのデータを読み込む処理である
/// Flash から読んだものを戻すだけなので、書き戻す必要はない
#[test]
fn restore_does_not_raise_flag() {
    let mut d = Device::new(&[]);
    let c = Client::new(10, d.transport()).pubkey();

    d.bunker
        .restore_session(c, vec![Permission::SignEvent(None)]);
    assert_eq!(d.bunker.sessions().count(), 1);
    assert!(!d.take_changed());
}

/// save が失敗したらフラグを下ろさず、次に呼んだときにもう一度 save を呼ぶこと
/// save には今のセッションが渡ること。フラグが下りていたら save を呼ばないこと
#[test]
fn failed_save_keeps_flag() {
    let mut d = Device::new(&[]);
    d.connected(10, "", ts(0));

    assert_eq!(d.bunker.save_sessions_with(|_| Err(())), Err(()));

    let mut saved = None;
    let r = d.bunker.save_sessions_with(|b| {
        saved = Some(b.sessions().count());
        Ok::<_, ()>(())
    });
    assert_eq!(r, Ok(true));
    assert_eq!(saved, Some(1));

    let mut called = false;
    let r = d.bunker.save_sessions_with(|_| {
        called = true;
        Ok::<_, ()>(())
    });
    assert_eq!(r, Ok(false));
    assert!(!called);
}

// ---- 各メソッドの結果 ----

/// sign_event はユーザーの鍵で署名し、テンプレートの kind・content・tags・created_at を保つこと
/// 通信用の鍵では署名しない
#[test]
fn sign_event_signs_with_user_key() {
    let mut d = Device::new(&[]);
    let mut c = d.connected(10, "", ts(0));
    let tpl = json!({
        "kind": 1,
        "content": "hello",
        "tags": [["t", "nostr"]],
        "created_at": T0 + 5,
    })
    .to_string();

    let r = d.call(&mut c, "sign_event", &[&tpl], ts(1));
    assert!(r.get("error").is_none());
    let ev = signed_event(&r);

    assert_eq!(ev.pubkey, d.user());
    assert_ne!(ev.pubkey, d.transport());
    assert_eq!(ev.kind, Kind::TextNote);
    assert_eq!(ev.content, "hello");
    assert_eq!(
        serde_json::to_value(&ev.tags).unwrap(),
        json!([["t", "nostr"]])
    );
    assert_eq!(ev.created_at, ts(5));
}

/// テンプレートに他人の pubkey が入っていても無視し、ユーザーの鍵で署名すること
#[test]
fn sign_event_ignores_pubkey_in_template() {
    let mut d = Device::new(&[]);
    let mut c = d.connected(10, "", ts(0));
    let tpl = json!({
        "kind": 1,
        "content": "x",
        "tags": [],
        "pubkey": peer_pubkey().to_hex(),
    })
    .to_string();

    let r = d.call(&mut c, "sign_event", &[&tpl], ts(1));
    assert_eq!(signed_event(&r).pubkey, d.user());
}

/// nip44_encrypt の結果を、相手が標準の nip44::decrypt で復号できること
#[test]
fn nip44_encrypt_uses_user_key() {
    let mut d = Device::new(&[]);
    let mut c = d.connected(10, "", ts(0));
    let peer = peer_pubkey().to_hex();

    let r = d.call(&mut c, "nip44_encrypt", &[&peer, "secret message"], ts(1));
    let payload = r["result"].as_str().unwrap();
    assert_eq!(
        nip44::decrypt(&sk(PEER), &d.user(), payload).unwrap(),
        "secret message"
    );
}

/// 相手がユーザー宛てに標準の nip44 で暗号化したものを、nip44_decrypt で復号できること
#[test]
fn nip44_decrypt_uses_user_key() {
    let mut d = Device::new(&[]);
    let mut c = d.connected(10, "", ts(0));
    let peer = peer_pubkey().to_hex();
    let payload = payload_from_peer(&d.user(), "secret message");

    let r = d.call(&mut c, "nip44_decrypt", &[&peer, &payload], ts(1));
    assert_eq!(r["result"], "secret message");
}

// ---- 返信イベント ----

/// 返信イベントの宛先と時刻が正しいこと
/// p タグが要求元のクライアントひとつだけで、created_at はリクエストの時刻ではなく now
#[test]
fn response_event_format() {
    let mut d = Device::new(&[]);
    let mut c = d.connected(10, "", ts(0));
    let (req, _) = c.request("ping", &[], ts(5));
    let res = d.handle(&req, ts(7)).unwrap();

    assert_eq!(res.tags.public_keys().collect::<Vec<_>>(), vec![c.pubkey()]);
    assert_eq!(res.created_at, ts(7));
}

/// 返信の content はクライアントとの会話鍵で復号でき、リクエストと同じ id を持つこと
/// 成功時は id と result だけ、エラー時は result が空文字で error にメッセージが入る
#[test]
fn response_content() {
    let mut d = Device::new(&[]);
    let mut c = d.connected(10, "", ts(0));

    let (req, id) = c.request("ping", &[], ts(1));
    let v = c.open(&d.handle(&req, ts(1)).unwrap());
    assert_eq!(v, json!({ "id": id, "result": "pong" }));

    let (req, id) = c.request("foo", &[], ts(1));
    let v = c.open(&d.handle(&req, ts(1)).unwrap());
    assert_eq!(
        v,
        json!({ "id": id, "result": "", "error": "unsupported method" })
    );
}

// ---- bunker URI ----

/// bunker URI が bunker://<通信用の鍵>?relay=...&secret=... の形式であること
/// relay は URL のまま入れず、パーセントエンコードする
#[test]
fn bunker_uri_format() {
    let mut d = Device::new(&["wss://relay.example.com", "wss://r.example.com/a?b=c"]);
    let secret = d.issue(ts(0));
    let expected = format!(
        "bunker://{}?relay=wss%3A%2F%2Frelay.example.com&relay=wss%3A%2F%2Fr.example.com%2Fa%3Fb%3Dc&secret={secret}",
        d.transport().to_hex()
    );
    assert_eq!(d.bunker.bunker_uri(ts(1)).unwrap(), expected);
}

/// リレーがなければ bunker://<通信用の鍵>?secret=... になること
/// secret は 32 桁の小文字の 16 進数であること
#[test]
fn bunker_uri_without_relays() {
    let mut d = Device::new(&[]);
    let secret = d.issue(ts(0));
    assert_eq!(secret.len(), 32);
    assert!(secret.chars().all(|ch| matches!(ch, '0'..='9' | 'a'..='f')));

    let expected = format!("bunker://{}?secret={secret}", d.transport().to_hex());
    assert_eq!(d.bunker.bunker_uri(ts(1)).unwrap(), expected);
}
