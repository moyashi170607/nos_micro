use alloc::string::String;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use nostr::{
    event::{Event, Kind, Tag, UnsignedEvent},
    key::{Keys, PublicKey, SecretKey},
    nips::nip44::{
        self, Nonce,
        v2::{self, ConversationKey},
    },
    types::Timestamp,
};
use rand_core::CryptoRngCore;
use secp256k1::{All, Secp256k1};

use crate::{byte32, error::Error};

const MAX_NIP44_PAYLOAD_LEN: usize = 64 * 1024;

/// 署名器
pub struct Signer {
    secp: Secp256k1<All>,
    /// ユーザーの鍵
    /// イベントの署名とユーザーとしてのNIP-44に使う
    user_keys: Keys,
    /// 通信用の鍵
    /// NIP-46の通信にのみ使う
    transport_keys: Keys,
}

impl Signer {
    pub fn new(user_secret: SecretKey, transport_secret: SecretKey, seed: &[u8; 32]) -> Self {
        let mut secp = Secp256k1::new();
        secp.seeded_randomize(seed);

        let user_keys = Keys::new_with_ctx(&secp, user_secret);

        let transport_keys = Keys::new_with_ctx(&secp, transport_secret);

        Self {
            secp,
            user_keys,
            transport_keys,
        }
    }

    pub fn user_pubkey(&self) -> PublicKey {
        self.user_keys.public_key()
    }

    pub fn transport_pubkey(&self) -> PublicKey {
        self.transport_keys.public_key()
    }

    pub fn verify(&self, event: &Event) -> Result<(), Error> {
        Ok(event.verify_with_ctx(&self.secp)?)
    }

    fn sign_with(
        &self,
        keys: &Keys,
        unsigned: UnsignedEvent,
        aux: &[u8; 32],
    ) -> Result<Event, Error> {
        if unsigned.pubkey != keys.public_key() {
            return Err(Error::InvalidParams);
        }

        let id = unsigned.id.unwrap_or_else(|| unsigned.compute_id());
        let sig = keys.sign_schnorr_with_aux_rand(&self.secp, id.as_bytes(), aux);

        // 署名の検証
        Ok(unsigned.add_signature_with_ctx(&self.secp, sig)?)
    }

    // ---- ユーザーの鍵 ----

    /// クライアントから頼まれたイベントにユーザーの鍵で署名する
    pub fn sign(&self, unsigned: UnsignedEvent, aux: &[u8; 32]) -> Result<Event, Error> {
        self.sign_with(&self.user_keys, unsigned, aux)
    }

    pub fn nip44_decrypt(&self, peer: &PublicKey, payload: &str) -> Result<String, Error> {
        if payload.len() > MAX_NIP44_PAYLOAD_LEN {
            return Err(Error::PayloadTooLarge);
        }

        Ok(nip44::decrypt(self.user_keys.secret_key(), peer, payload)?)
    }

    /// `nonce` は毎回TRNGから取得する。再利用してはいけない。
    pub fn nip44_encrypt(
        &self,
        peer: &PublicKey,
        text: &str,
        nonce: [u8; 32],
    ) -> Result<String, Error> {
        Ok(nip44::encrypt_with_nonce(
            self.user_keys.secret_key(),
            peer,
            text,
            Nonce::V2(nonce),
        )?)
    }

    // ---- 通信用の鍵 ----

    /// クライアントとの通信に使う鍵を導出する（重いので Session に保存して使い回す）
    pub fn conversation_key(&self, client: &PublicKey) -> Result<ConversationKey, Error> {
        Ok(ConversationKey::derive(
            self.transport_keys.secret_key(),
            client,
        )?)
    }

    pub fn transport_decrypt(
        &self,
        conv_key: &ConversationKey,
        payload: &str,
    ) -> Result<String, Error> {
        if payload.len() > MAX_NIP44_PAYLOAD_LEN {
            return Err(Error::PayloadTooLarge);
        }

        let bytes = STANDARD.decode(payload).map_err(|_| Error::InvalidParams)?;
        if bytes.first() != Some(&2) {
            return Err(Error::InvalidParams);
        }

        let plain = v2::decrypt_to_bytes(conv_key, &bytes)?;
        String::from_utf8(plain).map_err(|_| Error::InvalidParams)
    }

    /// `nonce` は毎回TRNGから取得する。再利用してはいけない。
    pub fn transport_encrypt(
        &self,
        conv_key: &ConversationKey,
        text: &str,
        nonce: [u8; 32],
    ) -> Result<String, Error> {
        let bytes = v2::encrypt_to_bytes_with_nonce(conv_key, text.as_bytes(), nonce)?;
        Ok(STANDARD.encode(bytes))
    }

    /// NIP-46 の返信イベントを作って署名する
    /// 通信用の鍵は kind:24133 の返信にしか署名しない
    pub fn sign_response(
        &self,
        client: &PublicKey,
        content: String,
        now: Timestamp,
        aux: &[u8; 32],
    ) -> Result<Event, Error> {
        let unsigned = UnsignedEvent::new(
            self.transport_pubkey(),
            now,
            Kind::NostrConnect,
            [Tag::public_key(*client)],
            content,
        );
        self.sign_with(&self.transport_keys, unsigned, aux)
    }
}

/// 秘密鍵に対応する公開鍵
pub fn public_key<R: CryptoRngCore + ?Sized>(secret: SecretKey, rng: &mut R) -> PublicKey {
    let mut secp = Secp256k1::signing_only();
    secp.seeded_randomize(&byte32(rng));
    Keys::new_with_ctx(&secp, secret).public_key()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{string::ToString, vec, vec::Vec};

    /// 秘密鍵 1 の公開鍵
    const G_X: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    /// NIP-44 公式テストベクタ
    /// sec1 = 1, sec2 = 2, nonce = 1, plaintext = "a"
    const VEC_PAYLOAD: &str = "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABee0G5VSK0/9YypIObAtDKfYEAjD35uVkHyB0F4DwrcNaCXlCWZKaArsGrY6M9wnuTMxWfp1RTN9Xga8no+kF5Vsb";

    const SEED: [u8; 32] = [7; 32];
    const AUX: [u8; 32] = [9; 32];

    /// 末尾 1 バイトだけが `n` の秘密鍵
    fn sk(n: u8) -> SecretKey {
        let mut b = [0u8; 32];
        b[31] = n;
        SecretKey::from_slice(&b).unwrap()
    }

    /// 末尾 1 バイトだけが `n` の nonce
    fn nonce(n: u8) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[31] = n;
        b
    }

    /// デバイス役: user = 1, transport = 3
    fn alice() -> Signer {
        Signer::new(sk(1), sk(3), &SEED)
    }

    /// 相手役: user = 2, transport = 4（クライアント役にも使う）
    fn bob() -> Signer {
        Signer::new(sk(2), sk(4), &SEED)
    }

    fn note(pubkey: PublicKey, content: &str) -> UnsignedEvent {
        UnsignedEvent::new(
            pubkey,
            Timestamp::from(1_700_000_000),
            Kind::TextNote,
            [],
            content,
        )
    }

    // ---- new / user_pubkey / transport_pubkey ----

    /// 公開鍵がそれぞれの秘密鍵から正しく導出され、2 つの鍵を取り違えていないこと
    #[test]
    fn pubkeys_are_derived_from_each_secret() {
        let g = PublicKey::from_hex(G_X).unwrap();

        // user に秘密鍵 1 を渡すと user_pubkey が G になる
        let s = Signer::new(sk(1), sk(3), &SEED);
        assert_eq!(s.user_pubkey(), g);
        assert_ne!(s.transport_pubkey(), g);

        // transport に秘密鍵 1 を渡すと transport_pubkey が G になる
        let s = Signer::new(sk(3), sk(1), &SEED);
        assert_eq!(s.transport_pubkey(), g);
        assert_ne!(s.user_pubkey(), g);
    }

    // ---- sign ----

    /// ユーザーの鍵で署名でき、内容が保たれ、検証も通ること（正常系）
    #[test]
    fn sign_produces_valid_event_with_user_key() {
        let s = alice();
        let ev = s.sign(note(s.user_pubkey(), "hello"), &AUX).unwrap();
        assert_eq!(ev.pubkey, s.user_pubkey());
        assert_eq!(ev.kind, Kind::TextNote);
        assert_eq!(ev.content, "hello");
        assert!(s.verify(&ev).is_ok());
    }

    /// pubkey が通信用の鍵のイベントには署名しないこと（ユーザーの鍵と通信用の鍵の分離）
    #[test]
    fn sign_rejects_transport_pubkey() {
        let s = alice();
        let r = s.sign(note(s.transport_pubkey(), "x"), &AUX);
        assert!(matches!(r, Err(Error::InvalidParams)));
    }

    /// pubkey が他人のイベントには署名しないこと
    #[test]
    fn sign_rejects_foreign_pubkey() {
        let s = alice();
        let r = s.sign(note(bob().user_pubkey(), "x"), &AUX);
        assert!(matches!(r, Err(Error::InvalidParams)));
    }

    /// 中身と合わない id を持つイベントには署名しないこと（ブラインド署名攻撃の防止）
    /// sign_with はクライアントが送った id をそのまま使うため、id の検証で弾かれる必要がある
    #[test]
    fn sign_rejects_forged_id() {
        let s = alice();
        let mut u = note(s.user_pubkey(), "real");
        u.id = Some(note(s.user_pubkey(), "fake").compute_id());
        assert!(matches!(s.sign(u, &AUX), Err(Error::Nostr(_))));
    }

    /// aux が署名に使われていること
    /// 同じ aux なら同じ署名、違う aux なら違う署名になり、どちらも有効
    #[test]
    fn sign_uses_aux() {
        let s = alice();
        let e1 = s.sign(note(s.user_pubkey(), "x"), &[1; 32]).unwrap();
        let e2 = s.sign(note(s.user_pubkey(), "x"), &[1; 32]).unwrap();
        let e3 = s.sign(note(s.user_pubkey(), "x"), &[2; 32]).unwrap();
        assert_eq!(e1.sig, e2.sig);
        assert_ne!(e1.sig, e3.sig);
        assert!(s.verify(&e1).is_ok());
        assert!(s.verify(&e3).is_ok());
    }

    // ---- verify ----

    /// 署名後に content を書き換えたイベントを弾くこと
    #[test]
    fn verify_rejects_tampered_content() {
        let s = alice();
        let mut ev = s.sign(note(s.user_pubkey(), "x"), &AUX).unwrap();
        ev.content = "tampered".to_string();
        assert!(s.verify(&ev).is_err());
    }

    // ---- nip44_encrypt / nip44_decrypt（ユーザーの鍵） ----

    /// NIP-44 公式ベクタと完全に一致すること（他の実装との互換性）
    #[test]
    fn nip44_matches_official_vector() {
        let (a, b) = (alice(), bob());
        let payload = a.nip44_encrypt(&b.user_pubkey(), "a", nonce(1)).unwrap();
        assert_eq!(payload, VEC_PAYLOAD);
        assert_eq!(b.nip44_decrypt(&a.user_pubkey(), &payload).unwrap(), "a");
    }

    /// 上限を 1 バイト超えると PayloadTooLarge、ちょうど上限なら別のエラーになること（境界値）
    #[test]
    fn nip44_decrypt_size_boundary() {
        let (a, b) = (alice(), bob());
        let over = "A".repeat(MAX_NIP44_PAYLOAD_LEN + 1);
        assert!(matches!(
            a.nip44_decrypt(&b.user_pubkey(), &over),
            Err(Error::PayloadTooLarge)
        ));
        let edge = "A".repeat(MAX_NIP44_PAYLOAD_LEN);
        let r = a.nip44_decrypt(&b.user_pubkey(), &edge);
        assert!(r.is_err());
        assert!(!matches!(r, Err(Error::PayloadTooLarge)));
    }

    /// 通信用の鍵宛ての暗号文は、ユーザーの鍵では復号できないこと（鍵の分離）
    #[test]
    fn nip44_decrypt_does_not_use_transport_key() {
        let a = alice();
        // クライアント（秘密鍵 2）が a の通信用の鍵宛てに暗号化する
        let payload =
            nip44::encrypt_with_nonce(&sk(2), &a.transport_pubkey(), "x", Nonce::V2(nonce(1)))
                .unwrap();
        assert!(a.nip44_decrypt(&bob().user_pubkey(), &payload).is_err());
    }

    // ---- conversation_key ----

    /// conversation_keyはユーザーの鍵ではなく通信用の鍵から導出されること
    #[test]
    fn conversation_key_uses_transport_key() {
        let a = alice();
        let client = bob().user_pubkey();
        let ck = a.conversation_key(&client).unwrap();
        let by_transport = ConversationKey::derive(&sk(3), &client).unwrap();
        let by_user = ConversationKey::derive(&sk(1), &client).unwrap();
        assert_eq!(ck.as_bytes(), by_transport.as_bytes());
        assert_ne!(ck.as_bytes(), by_user.as_bytes());
    }

    // ---- transport_encrypt / transport_decrypt ----

    /// NIP-44 公式ベクタと完全に一致すること（base64 の種類も含めた互換性）
    #[test]
    fn transport_matches_official_vector() {
        let s = Signer::new(sk(3), sk(1), &SEED); // transport = sec1
        let ck = s.conversation_key(&bob().user_pubkey()).unwrap(); // pub(sec2)
        let payload = s.transport_encrypt(&ck, "a", nonce(1)).unwrap();
        assert_eq!(payload, VEC_PAYLOAD);
        assert_eq!(s.transport_decrypt(&ck, &payload).unwrap(), "a");
    }

    /// 標準の nip44::decrypt / encrypt_with_nonce と相互に暗号化・復号できること
    /// クライアントは標準実装を使うため、独自実装の transport_* と食い違ってはいけない
    #[test]
    fn transport_interops_with_standard_nip44() {
        let a = alice();
        let ck = a.conversation_key(&bob().user_pubkey()).unwrap();

        // デバイス → クライアント
        let out = a.transport_encrypt(&ck, "hello", nonce(1)).unwrap();
        assert_eq!(
            nip44::decrypt(&sk(2), &a.transport_pubkey(), &out).unwrap(),
            "hello"
        );

        // クライアント → デバイス
        let inp =
            nip44::encrypt_with_nonce(&sk(2), &a.transport_pubkey(), "hi", Nonce::V2(nonce(2)))
                .unwrap();
        assert_eq!(a.transport_decrypt(&ck, &inp).unwrap(), "hi");
    }

    /// 上限を 1 バイト超えると PayloadTooLarge、ちょうど上限なら別のエラーになること（境界値）
    #[test]
    fn transport_decrypt_size_boundary() {
        let a = alice();
        let ck = a.conversation_key(&bob().user_pubkey()).unwrap();
        let over = "A".repeat(MAX_NIP44_PAYLOAD_LEN + 1);
        assert!(matches!(
            a.transport_decrypt(&ck, &over),
            Err(Error::PayloadTooLarge)
        ));
        let edge = "A".repeat(MAX_NIP44_PAYLOAD_LEN);
        let r = a.transport_decrypt(&ck, &edge);
        assert!(r.is_err());
        assert!(!matches!(r, Err(Error::PayloadTooLarge)));
    }

    /// 形式が不正なペイロードを InvalidParams で弾くこと
    /// 空文字列、base64 として不正、`#` で始まる（NIP-44 の未対応バージョン）、バージョンバイトが 2 以外
    #[test]
    fn transport_decrypt_rejects_malformed() {
        let a = alice();
        let ck = a.conversation_key(&bob().user_pubkey()).unwrap();

        for bad in ["", "!!!", "#AAAA"] {
            assert!(
                matches!(a.transport_decrypt(&ck, bad), Err(Error::InvalidParams)),
                "{bad:?}"
            );
        }

        let mut bytes = STANDARD.decode(VEC_PAYLOAD).unwrap();
        bytes[0] = 1;
        assert!(matches!(
            a.transport_decrypt(&ck, &STANDARD.encode(&bytes)),
            Err(Error::InvalidParams)
        ));
    }

    /// 復号結果が UTF-8 として不正なら InvalidParams で弾くこと
    #[test]
    fn transport_decrypt_rejects_non_utf8() {
        let a = alice();
        let ck = a.conversation_key(&bob().user_pubkey()).unwrap();
        let bytes = v2::encrypt_to_bytes_with_nonce(&ck, &[0xff, 0xfe], nonce(1)).unwrap();
        assert!(matches!(
            a.transport_decrypt(&ck, &STANDARD.encode(bytes)),
            Err(Error::InvalidParams)
        ));
    }

    // ---- sign_response ----

    /// NIP-46 の返信イベントの中身が正しく、通信用の鍵で署名されていること
    /// kind:24133、created_at、content、p タグがクライアントの pubkey ひとつだけ、
    /// pubkey が通信用の鍵、検証が通る
    #[test]
    fn sign_response_uses_transport_key_and_kind_24133() {
        let s = alice();
        let client = bob().user_pubkey();
        let now = Timestamp::from(1_700_000_000);
        let ev = s
            .sign_response(&client, "{}".to_string(), now, &AUX)
            .unwrap();

        assert_eq!(ev.kind, Kind::NostrConnect);
        assert_eq!(ev.created_at, now);
        assert_eq!(ev.content, "{}");
        assert_eq!(ev.tags.len(), 1);
        assert_eq!(ev.tags.public_keys().collect::<Vec<_>>(), vec![client]);
        assert_eq!(ev.pubkey, s.transport_pubkey());
        assert_ne!(ev.pubkey, s.user_pubkey());
        assert!(s.verify(&ev).is_ok());
    }
}
