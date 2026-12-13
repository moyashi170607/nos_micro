//! テスト用の NIP-46 クライアント（アプリ役）
//!
//! デバイスの通信用の鍵に宛てて nip44 で暗号化したリクエストを作り、返信を復号して読む
//! 乱数を使わないので、同じ手順なら毎回同じイベントになる

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use nostr::event::{Event, Kind, Tag, UnsignedEvent};
use nostr::key::{Keys, PublicKey, SecretKey};
use nostr::nips::nip44::v2::{self, ConversationKey};
use nostr::types::Timestamp;
use secp256k1::{All, Secp256k1};
use serde_json::{Value, json};

/// クライアント役（NIP-46 のアプリ）
pub struct Client {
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
    /// secret: クライアントの鍵、remote: デバイスの通信用の公開鍵
    pub fn new(secret: SecretKey, remote: PublicKey) -> Self {
        let secp = Secp256k1::new();
        let conv = ConversationKey::derive(&secret, &remote).unwrap();
        let keys = Keys::new_with_ctx(&secp, secret);
        Self {
            secp,
            keys,
            remote,
            conv,
            next_id: 0,
            next_nonce: 0,
        }
    }

    pub fn pubkey(&self) -> PublicKey {
        self.keys.public_key()
    }

    /// 平文を会話鍵で暗号化する（ノンスは毎回変える）
    pub fn encrypt(&mut self, plain: &str) -> String {
        self.next_nonce += 1;
        let mut nonce = [0u8; 32];
        nonce[..8].copy_from_slice(&self.next_nonce.to_le_bytes());
        let bytes = v2::encrypt_to_bytes_with_nonce(&self.conv, plain.as_bytes(), nonce).unwrap();
        STANDARD.encode(bytes)
    }

    /// 任意の kind・タグ・content で署名済みのイベントを作る
    pub fn event(
        &self,
        kind: Kind,
        tags: Vec<Tag>,
        content: String,
        created_at: Timestamp,
    ) -> Event {
        let unsigned = UnsignedEvent::new(self.pubkey(), created_at, kind, tags, content);
        let id = unsigned.compute_id();
        let sig = self
            .keys
            .sign_schnorr_with_aux_rand(&self.secp, id.as_bytes(), &[0; 32]);
        unsigned.add_signature_with_ctx(&self.secp, sig).unwrap()
    }

    /// content をデバイス宛ての kind:24133 にする
    pub fn wrap(&self, content: String, created_at: Timestamp) -> Event {
        let tags = vec![Tag::public_key(self.remote)];
        self.event(Kind::NostrConnect, tags, content, created_at)
    }

    /// NIP-46 のリクエストを作る。リクエストの id も返す
    pub fn request(
        &mut self,
        method: &str,
        params: &[&str],
        created_at: Timestamp,
    ) -> (Event, String) {
        self.next_id += 1;
        let id = format!("req-{}", self.next_id);
        let json = json!({ "id": id, "method": method, "params": params }).to_string();
        let content = self.encrypt(&json);
        (self.wrap(content, created_at), id)
    }

    /// 返信の content を会話鍵で復号し、JSON として読む
    pub fn open(&self, res: &Event) -> Value {
        let bytes = STANDARD.decode(&res.content).unwrap();
        let plain = v2::decrypt_to_bytes(&self.conv, &bytes).unwrap();
        serde_json::from_slice(&plain).unwrap()
    }
}
