use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use nostr::event::{Event, Kind};
use nostr::key::PublicKey;
use nostr::nips::nip44::v2::ConversationKey;
use nostr::types::Timestamp;
use rand_core::CryptoRngCore;

use crate::byte32;
use crate::bunker::message::{RawRequest, Request, Response};
use crate::bunker::pairing::Pairing;
use crate::bunker::seen::Seen;
use crate::bunker::session::{Session, SessionVec};
use crate::error::Error;
use crate::signer::Signer;

pub use message::Permission;
pub use session::SessionLimit;

mod message;
mod pairing;
mod seen;
mod session;

#[cfg(test)]
mod tests;

/// 受信イベントの created_at と now のずれの許容幅（秒）
const MAX_CLOCK_SKEW_SECS: u64 = 60;

pub struct Bunker {
    signer: Signer,
    pairing: Pairing,
    session_vec: SessionVec,
    relay: Vec<String>,
    seen: Seen,
    /// セッションが増減したかを表すフラグ
    session_changed: bool,
    limit: SessionLimit,
}

impl Bunker {
    pub fn new(signer: Signer, relay: Vec<String>, limit: SessionLimit) -> Self {
        Self {
            signer,
            pairing: Pairing::default(),
            session_vec: SessionVec::default(),
            relay,
            seen: Seen::new(),
            session_changed: false,
            limit,
        }
    }

    /// セッションが増減していたら save を呼び、成功したときだけフラグを下ろす
    /// 保存したら Ok(true)、変化がなければ Ok(false)
    pub fn save_sessions_with<E>(
        &mut self,
        save: impl FnOnce(&Self) -> Result<(), E>,
    ) -> Result<bool, E> {
        if !self.session_changed {
            return Ok(false);
        }
        save(self)?;
        self.session_changed = false;
        Ok(true)
    }

    /// 通信用の公開鍵getter
    pub fn transport_pubkey(&self) -> PublicKey {
        self.signer.transport_pubkey()
    }

    /// secretを新たに発行する
    pub fn issue_secret<R: CryptoRngCore>(&mut self, rng: &mut R, now: Timestamp) -> &str {
        self.pairing.issue(rng, now)
    }

    /// secretを無効化する
    pub fn cancel_secret(&mut self) {
        self.pairing.cancel();
    }

    /// 指定したクライアントとの接続を切断する
    pub fn revoke(&mut self, client: &PublicKey) {
        if self.session_vec.remove(client) {
            self.session_changed = true;
        }
    }

    /// 接続済みのクライアントをすべて切断し、ペアリングも閉じる
    /// デバイス本体の操作によって呼び出されることを想定
    pub fn revoke_all(&mut self) {
        self.pairing.cancel();

        if self.session_vec.is_empty() {
            return;
        }

        self.session_vec.clear();

        self.session_changed = true;
    }

    /// ペアリング中なら配布する bunker URI を返す
    /// ペアリング中でなければ None
    pub fn bunker_uri(&self, now: Timestamp) -> Option<String> {
        self.pairing
            .bunker_uri(&self.signer.transport_pubkey(), &self.relay, now)
    }

    /// 接続済みのクライアントと、その権限を返す
    pub fn sessions(&self) -> impl Iterator<Item = (PublicKey, &[Permission])> + '_ {
        self.session_vec
            .iter()
            .map(|s| (s.client, s.permissions.as_slice()))
    }

    /// 保存しておいたセッションを1件戻す。conv_key はここで導出し直す
    /// すでにあるクライアントと、不正な公開鍵、上限を超える分は無視する
    pub fn restore_session(&mut self, client: PublicKey, permissions: Vec<Permission>) {
        if self.session_vec.is_full(&self.limit)
            || self.session_vec.contains(&client)
            || permissions.len() > self.limit.max_permissions
        {
            return;
        }
        let Ok(conv_key) = self.signer.conversation_key(&client) else {
            return;
        };
        self.session_vec.insert(Session {
            client,
            permissions,
            conv_key,
        });
    }

    pub fn handle<R: CryptoRngCore>(
        &mut self,
        event: &Event,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<Event, Error> {
        let transport_pubkey = self.signer.transport_pubkey();
        let user_pubkey = self.signer.user_pubkey();

        if event.kind != Kind::NostrConnect
            || !event.tags.public_keys().any(|p| p == transport_pubkey)
        {
            return Err(Error::NotForUs);
        }

        if event.created_at.as_secs().abs_diff(now.as_secs()) > MAX_CLOCK_SKEW_SECS {
            return Err(Error::InvalidCreatedAt);
        }

        if self.seen.contains(&event.id) {
            return Err(Error::Duplicate);
        }

        let client = event.pubkey;
        let session_key = self.session_vec.get(&client).map(|s| s.conv_key);

        // ペアリング中でなければ（secret 未発行・期限切れ）connect も通らないので、検証・ECDH の前に捨てる
        if session_key.is_none() && !self.pairing.is_open(now) {
            return Err(Error::NotForUs);
        }

        self.signer.verify(event)?;

        self.seen.insert(event.id);

        // セッションがあれば保存済みの鍵を使う
        let conv_key = match session_key {
            Some(k) => k,
            None => self.signer.conversation_key(&client)?,
        };

        let plain = self.signer.transport_decrypt(&conv_key, &event.content)?;
        let raw: RawRequest = serde_json::from_str(&plain)?;

        let outcome = Request::parse(&raw, user_pubkey, now, self.limit.max_permissions)
            .and_then(|req| self.dispatch(client, conv_key, req, now, rng));

        let (result, error) = match &outcome {
            Ok(s) => (s.as_str(), None),
            Err(e) => ("", Some(e.message())),
        };

        let json = serde_json::to_string(&Response {
            id: &raw.id,
            result,
            error,
        })?;

        let content = self
            .signer
            .transport_encrypt(&conv_key, &json, byte32(rng))?;

        self.signer
            .sign_response(&client, content, now, &byte32(rng))
    }

    /// 権限を確認し、要求された処理を実行する
    fn dispatch<R: CryptoRngCore>(
        &mut self,
        client: PublicKey,
        conv_key: ConversationKey,
        req: Request,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<String, Error> {
        if !matches!(req, Request::Connect { .. }) {
            let session = self.session_vec.get(&client).ok_or(Error::Unauthorized)?;

            if !req.is_permitted(&session.permissions) {
                return Err(Error::Unauthorized);
            }
        }

        match req {
            Request::Connect {
                signer_pubkey,
                secret,
                permissions,
            } => self.connect(client, conv_key, signer_pubkey, secret, permissions, now),
            Request::SignEvent(unsigned) => {
                let event = self.signer.sign(unsigned, &byte32(rng))?;
                Ok(event.try_as_json()?)
            }
            Request::Ping => Ok("pong".into()),
            Request::GetPublicKey => Ok(self.signer.user_pubkey().to_hex()),
            Request::Nip44Encrypt { peer, text } => {
                self.signer.nip44_encrypt(&peer, &text, byte32(rng))
            }
            Request::Nip44Decrypt { peer, payload } => self.signer.nip44_decrypt(&peer, &payload),
            Request::SwitchRelays => {
                if self.relay.is_empty() {
                    Ok("null".into())
                } else {
                    Ok(serde_json::to_string(&self.relay)?)
                }
            }
            Request::Logout => {
                self.session_vec.remove(&client);
                self.session_changed = true;
                Ok("ack".into())
            }
        }
    }

    fn connect(
        &mut self,
        client: PublicKey,
        conv_key: ConversationKey,
        signer_pubkey: PublicKey,
        secret: Option<String>,
        permissions: Option<Vec<Permission>>,
        now: Timestamp,
    ) -> Result<String, Error> {
        if signer_pubkey != self.signer.transport_pubkey() {
            return Err(Error::InvalidParams);
        }

        if self.session_vec.contains(&client) {
            return Ok("ack".into());
        }

        if self.session_vec.is_full(&self.limit) {
            return Err(Error::TooManySessions);
        }

        if !self.pairing.consume(secret.as_deref(), now) {
            return Err(Error::Unauthorized);
        }

        // 権限の指定がなければ、secret を知っていることをユーザーの承認とみなして全部許可する
        let permissions = permissions.unwrap_or_else(|| {
            vec![
                Permission::SignEvent(None),
                Permission::Nip44Encrypt,
                Permission::Nip44Decrypt,
            ]
        });

        self.session_vec.insert(Session {
            client,
            permissions,
            conv_key,
        });

        self.session_changed = true;

        Ok("ack".into())
    }
}
