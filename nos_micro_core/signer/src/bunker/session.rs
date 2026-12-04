use nostr::{key::PublicKey, nips::nip44::v2::ConversationKey};

use crate::bunker::message::Permission;

use alloc::vec::Vec;

/// 接続済みのクライアント
#[derive(Clone)]
pub struct Session {
    pub client: PublicKey,
    pub permissions: Vec<Permission>,
    pub(super) conv_key: ConversationKey, // connect 時に1回だけ導出する
}

/// フラッシュに保存する分
/// conv_key は読み込み時に導出し直す
pub struct SessionRecord {
    pub client: PublicKey,
    pub permissions: Vec<Permission>,
}

#[derive(Default)]
pub(super) struct SessionVec(Vec<Session>);

impl SessionVec {
    pub(super) fn get(&self, client: &PublicKey) -> Option<&Session> {
        self.0.iter().find(|s| s.client == *client)
    }

    pub(super) fn contains(&self, client: &PublicKey) -> bool {
        self.get(client).is_some()
    }

    pub(super) fn insert(&mut self, session: Session) {
        self.0.push(session);
    }

    pub(super) fn remove(&mut self, client: &PublicKey) {
        self.0.retain(|s| s.client != *client);
    }

    pub(super) fn clear(&mut self) {
        self.0.clear();
    }
}
