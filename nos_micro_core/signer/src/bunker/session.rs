use nostr::{key::PublicKey, nips::nip44::v2::ConversationKey};

use crate::bunker::message::Permission;

use alloc::vec::Vec;

/// セッションまわりの上限
/// ファームウェア側のコードで値は設定する
#[derive(Clone, Copy, Debug)]
pub struct SessionLimit {
    /// 同時にもてるセッションの数
    pub max_sessions: usize,
    /// 1セッションがもてる権限の数（重複は除く）
    pub max_permissions: usize,
}

impl SessionLimit {
    pub const DEFAULT: Self = Self {
        max_sessions: 16,
        max_permissions: 32,
    };
}

impl Default for SessionLimit {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// 接続済みのクライアント
#[derive(Clone)]
pub struct Session {
    pub client: PublicKey,
    pub permissions: Vec<Permission>,
    pub(super) conv_key: ConversationKey, // connect 時に1回だけ導出する
}

#[derive(Default)]
pub(super) struct SessionVec(Vec<Session>);

impl SessionVec {
    pub(super) fn iter(&self) -> impl Iterator<Item = &Session> {
        self.0.iter()
    }

    pub(super) fn get(&self, client: &PublicKey) -> Option<&Session> {
        self.0.iter().find(|s| s.client == *client)
    }

    pub(super) fn contains(&self, client: &PublicKey) -> bool {
        self.get(client).is_some()
    }

    pub(super) fn insert(&mut self, session: Session) {
        self.0.push(session);
    }

    /// 消したら true
    pub(super) fn remove(&mut self, client: &PublicKey) -> bool {
        let Some(i) = self.0.iter().position(|s| s.client == *client) else {
            return false;
        };
        self.0.remove(i);
        true
    }

    pub(super) fn clear(&mut self) {
        self.0.clear();
    }

    pub(super) fn is_full(&self, limit: &SessionLimit) -> bool {
        self.0.len() >= limit.max_sessions
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
