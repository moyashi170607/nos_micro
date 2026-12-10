//! セッションの領域
//!
//! 形式（数値はすべてリトルエンディアン）
//! ```text
//! owner             [u8; 32]  保存したときの通信用の公開鍵
//! session数         u16
//!   client          [u8; 32]
//!   permission数    u16
//!     permission    タグ: u8 (+ kind: u16)
//! ```
//! 形式を変えるときは MAGIC を上げること

use alloc::vec::Vec;
use nostr::key::PublicKey;
use signer::bunker::Permission;
use zeroize::Zeroizing;

use crate::codec::{Reader, Writer};

pub(crate) const MAGIC: [u8; 4] = *b"NSS1";

// Permissionのタグ
// 変えるときは MAGIC を上げること
const PERM_SIGN_ANY: u8 = 0;
const PERM_SIGN_KIND: u8 = 1;
const PERM_NIP44_ENCRYPT: u8 = 2;
const PERM_NIP44_DECRYPT: u8 = 3;

/// Flash に保存するセッション
/// conv_key は保存しない。読み込んだあと Bunker が導出し直す
pub struct SessionRecord {
    pub client: PublicKey,
    pub permissions: Vec<Permission>,
}

/// owner には今の通信用の公開鍵を渡す
pub(crate) fn encode(owner: &PublicKey, sessions: &[SessionRecord]) -> Option<Zeroizing<Vec<u8>>> {
    let mut w = Writer::new();
    w.array(owner.as_bytes());
    w.list(sessions, put_session)?;
    Some(w.finish())
}

/// owner が今の通信用の公開鍵と一致するかは、呼び出し側（Store）で確かめる
pub(crate) fn decode(payload: &[u8]) -> Option<(PublicKey, Vec<SessionRecord>)> {
    let mut r = Reader::new(payload);
    let owner = PublicKey::from_byte_array(r.array()?);
    let sessions = r.list(read_session)?;
    r.finish((owner, sessions))
}

fn put_session(w: &mut Writer, s: &SessionRecord) -> Option<()> {
    w.array(s.client.as_bytes());
    w.list(&s.permissions, put_permission)
}

fn read_session(r: &mut Reader<'_>) -> Option<SessionRecord> {
    let client = PublicKey::from_byte_array(r.array()?);
    let permissions = r.list(read_permission)?;

    Some(SessionRecord {
        client,
        permissions,
    })
}

fn put_permission(w: &mut Writer, p: &Permission) -> Option<()> {
    match *p {
        Permission::SignEvent(None) => w.u8(PERM_SIGN_ANY),
        Permission::SignEvent(Some(kind)) => {
            w.u8(PERM_SIGN_KIND);
            w.u16(kind);
        }
        Permission::Nip44Encrypt => w.u8(PERM_NIP44_ENCRYPT),
        Permission::Nip44Decrypt => w.u8(PERM_NIP44_DECRYPT),
    }
    Some(())
}

fn read_permission(r: &mut Reader<'_>) -> Option<Permission> {
    Some(match r.u8()? {
        PERM_SIGN_ANY => Permission::SignEvent(None),
        PERM_SIGN_KIND => Permission::SignEvent(Some(r.u16()?)),
        PERM_NIP44_ENCRYPT => Permission::Nip44Encrypt,
        PERM_NIP44_DECRYPT => Permission::Nip44Decrypt,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn pk(n: u8) -> PublicKey {
        PublicKey::from_byte_array([n; 32])
    }

    /// すべての種類の権限と、権限なしのセッションを含む
    fn sample() -> Vec<SessionRecord> {
        vec![
            SessionRecord {
                client: pk(2),
                permissions: vec![
                    Permission::SignEvent(None),
                    Permission::SignEvent(Some(30023)),
                    Permission::Nip44Encrypt,
                    Permission::Nip44Decrypt,
                ],
            },
            SessionRecord {
                client: pk(3),
                permissions: vec![],
            },
        ]
    }

    /// owner とすべての権限の種類が encode → decode で元に戻ること
    #[test]
    fn roundtrip() {
        let want = sample();
        let (owner, got) = decode(&encode(&pk(9), &want).unwrap()).unwrap();

        assert_eq!(owner, pk(9));
        assert_eq!(got.len(), want.len());
        for (g, w) in got.iter().zip(&want) {
            assert_eq!(g.client, w.client);
            assert!(g.permissions == w.permissions); // Permission は Debug を持たない
        }
    }

    /// セッションが0件でも元に戻ること
    #[test]
    fn roundtrip_empty() {
        let (owner, got) = decode(&encode(&pk(9), &[]).unwrap()).unwrap();
        assert_eq!(owner, pk(9));
        assert!(got.is_empty());
    }

    /// 未知の権限タグは弾くこと
    #[test]
    fn decode_rejects_unknown_permission_tag() {
        let s = vec![SessionRecord {
            client: pk(2),
            permissions: vec![Permission::Nip44Encrypt],
        }];
        let mut bytes = encode(&pk(9), &s).unwrap();
        // owner 32 + 件数 2 + client 32 + 権限数 2 の次が、最初の権限タグ
        bytes[68] = 0xFF;
        assert!(decode(&bytes).is_none());
    }

    /// 途中で切れていたら弾くこと
    #[test]
    fn decode_rejects_truncated() {
        let bytes = encode(&pk(9), &sample()).unwrap();
        assert!(decode(&bytes[..bytes.len() - 1]).is_none());
    }

    /// 末尾に余りがあったら弾くこと
    #[test]
    fn decode_rejects_trailing_bytes() {
        let mut bytes = encode(&pk(9), &[]).unwrap();
        bytes.push(0);
        assert!(decode(&bytes).is_none());
    }
}
