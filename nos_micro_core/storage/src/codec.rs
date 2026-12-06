//! StoredData とバイト列の相互変換
//!
//! 形式（数値はすべてリトルエンディアン）
//! ```text
//! secret_key        [u8; 32]
//! relay数           u16
//!   relay           長さ: u16, UTF-8
//! session数         u16
//!   client          [u8; 32]
//!   permission数    u16
//!     permission    タグ: u8 (+ kind: u16)
//! ```
//! 形式を変えるときは store.rs の MAGIC を上げること

use crate::reserve_zeroizing;
use crate::store::StoredData;
use alloc::string::String;
use alloc::vec::Vec;
use nostr::key::PublicKey;
use signer::bunker::{Permission, session::SessionRecord};
use zeroize::Zeroizing;

// Permissionのタグ
// 変えるときは MAGIC を上げること
const PERM_SIGN_ANY: u8 = 0;
const PERM_SIGN_KIND: u8 = 1;
const PERM_NIP44_ENCRYPT: u8 = 2;
const PERM_NIP44_DECRYPT: u8 = 3;

pub(crate) fn decode(payload: &[u8]) -> Option<StoredData> {
    let mut r = Reader(payload);

    let secret_key = Zeroizing::new(r.array()?);
    let relay = r.list(|r| String::from_utf8(r.bytes()?.to_vec()).ok())?;
    let session = r.list(read_session)?;

    if !r.is_empty() {
        return None;
    }

    Some(StoredData {
        secret_key,
        relay,
        session,
    })
}

/// 途中で None を返すときも、書きかけのバッファは drop 時にゼロ化される
pub(crate) fn encode(data: &StoredData) -> Option<Zeroizing<Vec<u8>>> {
    let mut w = Writer(Zeroizing::new(Vec::new()));

    w.array(&*data.secret_key);
    w.list(&data.relay, |w, relay| w.bytes(relay.as_bytes()))?;
    w.list(&data.session, put_session)?;

    Some(w.0)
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

struct Writer(Zeroizing<Vec<u8>>);

impl Writer {
    /// 書き込みは必ずここを通す
    /// Vec の再確保で古いバッファが消されずに残るのを防ぐため
    fn put(&mut self, v: &[u8]) {
        reserve_zeroizing(&mut self.0, v.len());
        self.0.extend_from_slice(v);
    }

    fn u8(&mut self, v: u8) {
        self.put(&[v]);
    }

    fn u16(&mut self, v: u16) {
        self.put(&v.to_le_bytes());
    }

    /// 固定長
    fn array<const N: usize>(&mut self, v: &[u8; N]) {
        self.put(v);
    }

    /// 長さ・個数
    /// u16に収まらなければNone
    fn count(&mut self, n: usize) -> Option<()> {
        self.u16(u16::try_from(n).ok()?);
        Some(())
    }

    fn bytes(&mut self, v: &[u8]) -> Option<()> {
        self.count(v.len())?;
        self.put(v);
        Some(())
    }

    fn list<T>(
        &mut self,
        items: &[T],
        mut f: impl FnMut(&mut Self, &T) -> Option<()>,
    ) -> Option<()> {
        self.count(items.len())?;
        items.iter().try_for_each(|item| f(self, item))
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.array::<1>().map(|[b]| b)
    }

    fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_le_bytes)
    }

    /// 長さ(u16) + 中身
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.take(n as usize)
    }

    /// 個数(u16) + 要素の並び
    fn list<T>(&mut self, mut f: impl FnMut(&mut Self) -> Option<T>) -> Option<Vec<T>> {
        let n = self.u16()?;
        (0..n).map(|_| f(self)).collect()
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
