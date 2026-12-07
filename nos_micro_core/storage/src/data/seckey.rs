//! 秘密鍵の領域
//!
//! 形式
//! ```text
//! transport   [u8; 32]           通信用の鍵
//! user        タグ: u8 (+ [u8; 32])  ユーザーの鍵。取り込む前は None
//! ```
//! 形式を変えるときは MAGIC を上げること

use alloc::vec::Vec;
use nostr::key::SecretKey;
use zeroize::Zeroizing;

use crate::codec::{Reader, Writer};

pub(crate) const MAGIC: [u8; 4] = *b"NSK1";

// Flash に保存する秘密鍵
pub struct SecretKeys {
    /// 通信用の鍵
    /// 初回起動時にデバイスの TRNG から作る
    pub transport: SecretKey,
    /// ユーザーの鍵
    /// デバイスでは作らず、外から取り込む。取り込む前は None
    pub user: Option<SecretKey>,
}

pub(crate) fn encode(keys: &SecretKeys) -> Option<Zeroizing<Vec<u8>>> {
    let mut w = Writer::new();
    put_key(&mut w, &keys.transport);
    w.option(keys.user.as_ref(), |w, sk| {
        put_key(w, sk);
        Some(())
    })?;
    Some(w.finish())
}

/// 鍵として不正な値なら None
pub(crate) fn decode(payload: &[u8]) -> Option<SecretKeys> {
    let mut r = Reader::new(payload);
    let transport = read_key(&mut r)?;
    let user = r.option(read_key)?;
    r.finish(SecretKeys { transport, user })
}

fn put_key(w: &mut Writer, sk: &SecretKey) {
    // 中身への参照を取る。to_secret_bytes() はコピーを返すので、スタックに残る
    let bytes: &[u8; SecretKey::LEN] = (**sk).as_ref();
    w.array(bytes);
}

fn read_key(r: &mut Reader<'_>) -> Option<SecretKey> {
    SecretKey::from_slice(r.array_ref::<{ SecretKey::LEN }>()?).ok()
}
