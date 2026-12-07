//! 各領域の payload を読み書きするための共通の部品
//! 数値はすべてリトルエンディアン
//! 形式そのものは data/ の各ファイルに書く

use alloc::string::String;
use alloc::vec::Vec;
use zeroize::Zeroizing;

use crate::reserve_zeroizing;

// Option のタグ
// 変えるときは、Option を使っている全領域の MAGIC を上げること
const OPT_NONE: u8 = 0;
const OPT_SOME: u8 = 1;

/// 途中で捨てられても、書きかけのバッファは drop 時にゼロ化される
pub(crate) struct Writer(Zeroizing<Vec<u8>>);

impl Writer {
    pub(crate) fn new() -> Self {
        Self(Zeroizing::new(Vec::new()))
    }

    pub(crate) fn finish(self) -> Zeroizing<Vec<u8>> {
        self.0
    }

    /// 書き込みは必ずここを通す
    /// Vec の再確保で古いバッファが消されずに残るのを防ぐため
    fn put(&mut self, v: &[u8]) {
        reserve_zeroizing(&mut self.0, v.len());
        self.0.extend_from_slice(v);
    }

    pub(crate) fn u8(&mut self, v: u8) {
        self.put(&[v]);
    }

    pub(crate) fn u16(&mut self, v: u16) {
        self.put(&v.to_le_bytes());
    }

    /// 固定長
    pub(crate) fn array<const N: usize>(&mut self, v: &[u8; N]) {
        self.put(v);
    }

    /// 長さ・個数
    /// u16に収まらなければNone
    fn count(&mut self, n: usize) -> Option<()> {
        self.u16(u16::try_from(n).ok()?);
        Some(())
    }

    /// 長さ(u16) + 中身
    pub(crate) fn bytes(&mut self, v: &[u8]) -> Option<()> {
        self.count(v.len())?;
        self.put(v);
        Some(())
    }

    /// 個数(u16) + 要素の並び
    pub(crate) fn list<T>(
        &mut self,
        items: &[T],
        mut f: impl FnMut(&mut Self, &T) -> Option<()>,
    ) -> Option<()> {
        self.count(items.len())?;
        items.iter().try_for_each(|item| f(self, item))
    }

    /// タグ(u8) + 中身
    pub(crate) fn option<T>(
        &mut self,
        v: Option<&T>,
        f: impl FnOnce(&mut Self, &T) -> Option<()>,
    ) -> Option<()> {
        match v {
            None => {
                self.u8(OPT_NONE);
                Some(())
            }
            Some(v) => {
                self.u8(OPT_SOME);
                f(self, v)
            }
        }
    }
}

pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn new(payload: &'a [u8]) -> Self {
        Self(payload)
    }

    /// 余りがなければ v を返す
    /// 余りがあれば v は drop され、秘密鍵ならゼロ化される
    pub(crate) fn finish<T>(self, v: T) -> Option<T> {
        self.0.is_empty().then_some(v)
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    /// 固定長。コピーせず payload への参照を返す
    /// 秘密鍵のコピーをスタックに残さないため
    pub(crate) fn array_ref<const N: usize>(&mut self) -> Option<&'a [u8; N]> {
        let (head, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.array_ref().copied()
    }

    pub(crate) fn u8(&mut self) -> Option<u8> {
        self.array::<1>().map(|[b]| b)
    }

    pub(crate) fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_le_bytes)
    }

    /// 長さ(u16) + 中身
    pub(crate) fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.take(n as usize)
    }

    /// 長さ(u16) + UTF-8
    /// 検査してからコピーするので、不正なときに中身をヒープへ残さない
    pub(crate) fn string(&mut self) -> Option<String> {
        core::str::from_utf8(self.bytes()?).ok().map(String::from)
    }

    /// 個数(u16) + 要素の並び
    pub(crate) fn list<T>(&mut self, mut f: impl FnMut(&mut Self) -> Option<T>) -> Option<Vec<T>> {
        let n = self.u16()?;
        (0..n).map(|_| f(self)).collect()
    }

    /// タグ(u8) + 中身
    /// タグが 0 / 1 以外なら None
    pub(crate) fn option<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Option<T>,
    ) -> Option<Option<T>> {
        match self.u8()? {
            OPT_NONE => Some(None),
            OPT_SOME => f(self).map(Some),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// 長さ・個数は u16 の上限ちょうどまで書けて、超えたら None
    /// （as u16 のように黙って切り捨てないこと）
    #[test]
    fn count_limit() {
        let max = u16::MAX as usize;

        let mut w = Writer::new();
        assert!(w.bytes(&vec![0; max]).is_some());
        assert_eq!(w.finish().len(), 2 + max);
        assert!(Writer::new().bytes(&vec![0; max + 1]).is_none());

        let ok = |_: &mut Writer, _: &()| Some(());
        assert!(Writer::new().list(&vec![(); max], ok).is_some());
        assert!(Writer::new().list(&vec![(); max + 1], ok).is_none());
    }

    /// Option のタグが 0 / 1 以外なら None
    #[test]
    fn option_rejects_unknown_tag() {
        for tag in [2, 0xFF] {
            assert!(Reader::new(&[tag, 0]).option(|r| r.u8()).is_none());
        }
    }

    /// UTF-8 として不正なら None
    #[test]
    fn string_rejects_invalid_utf8() {
        // 長さ 2 + 不正なバイト列
        assert!(Reader::new(&[2, 0, 0xFF, 0xFE]).string().is_none());
    }

    /// 個数だけ大きく中身がなければ、panic せずに None
    #[test]
    fn list_rejects_missing_items() {
        assert!(Reader::new(&[0xFF, 0xFF]).list(|r| r.u8()).is_none());
    }
}
