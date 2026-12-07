//! テスト用の NOR Flash
//!
//! - 消去していない場所への書き込みは panic（同じワードへの2回目の書き込みは許されない）
//! - 位置・長さが読み書き・消去の単位にそろっていなければエラー
//! - 決めたステップ数で電源を切れる。途中だったセクタ・ワードは不定な値になる

use alloc::{vec, vec::Vec};

use embedded_storage::nor_flash::{
    ErrorType, NorFlash, NorFlashErrorKind, ReadNorFlash, check_erase, check_read, check_write,
};

/// 電源断で途中になった場所に入れる値
/// 0xFF（消去済み）でも書き込もうとした値でもないものにする
const UNDEFINED: u8 = 0x00;

/// W: WRITE_SIZE, R: READ_SIZE, E: ERASE_SIZE
#[derive(Clone)]
pub(crate) struct MockFlash<const W: usize, const R: usize, const E: usize> {
    pub(crate) mem: Vec<u8>,
    /// Some(n): あと n ステップで電源が切れる
    /// 1ステップは、1セクタの消去か1ワード（WRITE_SIZE）の書き込み
    pub(crate) budget: Option<usize>,
}

impl<const W: usize, const R: usize, const E: usize> MockFlash<W, R, E> {
    /// 全体が消去済み
    pub(crate) fn new(size: usize) -> Self {
        Self {
            mem: vec![0xFF; size],
            budget: None,
        }
    }

    /// 1ステップ進める。電源が切れたら false
    fn step(&mut self) -> bool {
        match &mut self.budget {
            None => true,
            Some(0) => false,
            Some(n) => {
                *n -= 1;
                true
            }
        }
    }
}

impl<const W: usize, const R: usize, const E: usize> ErrorType for MockFlash<W, R, E> {
    type Error = NorFlashErrorKind;
}

impl<const W: usize, const R: usize, const E: usize> ReadNorFlash for MockFlash<W, R, E> {
    const READ_SIZE: usize = R;

    fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
        check_read(self, offset, bytes.len())?;
        let o = offset as usize;
        bytes.copy_from_slice(&self.mem[o..o + bytes.len()]);
        Ok(())
    }

    fn capacity(&self) -> usize {
        self.mem.len()
    }
}

impl<const W: usize, const R: usize, const E: usize> NorFlash for MockFlash<W, R, E> {
    const WRITE_SIZE: usize = W;
    const ERASE_SIZE: usize = E;

    fn erase(&mut self, from: u32, to: u32) -> Result<(), Self::Error> {
        check_erase(self, from, to)?;
        for s in (from as usize..to as usize).step_by(E) {
            if !self.step() {
                self.mem[s..s + E].fill(UNDEFINED);
                return Err(NorFlashErrorKind::Other);
            }
            self.mem[s..s + E].fill(0xFF);
        }
        Ok(())
    }

    fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
        check_write(self, offset, bytes.len())?;
        for (i, word) in bytes.chunks(W).enumerate() {
            let o = offset as usize + i * W;
            assert!(
                self.mem[o..o + W].iter().all(|&b| b == 0xFF),
                "消去せずに書き込んだ: {o:#x}"
            );
            if !self.step() {
                self.mem[o..o + W].fill(UNDEFINED);
                return Err(NorFlashErrorKind::Other);
            }
            self.mem[o..o + W].copy_from_slice(word);
        }
        Ok(())
    }
}

/// 電源が切れる位置を 0 ステップ目から1つずつずらして、すべて試す
///
/// op: 電源を切ってみる操作（save や erase など）。最後まで成功したら true を返す
/// check: 電源を戻したあとの状態を確かめる
///
/// 毎回 base を複製して op を実行し、電源を戻してから check を呼ぶ
/// op が最後まで成功したら終わる
/// op は成功したら true を返すこと
pub(crate) fn each_cut<const W: usize, const R: usize, const E: usize>(
    base: &MockFlash<W, R, E>,
    mut op: impl FnMut(&mut MockFlash<W, R, E>) -> bool,
    mut check: impl FnMut(&mut MockFlash<W, R, E>),
) {
    for cut in 0.. {
        let mut f = base.clone();
        f.budget = Some(cut);
        let done = op(&mut f);
        // 電源断以外の理由で失敗していたら、いつまでも終わらない
        assert!(done || f.budget == Some(0), "電源断以外で失敗した");
        f.budget = None;
        check(&mut f);
        if done {
            return;
        }
    }
}
