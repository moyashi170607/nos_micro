//! A/B の2スロットに交互に書く領域
//!
//! 中身の形式は知らず、バイト列だけを扱う
//! 片方のスロットを書いている途中で電源が切れても、もう片方が残る

use alloc::{vec, vec::Vec};
use core::ops::Range;

use crc::{CRC_32_ISO_HDLC, Crc, NoTable};
use embedded_storage::nor_flash::NorFlash;
use zeroize::Zeroizing;

use crate::{Error, reserve_zeroizing};

/// CRC-32(IEEE)表なし
const CRC32: Crc<u32, NoTable> = Crc::<u32, NoTable>::new(&CRC_32_ISO_HDLC);

/// ヘッダーの形式（数値はリトルエンディアン）
/// ```text
/// magic       [u8; 4]  領域ごとの値（data/ の各ファイル）
/// generation  u32
/// len         u32
/// crc         u32      magic〜len と payload の CRC-32
/// ```
/// ヘッダーの形式を変えるときは、全領域の MAGIC を上げること
const HEADER_LEN: usize = 16;

enum Slot {
    /// 未使用
    Blank,
    /// 不正なデータ
    Invalid,
    Valid {
        generation: u32,
        /// 秘密鍵を含みうる
        payload: Zeroizing<Vec<u8>>,
    },
}

struct Header {
    /// 何回目の保存か
    generation: u32,
    /// payloadの長さ
    len: u32,
    /// crc自身を除くヘッダ(0..12)とpayloadのCRC-32
    crc: u32,
}

impl Header {
    fn parse(b: &[u8; HEADER_LEN], magic: &[u8; 4]) -> Option<Self> {
        if b[..4] != *magic {
            return None;
        }

        // 開始位置iから4byte取り出す
        let word = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);

        Some(Self {
            generation: word(4),
            len: word(8),
            crc: word(12),
        })
    }

    fn build(magic: &[u8; 4], generation: u32, payload: &[u8]) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[..4].copy_from_slice(magic);
        b[4..8].copy_from_slice(&generation.to_le_bytes());
        b[8..12].copy_from_slice(&(payload.len() as u32).to_le_bytes());

        let mut digest = CRC32.digest();
        digest.update(&b[..12]);
        digest.update(payload);
        b[12..].copy_from_slice(&digest.finalize().to_le_bytes());
        b
    }
}

pub(crate) struct Region {
    /// Flash先頭からのオフセット。A/Bの2セクタ以上
    range: Range<u32>,
    /// 領域ごとに変える。範囲を取り違えても、ほかの領域のデータを読まずに済む
    magic: [u8; 4],
}

impl Region {
    pub(crate) fn new<F: NorFlash>(range: Range<u32>, magic: [u8; 4]) -> Self {
        let erase = F::ERASE_SIZE as u32;
        // 交互に使うために2つセーブ場所を作る
        let slot_size = (range.end - range.start) / 2;
        assert!(range.start % erase == 0, "range.start がセクタ境界にない");
        assert!(
            slot_size > 0 && slot_size % erase == 0,
            "スロットがセクタ単位で割れない"
        );

        // payload は base + HEADER_LEN から読み書きするので、その位置が読み書きの単位にそろっている必要がある
        assert!(
            HEADER_LEN % F::WRITE_SIZE == 0 && HEADER_LEN % F::READ_SIZE == 0,
            "HEADER_LEN が読み書きの単位で割れない"
        );
        Self { range, magic }
    }

    pub(crate) fn overlaps(&self, other: &Self) -> bool {
        self.range.start < other.range.end && other.range.start < self.range.end
    }

    fn slot_size(&self) -> u32 {
        (self.range.end - self.range.start) / 2
    }

    /// slotの開始地点
    fn slot_base(&self, slot: u32) -> u32 {
        self.range.start + self.slot_size() * slot
    }

    /// slotの読み取り
    fn read_slot<F: NorFlash>(&self, flash: &mut F, slot: u32) -> Result<Slot, Error<F::Error>> {
        let base = self.slot_base(slot);

        let mut raw = [0u8; HEADER_LEN];
        flash.read(base, &mut raw).map_err(Error::Flash)?;

        if raw.iter().all(|&b| b == 0xFF) {
            return Ok(Slot::Blank);
        }

        let Some(header) = Header::parse(&raw, &self.magic) else {
            return Ok(Slot::Invalid);
        };

        // lenのサイズが正常か検査
        let len = header.len as usize;
        if len > self.slot_size() as usize - HEADER_LEN {
            return Ok(Slot::Invalid);
        }

        // truncate は再確保しないので、切り捨てた末尾も drop 時にゼロ化される
        let mut payload = Zeroizing::new(vec![0u8; len.next_multiple_of(F::READ_SIZE)]);
        flash
            .read(base + HEADER_LEN as u32, &mut payload)
            .map_err(Error::Flash)?;
        payload.truncate(len);

        let mut digest = CRC32.digest();
        digest.update(&raw[..12]);
        digest.update(&payload);

        if digest.finalize() != header.crc {
            return Ok(Slot::Invalid);
        }

        Ok(Slot::Valid {
            generation: header.generation,
            payload,
        })
    }

    fn newest(a: &Slot, b: &Slot) -> Option<(u32, u32)> {
        match (a, b) {
            (Slot::Valid { generation: ga, .. }, Slot::Valid { generation: gb, .. }) => {
                if gb > ga {
                    Some((1, *gb))
                } else {
                    Some((0, *ga))
                }
            }
            (Slot::Valid { generation, .. }, _) => Some((0, *generation)),
            (_, Slot::Valid { generation, .. }) => Some((1, *generation)),
            _ => None,
        }
    }

    /// 有効なスロットのうち世代番号が新しいほうを decode する。未使用ならNone
    pub(crate) fn load<F: NorFlash, T>(
        &self,
        flash: &mut F,
        decode: impl FnOnce(&[u8]) -> Option<T>,
    ) -> Result<Option<T>, Error<F::Error>> {
        let a = self.read_slot(flash, 0)?;
        let b = self.read_slot(flash, 1)?;

        let payload = match (a, b) {
            (
                Slot::Valid {
                    generation: ga,
                    payload: pa,
                },
                Slot::Valid {
                    generation: gb,
                    payload: pb,
                },
            ) => {
                if gb > ga {
                    pb
                } else {
                    pa
                }
            }
            (Slot::Valid { payload, .. }, _) | (_, Slot::Valid { payload, .. }) => payload,
            (Slot::Blank, Slot::Blank) => return Ok(None),
            _ => return Err(Error::Corrupted),
        };

        decode(&payload).map(Some).ok_or(Error::Corrupted)
    }

    fn erase_slot<F: NorFlash>(&self, flash: &mut F, slot: u32) -> Result<(), Error<F::Error>> {
        let base = self.slot_base(slot);
        let to = base + self.slot_size();

        flash.erase(base, to).map_err(Error::Flash)
    }

    /// 古いほうのスロットを消去して書き込み、世代番号を+1する
    pub(crate) fn save<F: NorFlash>(
        &self,
        flash: &mut F,
        mut payload: Zeroizing<Vec<u8>>,
    ) -> Result<(), Error<F::Error>> {
        let a = self.read_slot(flash, 0)?;
        let b = self.read_slot(flash, 1)?;

        let (target, generation) = match Self::newest(&a, &b) {
            Some((newer, g)) => (1 - newer, g + 1),
            None => (0, 1),
        };

        if HEADER_LEN + payload.len() > self.slot_size() as usize {
            return Err(Error::TooLarge);
        }

        let header = Header::build(&self.magic, generation, &payload);

        // 書き込み単位の倍数まで0xFFで埋める
        // resize で再確保が起きないよう、先に容量を確保しておく
        let padded_len = payload.len().next_multiple_of(F::WRITE_SIZE);
        let pad = padded_len - payload.len();
        reserve_zeroizing(&mut payload, pad);
        payload.resize(padded_len, 0xFF);

        let base = self.slot_base(target);
        self.erase_slot(flash, target)?;

        flash
            .write(base + HEADER_LEN as u32, &payload)
            .map_err(Error::Flash)?;
        flash.write(base, &header).map_err(Error::Flash)?;

        Ok(())
    }

    /// 古いほうのスロットから消す
    pub(crate) fn erase<F: NorFlash>(&self, flash: &mut F) -> Result<(), Error<F::Error>> {
        let a = self.read_slot(flash, 0)?;
        let b = self.read_slot(flash, 1)?;

        let newer = Self::newest(&a, &b).map_or(0, |(slot, _)| slot);

        self.erase_slot(flash, 1 - newer)?;
        self.erase_slot(flash, newer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock_flash::{MockFlash, each_cut};

    const SECTOR: usize = 256;
    type Flash = MockFlash<1, 1, SECTOR>;
    /// 1スロット = 2セクタ（複数セクタの消去も通す）
    const SLOT: u32 = 2 * SECTOR as u32;
    const MAGIC: [u8; 4] = *b"TEST";

    fn region() -> Region {
        Region::new::<Flash>(0..2 * SLOT, MAGIC)
    }

    fn flash() -> Flash {
        Flash::new(2 * SLOT as usize)
    }

    /// n ごとに中身も長さも変える
    fn payload(n: u8) -> Vec<u8> {
        vec![n; 10 + n as usize]
    }

    fn save<F: NorFlash>(r: &Region, f: &mut F, p: &[u8]) -> Result<(), Error<F::Error>> {
        r.save(f, Zeroizing::new(p.to_vec()))
    }

    fn load<F: NorFlash>(r: &Region, f: &mut F) -> Result<Option<Vec<u8>>, Error<F::Error>> {
        r.load(f, |p| Some(p.to_vec()))
    }

    /// 有効なスロットなら (世代, payload)
    fn valid(r: &Region, f: &mut Flash, slot: u32) -> Option<(u32, Vec<u8>)> {
        match r.read_slot(f, slot).unwrap() {
            Slot::Valid {
                generation,
                payload,
            } => Some((generation, payload.to_vec())),
            Slot::Blank | Slot::Invalid => None,
        }
    }

    #[test]
    fn load_blank() {
        assert_eq!(load(&region(), &mut flash()).unwrap(), None);
    }

    /// 保存のたびに A/B を交互に書き、もう片方に1つ前の値が残ること
    #[test]
    fn save_alternates_slots() {
        let r = region();
        let mut f = flash();

        for n in 0..4u8 {
            save(&r, &mut f, &payload(n)).unwrap();
            assert_eq!(load(&r, &mut f).unwrap(), Some(payload(n)));

            let written = u32::from(n % 2);
            let generation = u32::from(n) + 1;
            assert_eq!(valid(&r, &mut f, written), Some((generation, payload(n))));

            let other = valid(&r, &mut f, 1 - written);
            if n == 0 {
                assert_eq!(other, None);
            } else {
                assert_eq!(other, Some((generation - 1, payload(n - 1))));
            }
        }
    }

    /// 保存中のどこで電源が切れても、前の値か新しい値が読めること
    /// そのあと保存し直せること
    #[test]
    fn save_survives_power_cut() {
        let r = region();
        let new = payload(9);

        // 保存済み 0 回 / 1 回 / 2 回。書き込み先は A, B, A
        for prior in 0..3u8 {
            let mut base = flash();
            for n in 0..prior {
                save(&r, &mut base, &payload(n)).unwrap();
            }
            let old = prior.checked_sub(1).map(payload);

            each_cut(
                &base,
                |f| save(&r, f, &new).is_ok(),
                |f| {
                    match load(&r, f) {
                        Ok(got) => assert!(
                            got == old || got.as_ref() == Some(&new),
                            "prior={prior}: 前の値でも新しい値でもない"
                        ),
                        // 初回の保存で、消去中かヘッダの書き込み中に切れると (Invalid, Blank) になる
                        // 本物の破損と区別できないので、今は Corrupted を返す
                        Err(Error::Corrupted) if old.is_none() => {}
                        Err(e) => panic!("prior={prior}: {e:?}"),
                    }

                    save(&r, f, &payload(10)).unwrap();
                    assert_eq!(load(&r, f).unwrap(), Some(payload(10)));
                },
            );
        }
    }

    /// 初回の保存が payload の書き込み中に切れたら、未使用（None）に見えること
    /// ヘッダを最後に書いているので、Corrupted にならずに済む
    #[test]
    fn first_save_cut_during_payload_looks_blank() {
        let r = region();
        let p = payload(9);
        // 最初の2ステップはスロットの消去
        let erase_steps = SLOT as usize / SECTOR;

        for cut in erase_steps..erase_steps + p.len() {
            let mut f = flash();
            f.budget = Some(cut);
            assert!(save(&r, &mut f, &p).is_err());
            f.budget = None;
            assert_eq!(load(&r, &mut f).unwrap(), None, "cut={cut}");
        }
    }

    /// 消去中のどこで電源が切れても、古いほうの値が復活しないこと
    /// そのあと消去し直せること
    #[test]
    fn erase_survives_power_cut() {
        let r = region();

        // 保存済み 1 回 / 2 回 / 3 回。新しいほうは A, B, A
        for prior in 1..=3u8 {
            let mut base = flash();
            for n in 0..prior {
                save(&r, &mut base, &payload(n)).unwrap();
            }
            let newest = payload(prior - 1);

            each_cut(
                &base,
                |f| r.erase(f).is_ok(),
                |f| {
                    match load(&r, f) {
                        Ok(None) => {}
                        Ok(Some(got)) => assert_eq!(got, newest, "prior={prior}: 古い値が復活した"),
                        // 新しいほうのスロットの消去中に切れると (Blank, Invalid) になる
                        Err(Error::Corrupted) => {}
                        Err(e) => panic!("prior={prior}: {e:?}"),
                    }

                    r.erase(f).unwrap();
                    assert_eq!(load(&r, f).unwrap(), None);
                },
            );
        }
    }

    /// スロットにちょうど収まる大きさまでは保存でき、超えたら TooLarge
    /// TooLarge でも、両方のスロットの中身が残ること
    #[test]
    fn save_too_large() {
        let r = region();
        let mut f = flash();
        save(&r, &mut f, &payload(0)).unwrap();
        save(&r, &mut f, &payload(1)).unwrap();

        let max = SLOT as usize - HEADER_LEN;
        assert!(matches!(
            save(&r, &mut f, &vec![7; max + 1]),
            Err(Error::TooLarge)
        ));
        assert_eq!(valid(&r, &mut f, 0), Some((1, payload(0))));
        assert_eq!(valid(&r, &mut f, 1), Some((2, payload(1))));

        save(&r, &mut f, &vec![7; max]).unwrap();
        assert_eq!(load(&r, &mut f).unwrap(), Some(vec![7; max]));
    }

    /// 新しいほうが壊れていたら古いほうを返し、両方壊れていたら Corrupted
    #[test]
    fn load_falls_back_to_other_slot() {
        let r = region();
        let mut f = flash();
        save(&r, &mut f, &payload(0)).unwrap(); // A
        save(&r, &mut f, &payload(1)).unwrap(); // B（新しいほう）

        // B の payload を1ビット反転
        f.mem[SLOT as usize + HEADER_LEN] ^= 1;
        assert_eq!(load(&r, &mut f).unwrap(), Some(payload(0)));

        // A も
        f.mem[HEADER_LEN] ^= 1;
        assert!(matches!(load(&r, &mut f), Err(Error::Corrupted)));
    }

    /// 片方が壊れていて、もう片方が未使用なら Corrupted
    /// 初回の保存が途中で切れた状態と区別できない
    #[test]
    fn load_invalid_and_blank_is_corrupted() {
        let r = region();
        let mut f = flash();
        save(&r, &mut f, &payload(0)).unwrap();

        f.mem[HEADER_LEN] ^= 1;
        assert!(matches!(load(&r, &mut f), Err(Error::Corrupted)));
    }

    /// magic は正しく len がスロットに収まらないヘッダは、payload を読まずに Invalid
    #[test]
    fn read_slot_rejects_oversized_len() {
        let r = region();
        let max = SLOT - HEADER_LEN as u32;

        for len in [max + 1, u32::MAX] {
            let mut f = flash();
            let mut header = Header::build(&MAGIC, 1, &[]);
            header[8..12].copy_from_slice(&len.to_le_bytes());
            f.mem[..HEADER_LEN].copy_from_slice(&header);

            assert!(
                matches!(r.read_slot(&mut f, 0).unwrap(), Slot::Invalid),
                "len={len}"
            );
        }
    }

    /// 読み書きの単位が 1 でない Flash でも、端数のある長さで往復できること
    /// 詰め物の 0xFF が len や CRC に混ざらないこと
    fn roundtrip_unaligned<const W: usize, const R: usize>() {
        let r = Region::new::<MockFlash<W, R, SECTOR>>(0..SLOT * 2, MAGIC);
        let mut f = MockFlash::<W, R, SECTOR>::new(SLOT as usize * 2);

        for len in 0..=W.max(R) + 1 {
            // 詰め物と見分けがつかない 0xFF だけのものも試す
            for p in [(1..=len as u8).collect(), vec![0xFF; len]] {
                save(&r, &mut f, &p).unwrap();
                assert_eq!(load(&r, &mut f).unwrap(), Some(p), "W={W} R={R} len={len}");
            }
        }
    }

    #[test]
    fn roundtrip_with_write_and_read_size() {
        roundtrip_unaligned::<4, 4>();
        roundtrip_unaligned::<16, 8>();
        roundtrip_unaligned::<2, 16>();
    }

    /// 新しいほうの decode に失敗したら、古いほうへ戻らず Corrupted
    #[test]
    fn decode_failure_is_corrupted() {
        let r = region();
        let mut f = flash();
        save(&r, &mut f, &payload(0)).unwrap();
        save(&r, &mut f, &payload(1)).unwrap();

        let newest = payload(1);
        let got = r.load(&mut f, |p| (p != newest.as_slice()).then(|| p.to_vec()));
        assert!(matches!(got, Err(Error::Corrupted)));
    }

    #[test]
    #[should_panic(expected = "range.start がセクタ境界にない")]
    fn new_rejects_unaligned_start() {
        let _ = Region::new::<Flash>(1..SLOT * 2 + 1, MAGIC);
    }

    #[test]
    #[should_panic(expected = "スロットがセクタ単位で割れない")]
    fn new_rejects_partial_sector_slot() {
        // 1.5 セクタずつ
        let _ = Region::new::<Flash>(0..3 * SECTOR as u32, MAGIC);
    }

    #[test]
    #[should_panic(expected = "スロットがセクタ単位で割れない")]
    fn new_rejects_empty_range() {
        let _ = Region::new::<Flash>(0..0, MAGIC);
    }

    #[test]
    #[should_panic(expected = "HEADER_LEN が読み書きの単位で割れない")]
    fn new_rejects_large_write_size() {
        let _ = Region::new::<MockFlash<32, 1, SECTOR>>(0..SLOT * 2, MAGIC);
    }
}
