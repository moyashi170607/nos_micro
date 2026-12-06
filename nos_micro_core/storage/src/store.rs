use core::ops::Range;

use alloc::{string::String, vec, vec::Vec};
use crc::{CRC_32_ISO_HDLC, Crc, NoTable};
use embedded_storage::nor_flash::NorFlash;
use signer::bunker::session::SessionRecord;
use zeroize::Zeroizing;

use crate::{Error, codec, reserve_zeroizing};

/// CRC-32(IEEE)表なし
const CRC32: Crc<u32, NoTable> = Crc::<u32, NoTable>::new(&CRC_32_ISO_HDLC);

/// このプログラムによって書かれたかの判断にも用いる
/// バージョンの管理にも用いる
const MAGIC: [u8; 4] = *b"NOS1";

const HEADER_LEN: usize = 16;

enum Slot {
    /// 未使用
    Blank,
    /// 不正なデータ
    Invalid,
    Valid {
        generation: u32,
        /// 秘密鍵を含む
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
    fn parse(b: &[u8; HEADER_LEN]) -> Option<Self> {
        if b[..4] != MAGIC {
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

    fn build(generation: u32, payload: &[u8]) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[..4].copy_from_slice(&MAGIC);
        b[4..8].copy_from_slice(&generation.to_le_bytes());
        b[8..12].copy_from_slice(&(payload.len() as u32).to_le_bytes());

        let mut digest = CRC32.digest();
        digest.update(&b[..12]);
        digest.update(payload);
        b[12..].copy_from_slice(&digest.finalize().to_le_bytes());
        b
    }
}

pub struct StoredData {
    pub secret_key: Zeroizing<[u8; 32]>,
    pub relay: Vec<String>,
    pub session: Vec<SessionRecord>,
}

pub struct Store<F: NorFlash> {
    flash: F,
    range: Range<u32>, // Flash先頭からのオフセット。A/Bの2セクタ以上
}

impl<F: NorFlash> Store<F> {
    pub fn new(flash: F, range: Range<u32>) -> Self {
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
        Self { flash, range }
    }

    fn slot_size(&self) -> u32 {
        (self.range.end - self.range.start) / 2
    }

    /// slotの開始地点
    fn slot_base(&self, slot: u32) -> u32 {
        self.range.start + self.slot_size() * slot
    }

    /// slotの読み取り
    fn read_slot(&mut self, slot: u32) -> Result<Slot, Error<F::Error>> {
        let base = self.slot_base(slot);

        let mut raw = [0u8; HEADER_LEN];
        self.flash.read(base, &mut raw).map_err(Error::Flash)?;

        if raw.iter().all(|&b| b == 0xFF) {
            return Ok(Slot::Blank);
        }

        let Some(header) = Header::parse(&raw) else {
            return Ok(Slot::Invalid);
        };

        // lenのサイズが正常か検査
        let len = header.len as usize;
        if len > self.slot_size() as usize - HEADER_LEN {
            return Ok(Slot::Invalid);
        }

        // truncate は再確保しないので、切り捨てた末尾も drop 時にゼロ化される
        let mut payload = Zeroizing::new(vec![0u8; len.next_multiple_of(F::READ_SIZE)]);
        self.flash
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

    /// 有効なスロットのうち世代番号が新しいほうを読む。未初期化ならNone
    pub fn load(&mut self) -> Result<Option<StoredData>, Error<F::Error>> {
        let a = self.read_slot(0)?;
        let b = self.read_slot(1)?;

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

        codec::decode(&payload).map(Some).ok_or(Error::Corrupted)
    }

    fn erase_slot(&mut self, slot: u32) -> Result<(), Error<F::Error>> {
        let base = self.slot_base(slot);
        let to = base + self.slot_size();

        self.flash.erase(base, to).map_err(Error::Flash)
    }

    /// 古いほうのスロットを消去して書き込み、世代番号を+1する
    pub fn save(&mut self, data: &StoredData) -> Result<(), Error<F::Error>> {
        let a = self.read_slot(0)?;
        let b = self.read_slot(1)?;

        let (target, generation) = match Self::newest(&a, &b) {
            Some((newer, g)) => (1 - newer, g + 1),
            None => (0, 1),
        };

        let mut payload = codec::encode(data).ok_or(Error::TooLarge)?;

        if HEADER_LEN + payload.len() > self.slot_size() as usize {
            return Err(Error::TooLarge);
        }

        let header = Header::build(generation, &payload);

        // 書き込み単位の倍数まで0xFFで埋める
        // resize で再確保が起きないよう、先に容量を確保しておく
        let padded_len = payload.len().next_multiple_of(F::WRITE_SIZE);
        let pad = padded_len - payload.len();
        reserve_zeroizing(&mut payload, pad);
        payload.resize(padded_len, 0xFF);

        let base = self.slot_base(target);
        self.erase_slot(target)?;

        self.flash
            .write(base + HEADER_LEN as u32, &payload)
            .map_err(Error::Flash)?;
        self.flash.write(base, &header).map_err(Error::Flash)?;

        Ok(())
    }

    /// リセット機能用
    pub fn erase_all(&mut self) -> Result<(), Error<F::Error>> {
        let a = self.read_slot(0)?;
        let b = self.read_slot(1)?;

        let newer = Self::newest(&a, &b).map_or(0, |(slot, _)| slot);

        self.erase_slot(1 - newer)?;
        self.erase_slot(newer)?;

        Ok(())
    }
}
