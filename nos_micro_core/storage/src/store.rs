//! 3つの領域をまとめて扱う
//!
//! | 領域    | 中身                     | 書くタイミング                     |
//! |---------|--------------------------|------------------------------------|
//! | seckey  | 通信用の鍵、ユーザーの鍵 | 初回起動時、ユーザーの鍵の取り込み |
//! | network | Wi-Fi、リレー            | ユーザーが設定を変えたとき         |
//! | session | セッション               | 接続・切断のたび                   |

use core::ops::Range;

use alloc::vec::Vec;
use embedded_storage::nor_flash::NorFlash;
use nostr::key::PublicKey;

use crate::Error;
use crate::data::network::{self, NetworkConfig};
use crate::data::seckey::{self, SecretKeys};
use crate::data::session::{self, SessionRecord};
use crate::region::Region;

/// 各領域の範囲（Flash先頭からのオフセット）
/// それぞれ A/B の2セクタ以上で、重ならないこと
pub struct Layout {
    pub seckey: Range<u32>,
    pub network: Range<u32>,
    pub session: Range<u32>,
}

pub struct Store<F: NorFlash> {
    flash: F,
    seckey: Region,
    network: Region,
    session: Region,
}

impl<F: NorFlash> Store<F> {
    pub fn new(flash: F, layout: Layout) -> Self {
        let seckey = Region::new::<F>(layout.seckey, seckey::MAGIC);
        let network = Region::new::<F>(layout.network, network::MAGIC);
        let session = Region::new::<F>(layout.session, session::MAGIC);

        assert!(
            !seckey.overlaps(&network) && !seckey.overlaps(&session) && !network.overlaps(&session),
            "領域が重なっている"
        );

        Self {
            flash,
            seckey,
            network,
            session,
        }
    }

    // ---- 鍵 ----

    /// 未初期化（初回起動）なら None
    pub fn load_seckey(&mut self) -> Result<Option<SecretKeys>, Error<F::Error>> {
        self.seckey.load(&mut self.flash, seckey::decode)
    }

    pub fn save_seckey(&mut self, keys: &SecretKeys) -> Result<(), Error<F::Error>> {
        let payload = seckey::encode(keys).ok_or(Error::TooLarge)?;
        self.seckey.save(&mut self.flash, payload)
    }

    // ---- ネットワーク ----

    /// 未設定なら空の設定
    pub fn load_network(&mut self) -> Result<NetworkConfig, Error<F::Error>> {
        Ok(self
            .network
            .load(&mut self.flash, network::decode)?
            .unwrap_or_default())
    }

    pub fn save_network(&mut self, config: &NetworkConfig) -> Result<(), Error<F::Error>> {
        let payload = network::encode(config).ok_or(Error::TooLarge)?;
        self.network.save(&mut self.flash, payload)
    }

    // ---- セッション ----

    /// `transport` の鍵で保存したセッションだけを返す
    /// 鍵が作り直されていたら（リセット途中の電源断など）、古いセッションは使わない
    pub fn load_sessions(
        &mut self,
        transport: &PublicKey,
    ) -> Result<Vec<SessionRecord>, Error<F::Error>> {
        let loaded = self.session.load(&mut self.flash, session::decode)?;

        Ok(match loaded {
            Some((owner, sessions)) if owner == *transport => sessions,
            _ => Vec::new(),
        })
    }

    pub fn save_sessions(
        &mut self,
        transport: &PublicKey,
        sessions: &[SessionRecord],
    ) -> Result<(), Error<F::Error>> {
        let payload = session::encode(transport, sessions).ok_or(Error::TooLarge)?;
        self.session.save(&mut self.flash, payload)
    }

    /// リセット機能用
    /// 途中で電源が切れても「鍵だけ消えてセッションが残る」状態にならないよう、鍵を最後に消す
    pub fn erase_all(&mut self) -> Result<(), Error<F::Error>> {
        self.session.erase(&mut self.flash)?;
        self.network.erase(&mut self.flash)?;
        self.seckey.erase(&mut self.flash)
    }
}
