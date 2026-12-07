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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::network::WifiConfig;
    use crate::mock_flash::{MockFlash, each_cut};
    use alloc::{format, vec};
    use nostr::key::SecretKey;
    use signer::bunker::Permission;
    use zeroize::Zeroizing;

    type Flash = MockFlash<1, 1, 256>;
    const SIZE: usize = 1536;

    /// 各領域 A/B 1セクタずつ
    /// 隣り合っている（end == 次の start）のは重なりではないこと、もこれで確かめる
    fn layout() -> Layout {
        Layout {
            seckey: 0..512,
            network: 512..1024,
            session: 1024..1536,
        }
    }

    fn sk(n: u8) -> SecretKey {
        SecretKey::from_slice(&[n; 32]).unwrap()
    }

    fn pk(n: u8) -> PublicKey {
        PublicKey::from_byte_array([n; 32])
    }

    fn keys() -> SecretKeys {
        SecretKeys {
            transport: sk(1),
            user: Some(sk(2)),
        }
    }

    fn net(n: u8) -> NetworkConfig {
        NetworkConfig {
            wifi: Some(WifiConfig {
                ssid: format!("ssid{n}"),
                password: Zeroizing::new("secret".into()),
            }),
            bunker_relays: vec![format!("wss://relay{n}.example")],
        }
    }

    fn sessions() -> Vec<SessionRecord> {
        vec![SessionRecord {
            client: pk(2),
            permissions: vec![Permission::SignEvent(Some(1)), Permission::Nip44Encrypt],
        }]
    }

    fn assert_keys(got: Option<SecretKeys>) {
        let got = got.expect("鍵がない");
        assert_eq!(got.transport, sk(1));
        assert_eq!(got.user, Some(sk(2)));
    }

    fn assert_sessions(got: &[SessionRecord], want: &[SessionRecord]) {
        assert_eq!(got.len(), want.len());
        for (g, w) in got.iter().zip(want) {
            assert_eq!(g.client, w.client);
            assert!(g.permissions == w.permissions); // Permission は Debug を持たない
        }
    }

    /// 各領域を2回ずつ保存して、A/B 両方のスロットを埋める
    fn save_all(s: &mut Store<&mut Flash>) {
        for n in 0..2 {
            s.save_seckey(&keys()).unwrap();
            s.save_network(&net(n)).unwrap();
            s.save_sessions(&pk(1), &sessions()).unwrap();
        }
    }

    /// 3領域とも未使用であること
    /// load_sessions は owner で絞るので、領域そのものを見る
    fn assert_blank(s: &mut Store<&mut Flash>) {
        for region in [&s.seckey, &s.network, &s.session] {
            assert!(matches!(region.load(&mut s.flash, |_| Some(())), Ok(None)));
        }
    }

    #[test]
    fn load_blank() {
        let mut f = Flash::new(SIZE);
        let mut s = Store::new(&mut f, layout());

        assert!(s.load_seckey().unwrap().is_none());
        assert_eq!(s.load_network().unwrap(), NetworkConfig::default());
        assert!(s.load_sessions(&pk(1)).unwrap().is_empty());
    }

    /// 3領域を保存して読めること。1つの領域を何度保存しても、ほかは変わらないこと
    #[test]
    fn regions_are_independent() {
        let mut f = Flash::new(SIZE);
        let mut s = Store::new(&mut f, layout());

        s.save_seckey(&keys()).unwrap();
        s.save_sessions(&pk(1), &sessions()).unwrap();
        for n in 0..3 {
            s.save_network(&net(n)).unwrap();
        }

        assert_keys(s.load_seckey().unwrap());
        assert_eq!(s.load_network().unwrap(), net(2));
        assert_sessions(&s.load_sessions(&pk(1)).unwrap(), &sessions());
    }

    /// 保存したときと違う通信用の鍵なら、セッションを返さない
    #[test]
    fn sessions_of_other_transport_are_dropped() {
        let mut f = Flash::new(SIZE);
        let mut s = Store::new(&mut f, layout());
        s.save_sessions(&pk(1), &sessions()).unwrap();

        assert!(s.load_sessions(&pk(9)).unwrap().is_empty());
        assert_sessions(&s.load_sessions(&pk(1)).unwrap(), &sessions());
    }

    /// 範囲を取り違えて開いても、ほかの領域のデータとして読まないこと
    #[test]
    fn swapped_layout_is_corrupted() {
        let mut f = Flash::new(SIZE);
        let mut s = Store::new(&mut f, layout());
        s.save_seckey(&keys()).unwrap();
        s.save_network(&net(0)).unwrap();

        let swapped = Layout {
            seckey: 512..1024,
            network: 0..512,
            session: 1024..1536,
        };
        let mut s = Store::new(&mut f, swapped);
        assert!(matches!(s.load_seckey(), Err(Error::Corrupted)));
        assert!(matches!(s.load_network(), Err(Error::Corrupted)));
    }

    #[test]
    #[should_panic(expected = "領域が重なっている")]
    fn new_rejects_overlapping_layout() {
        let layout = Layout {
            seckey: 0..512,
            network: 256..768,
            session: 1024..1536,
        };
        let _ = Store::new(Flash::new(SIZE), layout);
    }

    #[test]
    fn erase_all_clears_everything() {
        let mut f = Flash::new(SIZE);
        let mut s = Store::new(&mut f, layout());
        save_all(&mut s);

        s.erase_all().unwrap();
        assert_blank(&mut s);
    }

    /// リセット中のどこで電源が切れても、鍵が消えはじめていたら、ほかの領域は消えきっていること
    /// そのあともう一度リセットすれば消えきること
    #[test]
    fn erase_all_survives_power_cut() {
        let mut base = Flash::new(SIZE);
        save_all(&mut Store::new(&mut base, layout()));

        each_cut(
            &base,
            |f| Store::new(f, layout()).erase_all().is_ok(),
            |f| {
                let mut s = Store::new(f, layout());
                if !matches!(s.load_seckey(), Ok(Some(_))) {
                    for region in [&s.network, &s.session] {
                        assert!(
                            matches!(region.load(&mut s.flash, |_| Some(())), Ok(None)),
                            "鍵より先に消えていない"
                        );
                    }
                }

                s.erase_all().unwrap();
                assert_blank(&mut s);
            },
        );
    }
}
