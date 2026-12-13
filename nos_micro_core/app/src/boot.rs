use alloc::vec::Vec;

use embedded_storage::nor_flash::NorFlash;
use signer::{
    RngGenerator,
    bunker::{Bunker, SessionLimit},
    generate_secret_key,
    signer::Signer,
};
use storage::{Error, NetworkConfig, SecretKeys, Store};

pub struct Boot {
    pub network: NetworkConfig,
    pub bunker: Option<Bunker>,
}

#[derive(Debug)]
pub enum ImportError<E> {
    /// すでに取り込んである
    /// 入れ替えるには工場出荷状態に戻す
    AlreadyImported,
    Storage(Error<E>),
}

impl<E> From<Error<E>> for ImportError<E> {
    fn from(e: Error<E>) -> Self {
        Self::Storage(e)
    }
}

/// Flash から鍵・設定・セッションを読み込む
/// 初回起動なら通信用の鍵を作って保存する
pub fn boot<F: NorFlash, R: RngGenerator>(
    store: &mut Store<F>,
    rng: &mut R,
    limit: SessionLimit,
) -> Result<Boot, Error<F::Error>> {
    let keys = match store.load_seckey()? {
        Some(keys) => keys,
        None => {
            let keys = SecretKeys {
                transport: generate_secret_key(rng),
                user: None,
            };

            store.save_seckey(&keys)?;
            keys
        }
    };

    let network = match store.load_network() {
        Err(Error::Corrupted) => NetworkConfig::default(),
        r => r?,
    };

    let SecretKeys { transport, user } = keys;
    let Some(user) = user else {
        return Ok(Boot {
            network,
            bunker: None,
        });
    };

    let signer = Signer::new(user, transport, &rng.byte32());
    let mut bunker = Bunker::new(signer, network.bunker_relays.clone(), limit);

    let records = match store.load_sessions(&bunker.transport_pubkey()) {
        Err(Error::Corrupted) => Vec::new(),
        r => r?,
    };

    for r in records {
        bunker.restore_session(r.client, r.permissions);
    }

    Ok(Boot {
        network,
        bunker: Some(bunker),
    })
}
