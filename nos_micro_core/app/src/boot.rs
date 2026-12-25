use alloc::string::String;
use alloc::vec::Vec;

use embedded_storage::nor_flash::NorFlash;
use nostr::key::SecretKey;
use rand_core::CryptoRngCore;
use signer::{
    bunker::{Bunker, SessionLimit},
    byte32, generate_secret_key,
    signer::Signer,
};
use storage::{Error, NetworkConfig, SecretKeys, Store};

pub struct Boot {
    /// Wi-Fi とリレーの設定
    /// Wi-Fi への接続はボードが行う
    pub network: NetworkConfig,
    /// ユーザーの鍵をまだ受け取っていなければ None
    /// そのときは鍵を受け取ってから import_user_key を呼ぶ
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
pub fn boot<F: NorFlash, R: CryptoRngCore>(
    store: &mut Store<F>,
    rng: &mut R,
    limit: SessionLimit,
) -> Result<Boot, Error<F::Error>> {
    let keys = load_or_create_keys(store, rng)?;

    let network = match store.load_network() {
        Err(Error::Corrupted) => NetworkConfig::default(),
        r => r?,
    };

    let Some(mut bunker) = new_bunker(keys, rng, network.bunker_relays.clone(), limit) else {
        return Ok(Boot {
            network,
            bunker: None,
        });
    };

    // 読めなければペアリングからやり直してもらう
    // 鍵は無事なので起動は続ける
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

/// 起動後に受け取ったユーザーの鍵を Flash に保存し、Bunker を作る
/// boot の bunker が None だったときに呼ぶ。relays には boot が返した network.bunker_relays を渡す
pub fn import_user_key<F: NorFlash, R: CryptoRngCore>(
    store: &mut Store<F>,
    rng: &mut R,
    user: SecretKey,
    relays: Vec<String>,
    limit: SessionLimit,
) -> Result<Bunker, ImportError<F::Error>> {
    // ユーザーの鍵がないうちはセッションを保存しない（保存するのは Bunker だけ）ので、戻すセッションはない
    let keys = save_user_key(store, rng, user)?;
    Ok(new_bunker(keys, rng, relays, limit).expect("ユーザーの鍵を代入したばかり"))
}

///ネットワークの設定を読み込む
pub(crate) fn load_network<F: NorFlash>(
    store: &mut Store<F>,
) -> Result<NetworkConfig, Error<F::Error>> {
    match store.load_network() {
        Err(Error::Corrupted) => Ok(NetworkConfig::default()),
        r => r,
    }
}

/// ユーザーの鍵をFlashに保存する
pub(crate) fn save_user_key<F: NorFlash, R: CryptoRngCore>(
    store: &mut Store<F>,
    rng: &mut R,
    user: SecretKey,
) -> Result<SecretKeys, ImportError<F::Error>> {
    let SecretKeys {
        transport,
        user: existing,
    } = load_or_create_keys(store, rng)?;

    // 上書きはしない
    // ペアリング済みのクライアントに、承認していない別のユーザーとして署名させることになるため
    if existing.is_some() {
        return Err(ImportError::AlreadyImported);
    }

    let keys = SecretKeys {
        transport,
        user: Some(user),
    };

    store.save_seckey(&keys)?;
    Ok(keys)
}

/// 鍵を読み込む。初回起動なら通信用の鍵を作って保存する
/// 壊れていたら作り直さずにエラーにする
/// 通信用の鍵が変わると、ペアリング済みのクライアントがすべてつながらなくなるため
fn load_or_create_keys<F: NorFlash, R: CryptoRngCore>(
    store: &mut Store<F>,
    rng: &mut R,
) -> Result<SecretKeys, Error<F::Error>> {
    if let Some(keys) = store.load_seckey()? {
        return Ok(keys);
    }

    let keys = SecretKeys {
        transport: generate_secret_key(rng),
        user: None,
    };
    store.save_seckey(&keys)?;
    Ok(keys)
}

/// ユーザーの鍵があれば Bunker を作る。なければ None
fn new_bunker<R: CryptoRngCore>(
    keys: SecretKeys,
    rng: &mut R,
    relays: Vec<String>,
    limit: SessionLimit,
) -> Option<Bunker> {
    let SecretKeys { transport, user } = keys;
    let signer = Signer::new(user?, transport, &byte32(rng));
    Some(Bunker::new(signer, relays, limit))
}

#[cfg(test)]
mod tests;
