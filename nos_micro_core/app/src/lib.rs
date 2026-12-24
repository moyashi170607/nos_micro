#![cfg_attr(not(test), no_std)]

extern crate alloc;
use nostr::types::Timestamp;

pub mod boot;
pub mod run;
pub mod settings;

#[cfg(test)]
mod test_util;

/// 今の時刻を返すためのtrait
/// ボード側で実装する
pub trait Clock {
    /// UNIX時刻
    /// まだ時刻を合わせていなければ None
    fn now(&self) -> Option<Timestamp>;
}
