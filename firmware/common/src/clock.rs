use core::cell::Cell;

use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};
use embassy_time::Instant;
use nostr::types::Timestamp;

type Base = Option<(u64, Instant)>;

pub struct BoardClock {
    base: Mutex<CriticalSectionRawMutex, Cell<Base>>,
}

impl BoardClock {
    pub const fn new() -> Self {
        Self {
            base: Mutex::new(Cell::new(None)),
        }
    }

    pub fn set(&self, unix_us: u64, at: Instant) {
        self.base.lock(|b| b.set(Some((unix_us, at))));
    }
}

impl Default for BoardClock {
    fn default() -> Self {
        Self::new()
    }
}

impl app::Clock for BoardClock {
    fn now(&self) -> Option<Timestamp> {
        let (unix_us, at) = self.base.lock(|b| b.get())?;
        let now_us = unix_us + at.elapsed().as_micros();

        Some(Timestamp::from_secs(now_us / 1_000_000))
    }
}

/// BoardClock のテスト
/// 時刻は MockDriver で進める
#[cfg(test)]
mod tests {
    use super::*;
    use app::Clock as _;
    use embassy_time::{Duration, MockDriver};

    use crate::test_util::{T0, mock_time};

    fn advance(d: Duration) {
        MockDriver::get().advance(d);
    }

    /// 一度も合わせていなければ None を返すこと
    #[test]
    fn none_before_sync() {
        let _t = mock_time();
        assert_eq!(BoardClock::new().now(), None);
    }

    /// 秒未満は切り捨てること
    #[test]
    fn truncates_to_seconds() {
        let _t = mock_time();
        let clock = BoardClock::new();
        clock.set(T0 * 1_000_000 + 999_999, Instant::now());
        assert_eq!(clock.now(), Some(Timestamp::from_secs(T0)));
    }

    /// 合わせてからの経過時間ぶん進み、秒の境目をまたぐと次の秒になること
    #[test]
    fn advances_with_elapsed_time() {
        let _t = mock_time();
        let clock = BoardClock::new();
        clock.set(T0 * 1_000_000 + 999_999, Instant::now());
        advance(Duration::from_micros(1));
        assert_eq!(clock.now(), Some(Timestamp::from_secs(T0 + 1)));
        advance(Duration::from_secs(3600));
        assert_eq!(clock.now(), Some(Timestamp::from_secs(T0 + 3601)));
    }

    /// 受け取った瞬間を基準にし、set するまでにかかった時間でずれないこと
    #[test]
    fn counts_from_instant_of_sync() {
        let _t = mock_time();
        let at = Instant::now();
        advance(Duration::from_secs(2));
        let clock = BoardClock::new();
        clock.set(T0 * 1_000_000, at);
        assert_eq!(clock.now(), Some(Timestamp::from_secs(T0 + 2)));
    }

    /// 合わせ直したら新しい基準を使い、時刻が戻る補正も受け入れること
    #[test]
    fn latest_sync_wins() {
        let _t = mock_time();
        let clock = BoardClock::new();
        clock.set(T0 * 1_000_000, Instant::now());
        advance(Duration::from_secs(10));
        // 時計が進みすぎていたので、後ろに戻す補正
        clock.set((T0 + 5) * 1_000_000, Instant::now());
        assert_eq!(clock.now(), Some(Timestamp::from_secs(T0 + 5)));
    }
}
