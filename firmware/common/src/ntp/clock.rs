use core::cell::Cell;

use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};
use embassy_time::Instant;
use nostr::types::Timestamp;

type Base = Option<(u64, Instant)>;

pub struct NtpClock {
    base: Mutex<CriticalSectionRawMutex, Cell<Base>>,
}

impl NtpClock {
    pub const fn new() -> Self {
        Self {
            base: Mutex::new(Cell::new(None)),
        }
    }

    pub fn set(&self, unix_us: u64, at: Instant) {
        self.base.lock(|b| b.set(Some((unix_us, at))));
    }
}

impl app::Clock for NtpClock {
    fn now(&self) -> Option<Timestamp> {
        let (unix_us, at) = self.base.lock(|b| b.get())?;
        let now_us = unix_us + at.elapsed().as_micros();

        Some(Timestamp::from_secs(now_us / 1_000_000))
    }
}
