//! テスト用の時刻
//!
//! 時計と待ち（DelayNs）を、テストが進めるまで止まっている 1 本の時間でまとめる
//! - 時間は advance_ms でしか進まない
//! - 時刻を合わせる（set）までは、時計は None を返す
//! - 待ちは、時間が期限まで進むまで Pending を返す。待った長さは記録する
//! - advance_ms は waker を起こさない。進めたあとは Stepper::step などで poll し直すこと

use alloc::vec::Vec;
use core::cell::{Cell, RefCell};
use core::future::poll_fn;
use core::task::Poll;

use embedded_hal_async::delay::DelayNs;
use nostr::types::Timestamp;

pub struct MockTime {
    /// 始めてからの時間（ミリ秒）
    elapsed_ms: Cell<u64>,
    /// 時刻を合わせていれば、今の UNIX 時刻（ミリ秒）
    unix_ms: Cell<Option<u64>>,
    /// 待った長さ（ミリ秒、待ち始めた順）
    waits: RefCell<Vec<u32>>,
}

impl MockTime {
    /// 時刻をまだ合わせていない
    pub fn new() -> Self {
        Self {
            elapsed_ms: Cell::new(0),
            unix_ms: Cell::new(None),
            waits: RefCell::new(Vec::new()),
        }
    }

    /// 時刻を secs（UNIX 時刻）に合わせてある
    pub fn at(secs: u64) -> Self {
        let t = Self::new();
        t.set(secs);
        t
    }

    /// 時刻を合わせる
    pub fn set(&self, secs: u64) {
        self.unix_ms.set(Some(secs * 1_000));
    }

    /// 今の UNIX 時刻。合わせていなければ None
    pub fn timestamp(&self) -> Option<Timestamp> {
        self.unix_ms.get().map(|ms| Timestamp::from_secs(ms / 1_000))
    }

    /// 時間を進める
    pub fn advance_ms(&self, ms: u32) {
        let ms = u64::from(ms);
        self.elapsed_ms.set(self.elapsed_ms.get() + ms);
        if let Some(unix) = self.unix_ms.get() {
            self.unix_ms.set(Some(unix + ms));
        }
    }

    /// これまでに待った長さ（ミリ秒）を返して、記録を空にする
    pub fn take_waits(&self) -> Vec<u32> {
        core::mem::take(&mut *self.waits.borrow_mut())
    }

    /// この時間で待つ DelayNs
    pub fn delay(&self) -> MockDelay<'_> {
        MockDelay(self)
    }

    async fn wait_ms(&self, ms: u32) {
        self.waits.borrow_mut().push(ms);
        let until = self.elapsed_ms.get() + u64::from(ms);
        poll_fn(|_| {
            if self.elapsed_ms.get() >= until {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await
    }
}

impl Default for MockTime {
    fn default() -> Self {
        Self::new()
    }
}

/// MockTime の時間で待つ
/// ミリ秒より細かい待ちは、ミリ秒に切り上げる
#[derive(Clone, Copy)]
pub struct MockDelay<'a>(&'a MockTime);

impl DelayNs for MockDelay<'_> {
    async fn delay_ns(&mut self, ns: u32) {
        self.0.wait_ms(ns.div_ceil(1_000_000)).await
    }

    async fn delay_us(&mut self, us: u32) {
        self.0.wait_ms(us.div_ceil(1_000)).await
    }

    async fn delay_ms(&mut self, ms: u32) {
        self.0.wait_ms(ms).await
    }
}
