//! テスト用の Future の実行
//! モックは待つことがないので、1 回 poll するだけで足りる
//! 終わらない Future（App::run など）は Stepper で少しずつ進める

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::task::Wake;
use core::pin::{Pin, pin};
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Context, Poll, Waker};

/// 1 回だけ poll する。待つなら None（Future は捨てる）
pub fn poll_once<F: Future>(f: F) -> Option<F::Output> {
    let mut f = pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

/// すぐ終わるはずの Future を実行する。待ったら panic
#[track_caller]
pub fn ready<F: Future>(f: F) -> F::Output {
    poll_once(f).expect("Future が待った（届いているはずのものが届いていない）")
}

/// これだけ続けて起こされたら、止まらない Future とみなす
const MAX_POLLS: usize = 10_000;

/// 終わらない Future を、止まるところまで少しずつ進める
/// テストは step の合間に、メッセージを届けたり時間を進めたりする
pub struct Stepper<F: Future> {
    fut: Pin<Box<F>>,
    woken: Arc<Woken>,
}

/// poll の間に起こされたかを覚える waker
struct Woken(AtomicBool);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

impl<F: Future> Stepper<F> {
    pub fn new(fut: F) -> Self {
        Self {
            fut: Box::pin(fut),
            woken: Arc::new(Woken(AtomicBool::new(false))),
        }
    }

    /// 起こされなくなるまで poll する。終わったら Some
    /// 起こされ続けて止まらなければ panic
    #[track_caller]
    pub fn step(&mut self) -> Option<F::Output> {
        let waker = Waker::from(self.woken.clone());
        let mut cx = Context::from_waker(&waker);
        for _ in 0..MAX_POLLS {
            self.woken.0.store(false, Ordering::Relaxed);
            if let Poll::Ready(v) = self.fut.as_mut().poll(&mut cx) {
                return Some(v);
            }
            if !self.woken.0.load(Ordering::Relaxed) {
                return None;
            }
        }
        panic!("Future が止まらない（起こされ続けている）");
    }
}
