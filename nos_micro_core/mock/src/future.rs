//! テスト用の Future の実行
//! モックは待つことがないので、1 回 poll するだけで足りる

use core::pin::pin;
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
