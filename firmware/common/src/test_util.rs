//! テストで共有するもの

use std::sync::{Mutex, MutexGuard};

use embassy_time::MockDriver;

/// 時刻を合わせたときの UNIX 時刻
pub const T0: u64 = 1_700_000_000;

/// MockDriver はプロセスに 1 つだけで、テストは並んで走る
/// 時刻を使うテストは最初にこれを取り、1 つずつ動かす。取ると時刻は 0 に戻る
pub fn mock_time() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());

    let guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    MockDriver::get().reset();
    guard
}
