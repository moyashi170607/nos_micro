#![no_std]

/// 乱数を所得するためtrait
pub trait RngGenerator {
    /// 乱数で配列を埋める
    /// 真乱数を用いること
    fn fill(&mut self, dest: &mut [u8]);

    fn byte32(&mut self) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        self.fill(&mut bytes);
        bytes
    }
}

/// 現在の時間を取得するためのtrait
pub trait Clock {
    /// 現在時間をUNIX秒で返す
    /// 時間を取得できないときはNone
    fn now(&self) -> Option<u64>;
}
