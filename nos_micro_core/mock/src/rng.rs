use rand_core::{CryptoRng, RngCore, impls};

/// 決定的な乱数
#[derive(Default)]
pub struct CounterRng(u64);

impl RngCore for CounterRng {
    fn next_u32(&mut self) -> u32 {
        impls::next_u32_via_fill(self)
    }

    fn next_u64(&mut self) -> u64 {
        impls::next_u64_via_fill(self)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0 += 1;
        dest.fill(0x5a);
        let n = self.0.to_le_bytes();
        let len = dest.len().min(n.len());
        dest[..len].copy_from_slice(&n[..len]);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

// テスト専用なので、暗号に使える品質だと申告してよい
impl CryptoRng for CounterRng {}
