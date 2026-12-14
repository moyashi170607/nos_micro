#![cfg_attr(not(test), no_std)]

pub mod clock;
pub mod ntp;

#[cfg(test)]
mod test_util;
