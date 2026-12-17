#![cfg_attr(not(test), no_std)]

pub mod clock;
pub mod ntp;
pub mod ws;

#[cfg(test)]
mod test_util;
