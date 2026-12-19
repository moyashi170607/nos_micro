#![cfg_attr(not(test), no_std)]

pub mod clock;
pub mod connection;
pub mod ntp;
pub mod rng;
pub mod ws;

#[cfg(test)]
mod test_util;
