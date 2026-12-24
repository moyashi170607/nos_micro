#![cfg_attr(not(test), no_std)]
extern crate alloc;

pub mod clock;
pub mod connection;
pub mod ntp;
pub mod rng;
pub mod serial;
pub mod ws;

#[cfg(test)]
mod test_util;
