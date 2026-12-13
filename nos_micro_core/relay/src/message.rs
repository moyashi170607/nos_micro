use alloc::string::String;
use core::fmt;

use nostr::event::Event;
use serde::de::{self, Deserialize, Deserializer, IgnoredAny, SeqAccess, Visitor};

use crate::event::RawEvent;
