use alloc::collections::VecDeque;

use nostr::event::EventId;

const MAX_SEEN: usize = 32;

/// 最近処理したイベントID（複数のリレーから同じイベントが届くため）
pub(super) struct Seen(VecDeque<EventId>);

impl Seen {
    pub(super) fn new() -> Self {
        Self(VecDeque::with_capacity(MAX_SEEN))
    }

    pub(super) fn contains(&self, id: &EventId) -> bool {
        self.0.contains(id)
    }

    pub(super) fn insert(&mut self, id: EventId) {
        if self.0.len() >= MAX_SEEN {
            self.0.pop_front();
        }
        self.0.push_back(id);
    }
}
