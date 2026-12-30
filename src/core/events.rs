use std::collections::VecDeque;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event { Started, Stopped }
#[derive(Default)]
pub struct Dispatcher { queue: VecDeque<Event> }
impl Dispatcher {
    pub fn publish(&mut self, event: Event) { self.queue.push_back(event); }
    pub fn next_event(&mut self) -> Option<Event> { self.queue.pop_front() }
}
