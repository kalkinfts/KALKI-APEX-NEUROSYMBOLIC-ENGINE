use std::collections::VecDeque;

pub const M_MAX: usize = 1024;

#[derive(Debug, Clone)]
pub struct BoundedMemory<T, const CAPACITY: usize = M_MAX> {
    entries: VecDeque<T>,
}

impl<T, const CAPACITY: usize> Default for BoundedMemory<T, CAPACITY> {
    fn default() -> Self {
        Self {
            entries: VecDeque::with_capacity(CAPACITY),
        }
    }
}

impl<T, const CAPACITY: usize> BoundedMemory<T, CAPACITY> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn capacity(&self) -> usize {
        CAPACITY
    }

    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.entries.iter()
    }

    pub fn insert(&mut self, item: T) -> Option<T> {
        let evicted = if CAPACITY == 0 {
            return Some(item);
        } else if self.entries.len() == CAPACITY {
            self.entries.pop_front()
        } else {
            None
        };
        self.entries.push_back(item);
        evicted
    }
}
