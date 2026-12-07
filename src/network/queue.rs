pub(crate) struct Queue<T, const N: usize> {
    entries: [Option<T>; N],
    head: usize,
    len: usize,
}
pub(crate) struct QueueFull;
impl<T, const N: usize> Queue<T, N> {
    pub fn new() -> Self {
        Self {
            entries: [const { None }; N],
            head: 0,
            len: 0,
        }
    }
    pub fn full(&self) -> bool {
        self.len == N
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.entries.iter().flatten()
    }
    pub fn push(&mut self, value: T) -> Result<(), QueueFull> {
        if self.full() {
            return Err(QueueFull);
        }
        self.entries[(self.head + self.len) % N] = Some(value);
        self.len += 1;
        Ok(())
    }
    pub fn front(&self) -> Option<&T> {
        self.get(0)
    }
    /// Logical FIFO position, independent of the physical ring wrap.
    pub fn get(&self, index: usize) -> Option<&T> {
        if index >= self.len {
            return None;
        }
        self.entries[(self.head + index) % N].as_ref()
    }
    pub fn get_mut(&mut self, index: usize) -> Option<&mut T> {
        if index >= self.len {
            return None;
        }
        self.entries[(self.head + index) % N].as_mut()
    }
    /// Remove exactly one logical entry; all other entries keep FIFO order.
    pub fn remove(&mut self, index: usize) -> Option<T> {
        if index >= self.len {
            return None;
        }
        if index == 0 {
            return self.pop();
        }
        let value = self.entries[(self.head + index) % N].take();
        for offset in index..self.len - 1 {
            self.entries[(self.head + offset) % N] =
                self.entries[(self.head + offset + 1) % N].take();
        }
        self.len -= 1;
        value
    }
    pub fn pop(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        let value = self.entries[self.head].take();
        self.head = (self.head + 1) % N;
        self.len -= 1;
        value
    }
    pub fn clear(&mut self) {
        while self.pop().is_some() {}
    }
}

#[cfg(test)]
mod tests;
