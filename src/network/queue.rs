pub(crate) struct Queue<T, const N: usize> {
    entries: [Option<T>; N],
    head: usize,
    len: usize,
}
pub(crate) struct QueueFull;
impl<T, const N: usize> Queue<T, N> {
    pub fn new() -> Self {
        Self {
            entries: core::array::from_fn(|_| None),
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
        self.entries[self.head].as_ref()
    }
    pub fn front_mut(&mut self) -> Option<&mut T> {
        self.entries[self.head].as_mut()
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
