use super::backend::PAGE_BYTES;
pub const COMPRESSED_BYTES: usize = 1024;
/// Bounded byte-run encoding. Incompressible pages explicitly stay resident.
/// Neither compression nor decoding allocates or silently spills to swap.
pub(crate) struct Compressed {
    pub bytes: [u8; COMPRESSED_BYTES],
    pub len: usize,
}
impl Compressed {
    pub fn encode(input: &[u8; PAGE_BYTES]) -> Option<Self> {
        let mut out = Self {
            bytes: [0; COMPRESSED_BYTES],
            len: 0,
        };
        let mut at = 0;
        while at < input.len() {
            let mut n = 1;
            while n < 255 && at + n < input.len() && input[at + n] == input[at] {
                n += 1;
            }
            if out.len + 2 > out.bytes.len() {
                return None;
            }
            out.bytes[out.len] = n as u8;
            out.bytes[out.len + 1] = input[at];
            out.len += 2;
            at += n;
        }
        Some(out)
    }
    pub fn decode(&self, output: &mut [u8; PAGE_BYTES]) {
        let mut at = 0;
        for pair in self.bytes[..self.len].chunks_exact(2) {
            let end = at + pair[0] as usize;
            output[at..end].fill(pair[1]);
            at = end;
        }
        assert_eq!(at, PAGE_BYTES, "private compression ledger corrupt");
    }
}
