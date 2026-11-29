use crate::memory::{Permissions, PAGE_SIZE};
pub const USER_BASE: u64 = 0x4000_0000;
pub const IMAGE_END: u64 = USER_BASE + 0x600000;
pub const USER_END: u64 = USER_BASE + 0x800000;
pub const STACK_PAGES: usize = 4;
pub const STACK_BASE: u64 = USER_END - STACK_PAGES as u64 * PAGE_SIZE;
const MAX_SEGMENTS: usize = 8;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElfError {
    Header,
    Unsupported,
    Bounds,
    Alignment,
    Permissions,
    Overlap,
    Entry,
    Capacity,
    Arguments,
}
#[derive(Clone, Copy, Debug)]
pub struct Segment {
    pub address: u64,
    pub start: u64,
    pub pages: usize,
    pub offset: usize,
    pub bytes: usize,
    pub memory_bytes: u64,
    pub permissions: Permissions,
}
pub struct Image<'a> {
    bytes: &'a [u8],
    segments: [Option<Segment>; MAX_SEGMENTS],
    pub entry: u64,
}
fn word(data: &[u8], at: usize, n: usize) -> Result<u64, ElfError> {
    let mut b = [0; 8];
    b[..n].copy_from_slice(
        data.get(at..at.checked_add(n).ok_or(ElfError::Bounds)?)
            .ok_or(ElfError::Bounds)?,
    );
    Ok(u64::from_le_bytes(b))
}
impl<'a> Image<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, ElfError> {
        if bytes.get(..7) != Some(&[127, 69, 76, 70, 2, 1, 1])
            || word(bytes, 16, 2)? != 2
            || word(bytes, 18, 2)? != 62
            || word(bytes, 20, 4)? != 1
            || word(bytes, 52, 2)? != 64
            || word(bytes, 54, 2)? != 56
        {
            return Err(ElfError::Header);
        }
        let offset = usize::try_from(word(bytes, 32, 8)?).map_err(|_| ElfError::Bounds)?;
        let count = word(bytes, 56, 2)? as usize;
        if count == 0 || count > 32 || word(bytes, 48, 4)? != 0 {
            return Err(ElfError::Unsupported);
        }
        bytes
            .get(offset..offset.checked_add(count * 56).ok_or(ElfError::Bounds)?)
            .ok_or(ElfError::Bounds)?;
        let mut image = Self {
            bytes,
            segments: [None; MAX_SEGMENTS],
            entry: word(bytes, 24, 8)?,
        };
        let mut loaded = 0;
        for i in 0..count {
            let p = offset + i * 56;
            let kind = word(bytes, p, 4)?;
            // Only NULL, LOAD, NOTE, PHDR and a non-executable GNU_STACK.
            match kind {
                0 | 4 | 6 => continue,
                0x6474e551 if word(bytes, p + 4, 4)? & 1 == 0 => continue,
                1 => {}
                _ => return Err(ElfError::Unsupported),
            }
            let flags = word(bytes, p + 4, 4)?;
            if flags & !7 != 0 || flags & 4 == 0 || flags & 3 == 3 {
                return Err(ElfError::Permissions);
            }
            let file = word(bytes, p + 8, 8)?;
            let address = word(bytes, p + 16, 8)?;
            let size = word(bytes, p + 32, 8)?;
            let memory = word(bytes, p + 40, 8)?;
            let align = word(bytes, p + 48, 8)?;
            if align > 1 && (!align.is_power_of_two() || address % align != file % align) {
                return Err(ElfError::Alignment);
            }
            if size > memory {
                return Err(ElfError::Bounds);
            }
            let end = address.checked_add(memory).ok_or(ElfError::Bounds)?;
            let end_page =
                end.checked_add(PAGE_SIZE - 1).ok_or(ElfError::Bounds)? & !(PAGE_SIZE - 1);
            let start = address & !(PAGE_SIZE - 1);
            let offset = usize::try_from(file).map_err(|_| ElfError::Bounds)?;
            let bytes = usize::try_from(size).map_err(|_| ElfError::Bounds)?;
            image
                .bytes
                .get(offset..offset.checked_add(bytes).ok_or(ElfError::Bounds)?)
                .ok_or(ElfError::Bounds)?;
            if memory == 0 {
                continue;
            }
            if start < USER_BASE || end_page > IMAGE_END {
                return Err(ElfError::Bounds);
            }
            if image
                .segments()
                .any(|s| start < s.start + s.pages as u64 * PAGE_SIZE && s.start < end_page)
            {
                return Err(ElfError::Overlap);
            }
            if loaded == MAX_SEGMENTS {
                return Err(ElfError::Capacity);
            }
            image.segments[loaded] = Some(Segment {
                address,
                start,
                pages: ((end_page - start) / PAGE_SIZE) as usize,
                offset,
                bytes,
                memory_bytes: memory,
                permissions: Permissions {
                    read: true,
                    write: flags & 2 != 0,
                    execute: flags & 1 != 0,
                },
            });
            loaded += 1;
        }
        if !image.segments().any(|s| {
            s.permissions.execute
                && image.entry >= s.address
                && image.entry < s.address + s.bytes as u64
        }) {
            return Err(ElfError::Entry);
        }
        Ok(image)
    }
    pub fn segments(&self) -> impl Iterator<Item = &Segment> {
        self.segments.iter().flatten()
    }
    pub fn data(&self, segment: &Segment) -> &[u8] {
        &self.bytes[segment.offset..segment.offset + segment.bytes]
    }
}
/// argc/argv/envp/auxv on a 16-byte aligned initial stack (strings bounded to 3KiB).
pub struct Stack {
    pub bytes: [u8; 4096],
    pub pointer: u64,
}
impl Stack {
    pub fn build(args: &[&[u8]], env: &[&[u8]], entry: u64) -> Result<Self, ElfError> {
        if args.len() + env.len() > 32 {
            return Err(ElfError::Arguments);
        }
        let mut stack = Self {
            bytes: [0; 4096],
            pointer: 0,
        };
        let mut cursor = 4096usize;
        let mut pointers = [0u64; 32];
        for (i, s) in args.iter().chain(env.iter()).enumerate() {
            if s.contains(&0) {
                return Err(ElfError::Arguments);
            }
            cursor = cursor
                .checked_sub(s.len() + 1)
                .filter(|n| *n >= 1024)
                .ok_or(ElfError::Arguments)?;
            stack.bytes[cursor..cursor + s.len()].copy_from_slice(s);
            pointers[i] = USER_END - 4096 + cursor as u64;
        }
        let words = 1 + args.len() + 1 + env.len() + 1 + 6; // AT_PAGESZ, AT_ENTRY, AT_NULL
        cursor = cursor.checked_sub(words * 8).ok_or(ElfError::Arguments)? & !15;
        let mut at = cursor;
        let mut put = |v: u64| {
            stack.bytes[at..at + 8].copy_from_slice(&v.to_le_bytes());
            at += 8;
        };
        put(args.len() as u64);
        for p in &pointers[..args.len()] {
            put(*p);
        }
        put(0);
        for p in &pointers[args.len()..args.len() + env.len()] {
            put(*p);
        }
        put(0);
        for v in [6, PAGE_SIZE, 9, entry, 0, 0] {
            put(v);
        }
        stack.pointer = USER_END - 4096 + cursor as u64;
        Ok(stack)
    }
}
