//! Eager ELF64 RELA linking. Unsupported formats fail before process publication.
use super::elf::{word, Special};
use super::versions::{Version, Versions, VERDEF, VERDEFNUM, VERNEED, VERNEEDNUM, VERSYM};
use super::{ElfError, Image};
#[derive(Clone, Copy)]
pub(super) enum RelocationBudget {
    Small,
    #[cfg(feature = "large-exec")]
    LargeRelative,
}
impl RelocationBudget {
    fn limit(self, ptr_tag: u64) -> Result<u64, ElfError> {
        let _ = ptr_tag;
        match self {
            Self::Small => Ok(256),
            #[cfg(feature = "large-exec")]
            Self::LargeRelative if ptr_tag == 7 => Ok(2048),
            #[cfg(feature = "large-exec")]
            Self::LargeRelative => Err(ElfError::Unsupported),
        }
    }
    fn check_entry(self, data: &[u8]) -> Result<(), ElfError> {
        let _ = data;
        match self {
            Self::Small => Ok(()),
            #[cfg(feature = "large-exec")]
            Self::LargeRelative if word(data, 8, 8)? == 8 => Ok(()),
            #[cfg(feature = "large-exec")]
            Self::LargeRelative => Err(ElfError::Unsupported),
        }
    }
}
#[derive(Clone, Copy)]
pub(super) struct Dynamic {
    pub needed: [Option<u64>; 4],
    pub rela: Option<(u64, usize)>,
    pub plt: Option<(u64, usize)>,
    pub strings: Option<(u64, usize)>,
    pub symbols: Option<(u64, usize)>,
    pub versions: Versions,
    pub init: Option<u64>,
    pub fini: Option<u64>,
    pub arrays: [Option<(u64, usize)>; 3],
}
impl Dynamic {
    pub const EMPTY: Self = Self {
        needed: [None; 4],
        rela: None,
        plt: None,
        strings: None,
        symbols: None,
        versions: Versions::EMPTY,
        init: None,
        fini: None,
        arrays: [None; 3],
    };
    pub fn parse(
        image: &Image<'_>,
        s: Special,
        budget: RelocationBudget,
    ) -> Result<Self, ElfError> {
        if s.bytes == 0 || !s.bytes.is_multiple_of(16) || s.bytes > 2048 {
            return Err(ElfError::Bounds);
        }
        let data = image.file(s.address, s.bytes)?;
        let mut tags = [None; 40];
        let mut n = 0;
        let mut ended = false;
        let mut r = Self::EMPTY;
        let mut needed = 0;
        for chunk in data.chunks_exact(16) {
            let tag = word(chunk, 0, 8)?;
            let value = word(chunk, 8, 8)?;
            if tag == 0 {
                ended = true;
                break;
            }
            if tag == 1 {
                if needed == 4 {
                    return Err(ElfError::Capacity);
                }
                r.needed[needed] = Some(value);
                needed += 1;
                continue;
            }
            if tags.iter().flatten().any(|(t, _)| *t == tag) {
                return Err(ElfError::Overlap);
            }
            if n == tags.len() {
                return Err(ElfError::Capacity);
            }
            match tag {
                2..=11 | 14 | 20 | 21 | 23 | 24 | 0x6ffffef5 | 0x6ffffff9 => {}
                VERSYM | VERDEF | VERDEFNUM | VERNEED | VERNEEDNUM => {}
                30 if value & !0x18 == 0 => {}
                0x6ffffffb if value & !0x08000001 == 0 => {}
                12 | 13 | 25..=28 | 32 | 33 => {}
                _ => return Err(ElfError::Unsupported),
            }
            tags[n] = Some((tag, value));
            n += 1;
        }
        if !ended {
            return Err(ElfError::Bounds);
        }
        let get = |key: u64| {
            tags.iter()
                .flatten()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| *v)
        };
        let pointer = |tag| -> Result<u64, ElfError> {
            get(tag)
                .ok_or(ElfError::Bounds)?
                .checked_add(image.bias)
                .ok_or(ElfError::Bounds)
        };
        for (tag, slot) in [(12, &mut r.init), (13, &mut r.fini)] {
            if get(tag).is_some_and(|v| v != 0) {
                let address = pointer(tag)?;
                if !image.executable(address) {
                    return Err(ElfError::Permissions);
                }
                *slot = Some(address);
            }
        }
        for (index, tag, size_tag) in [(0, 32, 33), (1, 25, 27), (2, 26, 28)] {
            match (get(tag), get(size_tag)) {
                (None | Some(0), None | Some(0)) => {}
                (Some(_), Some(bytes)) if bytes > 0 && bytes.is_multiple_of(8) && bytes <= 256 => {
                    let address = pointer(tag)?;
                    if !image.contains(address, bytes as usize, false) {
                        return Err(ElfError::Bounds);
                    }
                    r.arrays[index] = Some((address, bytes as usize / 8));
                }
                _ => return Err(ElfError::Bounds),
            }
        }
        if let Some(size) = get(10) {
            let size = usize::try_from(size).map_err(|_| ElfError::Bounds)?;
            let p = pointer(5)?;
            image.file(p, size)?;
            r.strings = Some((p, size));
        }
        if let Some(hash) = get(4) {
            let at = hash.checked_add(image.bias).ok_or(ElfError::Bounds)?;
            let header = image.file(at, 8)?;
            let buckets = word(header, 0, 4)?;
            let count = word(header, 4, 4)?;
            if count == 0 || count > 256 || buckets > 256 {
                return Err(ElfError::Capacity);
            }
            image.file(at, 8 + (buckets + count) as usize * 4)?;
            if get(11) != Some(24) {
                return Err(ElfError::Unsupported);
            }
            let p = pointer(6)?;
            image.file(p, count as usize * 24)?;
            r.symbols = Some((p, count as usize));
        } else if get(6).is_some() {
            return Err(ElfError::Unsupported);
        }
        for (ptr_tag, size_tag, slot) in [(7, 8, &mut r.rela), (23, 2, &mut r.plt)] {
            if let Some(size) = get(size_tag) {
                if size % 24 != 0 || size / 24 > budget.limit(ptr_tag)? {
                    return Err(ElfError::Bounds);
                }
                if ptr_tag == 7 && get(9) != Some(24) || ptr_tag == 23 && get(20) != Some(7) {
                    return Err(ElfError::Unsupported);
                }
                let p = pointer(ptr_tag)?;
                let bytes = image.file(p, size as usize)?;
                for entry in bytes.chunks_exact(24) {
                    budget.check_entry(entry)?;
                }
                *slot = Some((p, size as usize / 24));
            } else if get(ptr_tag).is_some() {
                return Err(ElfError::Bounds);
            }
        }
        for name in r.needed.iter().flatten() {
            let name = r.string(image, *name)?;
            if name.is_empty()
                || name.len() > 63
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            {
                return Err(ElfError::Unsupported);
            }
        }
        r.versions = Versions::parse(image, &r, get)?;
        if let Some((_, count)) = r.symbols {
            for i in 0..count {
                r.symbol(image, i)?;
            }
        }
        Ok(r)
    }
    pub fn string<'a>(&self, image: &Image<'a>, offset: u64) -> Result<&'a str, ElfError> {
        let (p, n) = self.strings.ok_or(ElfError::Bounds)?;
        let offset = usize::try_from(offset).map_err(|_| ElfError::Bounds)?;
        if offset >= n {
            return Err(ElfError::Bounds);
        }
        let bytes = image.file(p + offset as u64, n - offset)?;
        let end = bytes.iter().position(|b| *b == 0).ok_or(ElfError::Bounds)?;
        core::str::from_utf8(&bytes[..end]).map_err(|_| ElfError::Header)
    }
    pub fn symbol<'a>(&self, image: &Image<'a>, index: usize) -> Result<Symbol<'a>, ElfError> {
        let (p, n) = self.symbols.ok_or(ElfError::Bounds)?;
        if index >= n {
            return Err(ElfError::Bounds);
        }
        let bytes = image.file(p + index as u64 * 24, 24)?;
        let s = Symbol {
            name: self.string(image, word(bytes, 0, 4)?)?,
            binding: bytes[4] >> 4,
            kind: bytes[4] & 15,
            visibility: bytes[5] & 3,
            section: word(bytes, 6, 2)? as u16,
            value: word(bytes, 8, 8)?,
            size: word(bytes, 16, 8)?,
            version: self
                .versions
                .symbol(image, self, index, word(bytes, 6, 2)? != 0)?,
        };
        if s.binding > 2
            || ![0, 1, 2, 3, 6, 10].contains(&s.kind)
            || (s.section >= 0xff00 && s.section != 0xfff1)
        {
            return Err(ElfError::Unsupported);
        }
        if s.section != 0 && s.section != 0xfff1 {
            if s.kind == 10
                && !image.executable(image.bias.checked_add(s.value).ok_or(ElfError::Bounds)?)
            {
                return Err(ElfError::Permissions);
            }
            if s.kind == 6 {
                let tls = image.tls.ok_or(ElfError::Bounds)?;
                if s.value.checked_add(s.size).is_none_or(|e| e > tls.memory) {
                    return Err(ElfError::Bounds);
                }
            } else if !image.contains(
                image.bias.checked_add(s.value).ok_or(ElfError::Bounds)?,
                s.size.max(1) as usize,
                false,
            ) {
                return Err(ElfError::Bounds);
            }
        }
        Ok(s)
    }
}
pub(super) struct Symbol<'a> {
    pub name: &'a str,
    pub binding: u8,
    pub kind: u8,
    pub visibility: u8,
    pub section: u16,
    pub value: u64,
    pub size: u64,
    pub version: Version<'a>,
}
