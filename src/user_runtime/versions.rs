//! Bounded GNU/SysV ELF symbol versions; no unversioned compatibility fallback.
use super::dynamic::Dynamic;
use super::elf::word;
use super::{ElfError, Image};

pub(super) const VERSYM: u64 = 0x6ffffff0;
pub(super) const VERDEF: u64 = 0x6ffffffc;
pub(super) const VERDEFNUM: u64 = 0x6ffffffd;
pub(super) const VERNEED: u64 = 0x6ffffffe;
pub(super) const VERNEEDNUM: u64 = 0x6fffffff;
const LIMIT: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Version<'a> {
    Local,
    Global,
    Named {
        name: &'a str,
        hash: u32,
        hidden: bool,
    },
}
impl Version<'_> {
    pub fn accepts(self, definition: Self) -> bool {
        match (self, definition) {
            (Self::Global, Self::Global | Self::Named { hidden: false, .. }) => true,
            (
                Self::Named { name, hash, .. },
                Self::Named {
                    name: n, hash: h, ..
                },
            ) => name == n && hash == h,
            _ => false,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Versions {
    symbols: Option<u64>,
    definitions: Option<(u64, usize)>,
    needs: Option<(u64, usize)>,
}
pub(super) struct Record<'a> {
    index: u16,
    pub name: &'a str,
    pub hash: u32,
    pub file: Option<&'a str>,
    pub weak: bool,
    base: bool,
}
impl Versions {
    pub fn symbol_table(&self) -> Option<u64> {
        self.symbols
    }
    pub const EMPTY: Self = Self {
        symbols: None,
        definitions: None,
        needs: None,
    };

    pub fn parse(
        image: &Image<'_>,
        dynamic: &Dynamic,
        get: impl Fn(u64) -> Option<u64>,
    ) -> Result<Self, ElfError> {
        let table = |pointer, number| -> Result<Option<(u64, usize)>, ElfError> {
            match (get(pointer), get(number)) {
                (None, None) => Ok(None),
                (Some(p), Some(n)) if n > 0 && n <= LIMIT as u64 => {
                    let address = p.checked_add(image.bias).ok_or(ElfError::Bounds)?;
                    if !address.is_multiple_of(4) {
                        return Err(ElfError::Alignment);
                    }
                    Ok(Some((address, n as usize)))
                }
                _ => Err(ElfError::Bounds),
            }
        };
        let symbols = if let Some(p) = get(VERSYM) {
            let p = p.checked_add(image.bias).ok_or(ElfError::Bounds)?;
            if !p.is_multiple_of(2) {
                return Err(ElfError::Alignment);
            }
            let (_, count) = dynamic.symbols.ok_or(ElfError::Bounds)?;
            image.file(p, count * 2)?;
            Some(p)
        } else {
            None
        };
        let result = Self {
            symbols,
            definitions: table(VERDEF, VERDEFNUM)?,
            needs: table(VERNEED, VERNEEDNUM)?,
        };
        if symbols.is_none() && (result.definitions.is_some() || result.needs.is_some()) {
            return Err(ElfError::Bounds);
        }
        let mut indices = [0u16; LIMIT];
        let mut count = 0;
        // 32 headers + 64 auxiliaries + the separate VERSYM span.
        let mut spans = [(0u64, 0u64); LIMIT * 3 + 1];
        let mut used = 0;
        let mut region = |start: u64, size: usize| {
            let end = start.checked_add(size as u64).ok_or(ElfError::Bounds)?;
            if used == spans.len() {
                return Err(ElfError::Capacity);
            }
            if spans[..used].iter().any(|(a, b)| start < *b && *a < end) {
                return Err(ElfError::Overlap);
            }
            spans[used] = (start, end);
            used += 1;
            Ok(())
        };
        if let Some(p) = symbols {
            region(p, dynamic.symbols.ok_or(ElfError::Bounds)?.1 * 2)?;
        }
        result.walk(
            image,
            dynamic,
            |r| {
                if count == LIMIT {
                    return Err(ElfError::Capacity);
                }
                if indices[..count].contains(&r.index) {
                    return Err(ElfError::Overlap);
                }
                indices[count] = r.index;
                count += 1;
                Ok(())
            },
            region,
        )?;
        Ok(result)
    }

    // Positive, aligned offsets and exact termination forbid cycles and count
    // truncation. Headers may precede all auxiliaries (as emitted by LLD);
    // parse separately checks actual occupied spans, not enclosing intervals.
    fn next(at: u64, offset: u64, minimum: u64, more: bool) -> Result<u64, ElfError> {
        if more {
            if offset < minimum || !offset.is_multiple_of(4) {
                return Err(ElfError::Bounds);
            }
            at.checked_add(offset).ok_or(ElfError::Bounds)
        } else if offset == 0 {
            Ok(at)
        } else {
            Err(ElfError::Bounds)
        }
    }

    pub fn records<'a>(
        self,
        image: &Image<'a>,
        dynamic: &Dynamic,
        visit: impl FnMut(Record<'a>) -> Result<(), ElfError>,
    ) -> Result<(), ElfError> {
        self.walk(image, dynamic, visit, |_, _| Ok(()))
    }

    fn walk<'a>(
        self,
        image: &Image<'a>,
        dynamic: &Dynamic,
        mut visit: impl FnMut(Record<'a>) -> Result<(), ElfError>,
        mut region: impl FnMut(u64, usize) -> Result<(), ElfError>,
    ) -> Result<(), ElfError> {
        let name = |offset| -> Result<&'a str, ElfError> {
            let s = dynamic.string(image, offset)?;
            if s.is_empty() {
                return Err(ElfError::Header);
            }
            Ok(s)
        };
        let mut auxiliary = 0;
        for (definition, table) in [(true, self.definitions), (false, self.needs)] {
            let Some((mut at, count)) = table else {
                continue;
            };
            for i in 0..count {
                let size = if definition { 20 } else { 16 };
                let b = image.file(at, size)?;
                region(at, size)?;
                if word(b, 0, 2)? != 1 {
                    return Err(ElfError::Unsupported);
                }
                let n = word(b, if definition { 6 } else { 2 }, 2)? as usize;
                auxiliary += n;
                if n == 0 || auxiliary > LIMIT * 2 {
                    return Err(ElfError::Capacity);
                }
                let offset = word(b, if definition { 12 } else { 8 }, 4)?;
                let mut aux = Self::next(at, offset, size as u64, true)?;
                let file = if definition {
                    None
                } else {
                    let file = name(word(b, 4, 4)?)?;
                    let mut authorized = false;
                    for offset in dynamic.needed.iter().flatten() {
                        authorized |= dynamic.string(image, *offset)? == file;
                    }
                    if !authorized {
                        return Err(ElfError::Unsupported);
                    }
                    Some(file)
                };
                for j in 0..n {
                    let width = if definition { 8 } else { 16 };
                    let a = image.file(aux, width)?;
                    region(aux, width)?;
                    let version = name(word(a, if definition { 0 } else { 8 }, 4)?)?;
                    if !definition || j == 0 {
                        let flags = word(
                            if definition { b } else { a },
                            if definition { 2 } else { 4 },
                            2,
                        )?;
                        let index = word(
                            if definition { b } else { a },
                            if definition { 4 } else { 6 },
                            2,
                        )? as u16;
                        let hash = word(
                            if definition { b } else { a },
                            if definition { 8 } else { 0 },
                            4,
                        )? as u32;
                        let base = definition && flags & 1 != 0;
                        if flags & !(if definition { 3 } else { 2 }) != 0
                            || index >= 0x8000
                            || if base { index != 1 } else { index < 2 }
                            || hash != elf_hash(version)
                        {
                            return Err(ElfError::Header);
                        }
                        visit(Record {
                            index,
                            name: version,
                            hash,
                            file,
                            weak: flags & 2 != 0,
                            base,
                        })?;
                    }
                    aux = Self::next(aux, word(a, width - 4, 4)?, width as u64, j + 1 < n)?;
                }
                at = Self::next(at, word(b, size - 4, 4)?, size as u64, i + 1 < count)?;
            }
        }
        Ok(())
    }

    pub fn symbol<'a>(
        self,
        image: &Image<'a>,
        dynamic: &Dynamic,
        index: usize,
        defined: bool,
    ) -> Result<Version<'a>, ElfError> {
        let Some(p) = self.symbols else {
            return Ok(Version::Global);
        };
        let raw = word(image.file(p + index as u64 * 2, 2)?, 0, 2)? as u16;
        let id = raw & 0x7fff;
        if id < 2 {
            if raw & 0x8000 != 0 {
                return Err(ElfError::Header);
            }
            return Ok(if id == 0 {
                Version::Local
            } else {
                Version::Global
            });
        }
        let mut result = None;
        self.records(image, dynamic, |r| {
            if r.index == id {
                if r.file.is_none() != defined || r.base {
                    return Err(ElfError::Header);
                }
                result = Some(Version::Named {
                    name: r.name,
                    hash: r.hash,
                    hidden: raw & 0x8000 != 0,
                });
            }
            Ok(())
        })?;
        result.ok_or(ElfError::Bounds)
    }

    pub fn defines(self, image: &Image<'_>, name: &str, hash: u32) -> Result<bool, ElfError> {
        let mut found = false;
        self.records(image, &image.dynamic, |r| {
            found |= r.file.is_none() && !r.base && r.name == name && r.hash == hash;
            Ok(())
        })?;
        Ok(found)
    }
}

pub(super) fn elf_hash(s: &str) -> u32 {
    let mut hash = 0u32;
    for byte in s.bytes() {
        hash = (hash << 4).wrapping_add(byte as u32);
        let high = hash & 0xf0000000;
        hash ^= high >> 24;
        hash &= !high;
    }
    hash
}
