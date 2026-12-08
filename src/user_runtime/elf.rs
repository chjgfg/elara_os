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
#[derive(Clone, Copy, Debug)]
pub struct Special {
    pub address: u64,
    pub offset: usize,
    pub bytes: usize,
    pub memory: u64,
    pub align: u64,
}
pub struct Image<'a> {
    pub(super) bytes: &'a [u8],
    segments: [Option<Segment>; MAX_SEGMENTS],
    pub entry: u64,
    pub bias: u64,
    pub tls: Option<Special>,
    pub relro: Option<Special>,
    pub interpreter: Option<&'a str>,
    pub headers: Option<ProgramHeaders>,
    pub(super) dynamic: super::dynamic::Dynamic,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgramHeaders {
    pub address: u64,
    pub count: usize,
}
/// Cooperative eager-link protocol: 1 = kernel linked, 2 = interpreter checked.
/// The kernel never treats the user-writable acknowledgement as authority.
pub const AT_ELARA_LINKER: u64 = 0x6000_0001;
pub(super) fn word(data: &[u8], at: usize, n: usize) -> Result<u64, ElfError> {
    let mut b = [0; 8];
    b[..n].copy_from_slice(
        data.get(at..at.checked_add(n).ok_or(ElfError::Bounds)?)
            .ok_or(ElfError::Bounds)?,
    );
    Ok(u64::from_le_bytes(b))
}
impl<'a> Image<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, ElfError> {
        Self::parse_at(
            bytes,
            USER_BASE,
            false,
            super::dynamic::RelocationBudget::Small,
        )
    }
    /// Service-side metadata preflight; final spawn/exec still requires an entry.
    pub(super) fn metadata(bytes: &'a [u8]) -> Result<Self, ElfError> {
        Self::parse(bytes).or_else(|_| Self::parse_library(bytes, USER_BASE))
    }
    pub fn parse_library(bytes: &'a [u8], bias: u64) -> Result<Self, ElfError> {
        let image = Self::parse_at(bytes, bias, true, super::dynamic::RelocationBudget::Small)?;
        if image.interpreter.is_some() {
            return Err(ElfError::Unsupported);
        }
        Ok(image)
    }
    pub fn parse_interpreter(bytes: &'a [u8], bias: u64) -> Result<Self, ElfError> {
        let image = Self::parse_at(bytes, bias, false, super::dynamic::RelocationBudget::Small)?;
        if image.interpreter.is_some() || image.needed().next().is_some() {
            return Err(ElfError::Unsupported);
        }
        Ok(image)
    }
    /// A bounded freestanding main, not a general larger dynamic-link ABI.
    #[cfg(feature = "large-exec")]
    pub(super) fn parse_large(bytes: &'a [u8]) -> Result<Self, ElfError> {
        if bytes.len() <= super::EXEC_BYTES || bytes.len() > super::large_exec::MAX_BYTES {
            return Err(ElfError::Capacity);
        }
        let image = Self::parse_at(
            bytes,
            USER_BASE,
            false,
            super::dynamic::RelocationBudget::LargeRelative,
        )?;
        if image.interpreter.is_some() || image.needed().next().is_some() {
            return Err(ElfError::Unsupported);
        }
        Ok(image)
    }
    fn parse_at(
        bytes: &'a [u8],
        base: u64,
        library: bool,
        relocation_budget: super::dynamic::RelocationBudget,
    ) -> Result<Self, ElfError> {
        let kind = word(bytes, 16, 2)?;
        if bytes.get(..7) != Some(&[127, 69, 76, 70, 2, 1, 1])
            || (kind != 2 && kind != 3)
            || (library && kind != 3)
            || word(bytes, 18, 2)? != 62
            || word(bytes, 20, 4)? != 1
            || word(bytes, 52, 2)? != 64
            || word(bytes, 54, 2)? != 56
        {
            return Err(ElfError::Header);
        }
        let bias = if kind == 3 { base } else { 0 };
        if !bias.is_multiple_of(PAGE_SIZE) {
            return Err(ElfError::Alignment);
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
            entry: word(bytes, 24, 8)?
                .checked_add(bias)
                .ok_or(ElfError::Bounds)?,
            bias,
            tls: None,
            relro: None,
            interpreter: None,
            headers: None,
            dynamic: super::dynamic::Dynamic::EMPTY,
        };
        let mut dynamic = None;
        let mut phdr = None;
        let mut seen_load = false;
        let mut loaded = 0;
        for i in 0..count {
            let p = offset + i * 56;
            let kind = word(bytes, p, 4)?;
            // Metadata never expands the authority of an underlying LOAD.
            match kind {
                0 | 4 => continue,
                3 => {
                    if seen_load || image.interpreter.is_some() || word(bytes, p + 4, 4)? & 1 != 0 {
                        return Err(ElfError::Unsupported);
                    }
                    let start =
                        usize::try_from(word(bytes, p + 8, 8)?).map_err(|_| ElfError::Bounds)?;
                    let n =
                        usize::try_from(word(bytes, p + 32, 8)?).map_err(|_| ElfError::Bounds)?;
                    if !(2..=super::PATH_BYTES).contains(&n) {
                        return Err(ElfError::Bounds);
                    }
                    let path = bytes
                        .get(start..start.checked_add(n).ok_or(ElfError::Bounds)?)
                        .ok_or(ElfError::Bounds)?;
                    if path[n - 1] != 0 {
                        return Err(ElfError::Header);
                    }
                    let path =
                        core::str::from_utf8(&path[..n - 1]).map_err(|_| ElfError::Header)?;
                    super::services::validate_path(path.as_bytes())
                        .map_err(|_| ElfError::Header)?;
                    image.interpreter = Some(path);
                    continue;
                }
                6 => {
                    if seen_load || phdr.is_some() {
                        return Err(ElfError::Unsupported);
                    }
                    if word(bytes, p + 8, 8)? != offset as u64
                        || word(bytes, p + 32, 8)? != (count * 56) as u64
                        || word(bytes, p + 40, 8)? != (count * 56) as u64
                    {
                        return Err(ElfError::Bounds);
                    }
                    phdr = Some(
                        word(bytes, p + 16, 8)?
                            .checked_add(bias)
                            .ok_or(ElfError::Bounds)?,
                    );
                    continue;
                }
                0x6474e551 if word(bytes, p + 4, 4)? & 1 == 0 => continue,
                2 | 7 | 0x6474e552 => {
                    if word(bytes, p + 4, 4)? & 1 != 0 {
                        return Err(ElfError::Unsupported);
                    }
                    let offset =
                        usize::try_from(word(bytes, p + 8, 8)?).map_err(|_| ElfError::Bounds)?;
                    let n =
                        usize::try_from(word(bytes, p + 32, 8)?).map_err(|_| ElfError::Bounds)?;
                    bytes
                        .get(offset..offset.checked_add(n).ok_or(ElfError::Bounds)?)
                        .ok_or(ElfError::Bounds)?;
                    let special = Special {
                        address: word(bytes, p + 16, 8)?
                            .checked_add(bias)
                            .ok_or(ElfError::Bounds)?,
                        offset,
                        bytes: n,
                        memory: word(bytes, p + 40, 8)?,
                        align: word(bytes, p + 48, 8)?.max(1),
                    };
                    if special.bytes as u64 > special.memory
                        || !special.align.is_power_of_two()
                        || !bias.is_multiple_of(special.align)
                    {
                        return Err(ElfError::Alignment);
                    }
                    let slot = match kind {
                        2 => &mut dynamic,
                        7 => &mut image.tls,
                        _ => &mut image.relro,
                    };
                    if slot.replace(special).is_some() {
                        return Err(ElfError::Overlap);
                    }
                    continue;
                }
                0x6474e550 => continue,
                1 => {
                    seen_load = true;
                }
                _ => return Err(ElfError::Unsupported),
            }
            let flags = word(bytes, p + 4, 4)?;
            if flags & !7 != 0 || flags & 4 == 0 || flags & 3 == 3 {
                return Err(ElfError::Permissions);
            }
            let file = word(bytes, p + 8, 8)?;
            let raw_address = word(bytes, p + 16, 8)?;
            let address = raw_address.checked_add(bias).ok_or(ElfError::Bounds)?;
            let size = word(bytes, p + 32, 8)?;
            let memory = word(bytes, p + 40, 8)?;
            let align = word(bytes, p + 48, 8)?;
            if align > 1
                && (!align.is_power_of_two()
                    || raw_address % align != file % align
                    || !bias.is_multiple_of(align))
            {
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
            if start < USER_BASE
                || end_page
                    > if base >= super::dload::DSO_BASE {
                        super::dload::DSO_END
                    } else {
                        IMAGE_END
                    }
            {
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
        if !library
            && !image.segments().any(|s| {
                s.permissions.execute
                    && image.entry >= s.address
                    && image.entry < s.address + s.bytes as u64
            })
        {
            return Err(ElfError::Entry);
        }
        if loaded == 0 {
            return Err(ElfError::Entry);
        }
        // Derive the table from file offsets in a readable LOAD, never from an
        // unchecked PT_PHDR address or coincidentally equal file contents.
        let mut headers = None;
        for s in image.segments() {
            if s.offset <= offset && offset + count * 56 <= s.offset + s.bytes {
                let address = s.address + (offset - s.offset) as u64;
                if phdr.is_none_or(|p| p == address) {
                    headers = Some(ProgramHeaders { address, count });
                    break;
                }
            }
        }
        image.headers = headers;
        if (phdr.is_some() || image.interpreter.is_some()) && image.headers.is_none() {
            return Err(ElfError::Bounds);
        }
        if let Some(tls) = image.tls {
            if tls.memory > PAGE_SIZE || tls.align > PAGE_SIZE {
                return Err(ElfError::Capacity);
            }
            if !tls.address.is_multiple_of(tls.align)
                || image.file(tls.address, tls.bytes)? != &bytes[tls.offset..tls.offset + tls.bytes]
            {
                return Err(ElfError::Alignment);
            }
            if !image.contains(tls.address, tls.memory as usize, false) {
                return Err(ElfError::Bounds);
            }
        }
        if let Some(relro) = image.relro {
            if !image.contains(relro.address, relro.memory as usize, true) {
                return Err(ElfError::Bounds);
            }
        }
        if let Some(d) = dynamic {
            image.dynamic = super::dynamic::Dynamic::parse(&image, d, relocation_budget)?;
        }
        Ok(image)
    }
    pub fn segments(&self) -> impl Iterator<Item = &Segment> {
        self.segments.iter().flatten()
    }
    pub(super) fn executable(&self, address: u64) -> bool {
        self.segments().any(|s| {
            s.permissions.execute && address >= s.address && address < s.address + s.memory_bytes
        })
    }
    pub fn data(&self, segment: &Segment) -> &[u8] {
        &self.bytes[segment.offset..segment.offset + segment.bytes]
    }
    pub(super) fn contains(&self, address: u64, bytes: usize, write: bool) -> bool {
        address.checked_add(bytes as u64).is_some_and(|end| {
            self.segments().any(|s| {
                address >= s.address
                    && end <= s.address + s.memory_bytes
                    && (!write || s.permissions.write)
            })
        })
    }
    pub(super) fn file(&self, address: u64, n: usize) -> Result<&'a [u8], ElfError> {
        let s = self
            .segments()
            .find(|s| {
                address >= s.address
                    && address
                        .checked_add(n as u64)
                        .is_some_and(|e| e <= s.address + s.bytes as u64)
            })
            .ok_or(ElfError::Bounds)?;
        let at = s.offset + (address - s.address) as usize;
        Ok(&self.bytes[at..at + n])
    }
    pub fn needed(&self) -> impl Iterator<Item = Result<&'a str, ElfError>> + '_ {
        self.dynamic
            .needed
            .iter()
            .flatten()
            .map(|n| self.dynamic.string(self, *n))
    }
}
/// argc/argv/envp/auxv on a 16-byte aligned initial stack (strings bounded to 3KiB).
pub struct Stack {
    pub bytes: [u8; 4096],
    pub pointer: u64,
}
impl Stack {
    pub fn build(args: &[&[u8]], env: &[&[u8]], entry: u64) -> Result<Self, ElfError> {
        Self::with_aux(args, env, entry, &[])
    }
    pub(super) fn with_aux(
        args: &[&[u8]],
        env: &[&[u8]],
        entry: u64,
        aux: &[(u64, u64)],
    ) -> Result<Self, ElfError> {
        let mut stack = Self {
            bytes: [0; 4096],
            pointer: 0,
        };
        stack.initialize(args, env, entry, aux)?;
        Ok(stack)
    }
    /// Fill the caller's storage without returning additional 4 KiB temporaries.
    pub(super) fn initialize(
        &mut self,
        args: &[&[u8]],
        env: &[&[u8]],
        entry: u64,
        aux: &[(u64, u64)],
    ) -> Result<(), ElfError> {
        if args.len() + env.len() > 32 {
            return Err(ElfError::Arguments);
        }
        self.bytes.fill(0);
        self.pointer = 0;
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
            self.bytes[cursor..cursor + s.len()].copy_from_slice(s);
            pointers[i] = USER_END - 4096 + cursor as u64;
        }
        let words = 1 + args.len() + 1 + env.len() + 1 + 6 + aux.len() * 2;
        cursor = cursor.checked_sub(words * 8).ok_or(ElfError::Arguments)? & !15;
        let mut at = cursor;
        let mut put = |v: u64| {
            self.bytes[at..at + 8].copy_from_slice(&v.to_le_bytes());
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
        for v in [6, PAGE_SIZE, 9, entry] {
            put(v);
        }
        for &(kind, value) in aux {
            put(kind);
            put(value);
        }
        put(0);
        put(0);
        self.pointer = USER_END - 4096 + cursor as u64;
        Ok(())
    }
}
