//! Bounded, eager SysV ELF64 linker with an isolated cooperative interpreter.
use super::elf::{word, IMAGE_END, USER_BASE};
use super::versions::Version;
use super::{ElfError, Image};
use crate::memory::{Backend, MemoryManager, Permissions, Source, SpaceId, PAGE_SIZE};
use core::array;

pub const LIBRARIES: usize = 4;
pub const LIBRARY_WINDOW: u64 = 0x10_0000;
pub const INTERPRETER_BASE: u64 = USER_BASE + 5 * LIBRARY_WINDOW;
pub const TLS_BASE: u64 = IMAGE_END;
pub const TLS_POINTER: u64 = TLS_BASE + PAGE_SIZE;

#[derive(Clone, Copy)]
pub struct Library<'a> {
    pub name: &'a str,
    pub bytes: &'a [u8],
}
#[derive(Clone, Copy)]
pub struct Interpreter<'a> {
    pub path: &'a str,
    pub bytes: &'a [u8],
}
/// Snapshots remain borrowed from one authorized service for the entire load.
pub struct ExecutableSet<'a> {
    pub main: &'a [u8],
    pub libraries: [Option<Library<'a>>; LIBRARIES],
    pub interpreter: Option<Interpreter<'a>>,
}
impl<'a> ExecutableSet<'a> {
    pub fn single(main: &'a [u8]) -> Self {
        Self {
            main,
            libraries: [None; LIBRARIES],
            interpreter: None,
        }
    }
    pub fn bytes(&self) -> usize {
        self.main.len()
            + self
                .libraries
                .iter()
                .flatten()
                .map(|l| l.bytes.len())
                .sum::<usize>()
            + self.interpreter.map_or(0, |i| i.bytes.len())
    }
}
#[derive(Clone, Copy)]
pub(super) struct Name {
    bytes: [u8; 64],
    len: usize,
}
impl Name {
    pub const EMPTY: Self = Self {
        bytes: [0; 64],
        len: 0,
    };
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len]).expect("validated ELF name")
    }
    pub fn path(&self) -> ([u8; 69], usize) {
        let mut path = [0; 69];
        path[..5].copy_from_slice(b"/lib/");
        path[5..5 + self.len].copy_from_slice(&self.bytes[..self.len]);
        (path, 5 + self.len)
    }
}
/// Breadth-first, de-duplicated dependency order, including transitive/cyclic edges.
pub(super) fn dependencies(
    image: &Image<'_>,
    names: &mut [Name; LIBRARIES],
    count: &mut usize,
) -> Result<(), ElfError> {
    for name in image.needed() {
        let name = name?;
        if names[..*count].iter().any(|n| n.as_str() == name) {
            continue;
        }
        if *count == LIBRARIES {
            return Err(ElfError::Capacity);
        }
        let mut n = Name::EMPTY;
        n.bytes[..name.len()].copy_from_slice(name.as_bytes());
        n.len = name.len();
        names[*count] = n;
        *count += 1;
    }
    Ok(())
}

pub(super) struct LinkPlan<'a> {
    images: [Option<Image<'a>>; LIBRARIES + 2],
    tls_offsets: [i64; LIBRARIES + 2],
    tls: bool,
    interpreter: Option<usize>,
    module_base: usize,
    tls_used: u64,
}
impl<'a> LinkPlan<'a> {
    pub fn new(set: &'a ExecutableSet<'a>) -> Result<Self, ElfError> {
        Self::at(set, USER_BASE, LIBRARY_WINDOW, 0, 0)
    }
    #[cfg(feature = "large-exec")]
    #[inline(never)]
    pub(super) fn large_single(
        set: &'a ExecutableSet<'a>,
        snapshot_pages: usize,
        page_limit: usize,
    ) -> Result<Self, ElfError> {
        if set.main.len() <= super::EXEC_BYTES
            || set.main.len() > super::large_exec::MAX_BYTES
            || set.libraries.iter().any(Option::is_some)
            || set.interpreter.is_some()
            || snapshot_pages != set.main.len().div_ceil(PAGE_SIZE as usize)
        {
            return Err(ElfError::Capacity);
        }
        // The original parser, dependency, relocation and W^X gates all run.
        // Missing NEEDED/interpreter snapshots fail normally in at_bounded.
        Self::at_bounded(
            set,
            USER_BASE,
            LIBRARY_WINDOW,
            0,
            0,
            (
                super::large_exec::MAX_BYTES,
                super::large_exec::MAX_BYTES,
                Some((snapshot_pages, page_limit)),
            ),
        )
    }
    pub fn at(
        set: &'a ExecutableSet<'a>,
        base: u64,
        window: u64,
        module_base: usize,
        used: u64,
    ) -> Result<Self, ElfError> {
        Self::at_bounded(
            set,
            base,
            window,
            module_base,
            used,
            (super::EXEC_BYTES, super::EXEC_SET_BYTES, None),
        )
    }
    fn at_bounded(
        set: &'a ExecutableSet<'a>,
        base: u64,
        window: u64,
        module_base: usize,
        used: u64,
        limits: (usize, usize, Option<(usize, usize)>),
    ) -> Result<Self, ElfError> {
        if set.bytes() > limits.1
            || set.main.len() > limits.0
            || set
                .libraries
                .iter()
                .flatten()
                .any(|l| l.bytes.len() > super::EXEC_BYTES)
            || set
                .interpreter
                .is_some_and(|i| i.bytes.len() > super::EXEC_BYTES)
        {
            return Err(ElfError::Capacity);
        }
        let mut p = Self {
            images: array::from_fn(|_| None),
            tls_offsets: [0; LIBRARIES + 2],
            tls: false,
            interpreter: None,
            module_base,
            tls_used: used,
        };
        p.images[0] = Some(if module_base == 0 {
            #[cfg(feature = "large-exec")]
            let image = if set.main.len() > super::EXEC_BYTES {
                Image::parse_large(set.main)?
            } else {
                Image::parse(set.main)?
            };
            #[cfg(not(feature = "large-exec"))]
            let image = Image::parse(set.main)?;
            image
        } else {
            Image::parse_library(set.main, base)?
        });
        let mut names = [Name::EMPTY; LIBRARIES];
        let mut count = 0;
        dependencies(p.image(0), &mut names, &mut count)?;
        let mut at = 0;
        while at < count {
            let mut found = set
                .libraries
                .iter()
                .flatten()
                .filter(|l| l.name == names[at].as_str());
            let library = found.next().ok_or(ElfError::Unsupported)?;
            if found.next().is_some() {
                return Err(ElfError::Overlap);
            }
            let image = Image::parse_library(library.bytes, base + (at as u64 + 1) * window)?;
            dependencies(&image, &mut names, &mut count)?;
            p.images[at + 1] = Some(image);
            at += 1;
        }
        // Supplied-but-unrequested snapshots are rejected, never mapped incidentally.
        if set.libraries.iter().flatten().count() != count {
            return Err(ElfError::Unsupported);
        }
        match (p.image(0).interpreter, set.interpreter) {
            (None, None) => {}
            (Some(path), Some(interpreter)) if path == interpreter.path => {
                let index = count + 1;
                p.images[index] = Some(Image::parse_interpreter(
                    interpreter.bytes,
                    INTERPRETER_BASE,
                )?);
                p.interpreter = Some(index);
            }
            _ => return Err(ElfError::Unsupported),
        }
        // Check every declared strong version, including ones without relocations,
        // against its named authorized dependency before allocating anything.
        for image in p.images[..=count].iter().flatten() {
            image
                .dynamic
                .versions
                .records(image, &image.dynamic, |requirement| {
                    let Some(file) = requirement.file else {
                        return Ok(());
                    };
                    let owner = names[..count]
                        .iter()
                        .position(|n| n.as_str() == file)
                        .ok_or(ElfError::Unsupported)?
                        + 1;
                    let provider = p.image(owner);
                    if !requirement.weak
                        && !provider.dynamic.versions.defines(
                            provider,
                            requirement.name,
                            requirement.hash,
                        )?
                    {
                        return Err(ElfError::Unsupported);
                    }
                    Ok(())
                })?;
        }
        let mut used = used;
        let total = count + 1 + usize::from(p.interpreter.is_some());
        for i in 0..total {
            let image = p.image(i);
            for s in image.segments() {
                if module_base != 0
                    && (s.start < base + i as u64 * window
                        || s.start + s.pages as u64 * PAGE_SIZE > base + (i as u64 + 1) * window)
                {
                    return Err(ElfError::Capacity);
                }
                for other in p.images[..i].iter().flatten().flat_map(Image::segments) {
                    if s.start < other.start + other.pages as u64 * PAGE_SIZE
                        && other.start < s.start + s.pages as u64 * PAGE_SIZE
                    {
                        return Err(ElfError::Overlap);
                    }
                }
            }
            if let Some(tls) = image.tls {
                // Variant II: first module ends at TP; later modules extend downward.
                used = used.checked_add(tls.memory).ok_or(ElfError::Bounds)?;
                used = used.checked_add(tls.align - 1).ok_or(ElfError::Bounds)? & !(tls.align - 1);
                if used > PAGE_SIZE {
                    return Err(ElfError::Capacity);
                }
                p.tls_offsets[i] = -(used as i64);
                p.tls = true;
            }
        }
        p.tls_used = used;
        // Resolve and range-check EVERY relocation before allocating a process.
        for i in 0..total {
            p.relocations(i, |_, _, _| Ok(()), |_| Ok(()))?;
        }
        // Validate the original snapshot plus image commitment in the same
        // construction frame; returning and rewrapping this plan retains large
        // temporary copies on a bounded kernel trap stack.
        if let Some((snapshot_pages, page_limit)) = limits.2 {
            let mut pages = snapshot_pages
                .checked_add(super::STACK_PAGES)
                .ok_or(ElfError::Capacity)?;
            if p.tls {
                pages = pages.checked_add(2).ok_or(ElfError::Capacity)?;
            }
            for segment in p.images.iter().flatten().flat_map(Image::segments) {
                pages = pages.checked_add(segment.pages).ok_or(ElfError::Capacity)?;
            }
            if pages > page_limit {
                return Err(ElfError::Capacity);
            }
        }
        Ok(p)
    }
    fn image(&self, i: usize) -> &Image<'a> {
        self.images[i].as_ref().expect("linked image")
    }
    pub(super) fn image_identity(&self) -> [u8; 32] {
        super::image_identity::sha256(self.image(0).bytes)
    }
    pub fn entry(&self) -> u64 {
        self.image(self.interpreter.unwrap_or(0)).entry
    }
    pub(super) fn initialize_stack(
        &self,
        stack: &mut super::Stack,
        args: &[&[u8]],
        env: &[&[u8]],
    ) -> Result<(), ElfError> {
        let main = self.image(0);
        if let Some(index) = self.interpreter {
            let headers = main.headers.ok_or(ElfError::Bounds)?;
            stack.initialize(
                args,
                env,
                main.entry,
                &[
                    (3, headers.address),
                    (4, 56),
                    (5, headers.count as u64),
                    (7, self.image(index).bias),
                    (super::elf::AT_ELARA_LINKER, 1),
                ],
            )
        } else {
            stack.initialize(args, env, main.entry, &[])
        }
    }
    pub fn tls(&self) -> u64 {
        if self.tls {
            TLS_POINTER
        } else {
            0
        }
    }
    fn resolve(
        &self,
        from: usize,
        index: usize,
    ) -> Result<(usize, super::dynamic::Symbol<'a>), ElfError> {
        let image = self.image(from);
        let requested = image.dynamic.symbol(image, index)?;
        if requested.binding == 0
            || requested.visibility != 0
            || requested.version == Version::Local
        {
            return if requested.section != 0 {
                Ok((from, requested))
            } else {
                Err(ElfError::Unsupported)
            };
        }
        let mut weak = None;
        for (i, image) in self
            .images
            .iter()
            .enumerate()
            .filter_map(|(i, p)| p.as_ref().map(|p| (i, p)))
        {
            // Interpreter exports and imports form a separate, self-only scope.
            if (self.interpreter == Some(from)) != (self.interpreter == Some(i)) {
                continue;
            }
            let n = image.dynamic.symbols.map_or(0, |(_, n)| n);
            for symbol in 1..n {
                let s = image.dynamic.symbol(image, symbol)?;
                if s.name == requested.name
                    && s.section != 0
                    && s.binding != 0
                    && (s.visibility == 0 || s.visibility == 3)
                    && requested.version.accepts(s.version)
                {
                    if s.kind != requested.kind
                        && requested.kind != 0
                        && !(requested.kind == 2 && s.kind == 10)
                    {
                        return Err(ElfError::Unsupported);
                    }
                    if s.binding == 1 {
                        return Ok((i, s));
                    }
                    if weak.is_none() {
                        weak = Some((i, s));
                    }
                }
            }
        }
        if let Some(w) = weak {
            return Ok(w);
        }
        // Undefined weak symbols resolve to absolute zero, except TLS (no module).
        if requested.section == 0 && requested.binding == 2 && requested.kind != 6 {
            return Ok((
                from,
                super::dynamic::Symbol {
                    value: 0,
                    section: 0xfff1,
                    ..requested
                },
            ));
        }
        Err(ElfError::Unsupported)
    }
    fn relocations(
        &self,
        i: usize,
        mut apply: impl FnMut(u64, [u8; 8], usize) -> Result<(), ElfError>,
        mut defer: impl FnMut(super::lifecycle::Fixup) -> Result<(), ElfError>,
    ) -> Result<(), ElfError> {
        let image = self.image(i);
        for (address, count) in [image.dynamic.rela, image.dynamic.plt]
            .into_iter()
            .flatten()
        {
            for n in 0..count {
                let data = image.file(address + n as u64 * 24, 24)?;
                let info = word(data, 8, 8)?;
                let kind = info as u32;
                if kind == 0 {
                    continue;
                }
                let target = word(data, 0, 8)?
                    .checked_add(image.bias)
                    .ok_or(ElfError::Bounds)?;
                let width = match kind {
                    1 | 6 | 7 | 8 | 16 | 17 | 18 | 37 => 8,
                    2 | 10 | 11 => 4,
                    _ => return Err(ElfError::Unsupported),
                };
                if !image.contains(target, width, true) {
                    return Err(ElfError::Permissions);
                }
                let addend = word(data, 16, 8)? as i64 as i128;
                let symbol = (info >> 32) as usize;
                if kind == 37 {
                    let resolver =
                        u64::try_from(image.bias as i128 + addend).map_err(|_| ElfError::Bounds)?;
                    if symbol != 0 || !image.executable(resolver) {
                        return Err(ElfError::Permissions);
                    }
                    defer(super::lifecycle::Fixup {
                        resolver,
                        target,
                        addend: 0,
                    })?;
                    continue;
                }
                let value = if kind == 8 {
                    if symbol != 0 {
                        return Err(ElfError::Unsupported);
                    }
                    image.bias as i128 + addend
                } else {
                    let (owner, s) = if symbol == 0 && [16, 17, 18].contains(&kind) {
                        (
                            i,
                            super::dynamic::Symbol {
                                name: "",
                                binding: 0,
                                kind: 6,
                                visibility: 0,
                                section: 1,
                                value: 0,
                                size: 0,
                                version: Version::Global,
                            },
                        )
                    } else {
                        self.resolve(i, symbol)?
                    };
                    let address = if s.section == 0xfff1 {
                        s.value as i128
                    } else {
                        self.image(owner).bias as i128 + s.value as i128
                    };
                    if s.kind == 10 {
                        if ![1, 6, 7].contains(&kind) {
                            return Err(ElfError::Unsupported);
                        }
                        defer(super::lifecycle::Fixup {
                            resolver: u64::try_from(address).map_err(|_| ElfError::Bounds)?,
                            target,
                            addend: if kind == 1 { addend as i64 } else { 0 },
                        })?;
                        continue;
                    }
                    match kind {
                        1 | 10 | 11 => {
                            if s.kind == 6 {
                                return Err(ElfError::Unsupported);
                            }
                            address + addend
                        }
                        2 => {
                            if s.kind == 6 {
                                return Err(ElfError::Unsupported);
                            }
                            address + addend - target as i128
                        }
                        6 | 7 => {
                            if s.kind == 6 {
                                return Err(ElfError::Unsupported);
                            }
                            address
                        }
                        16..=18 => {
                            if s.kind != 6 || self.image(owner).tls.is_none() {
                                return Err(ElfError::Unsupported);
                            }
                            match kind {
                                16 => (self.module_base + owner) as i128 + 1,
                                17 => s.value as i128 + addend,
                                _ => self.tls_offsets[owner] as i128 + s.value as i128 + addend,
                            }
                        }
                        _ => return Err(ElfError::Unsupported),
                    }
                };
                let bits = match kind {
                    2 | 11 => i32::try_from(value).map_err(|_| ElfError::Bounds)? as u32 as u64,
                    10 => u32::try_from(value).map_err(|_| ElfError::Bounds)? as u64,
                    17 | 18 => i64::try_from(value).map_err(|_| ElfError::Bounds)? as u64,
                    _ => u64::try_from(value).map_err(|_| ElfError::Bounds)?,
                };
                apply(target, bits.to_le_bytes(), width)?;
            }
        }
        Ok(())
    }
    pub fn load<B: Backend, const F: usize, const V: usize, const M: usize, const C: usize>(
        &self,
        memory: &mut MemoryManager<B, F, V, M, C>,
        space: SpaceId,
    ) -> Result<(), super::Error> {
        for image in self.images.iter().flatten() {
            for s in image.segments() {
                memory.map(
                    space,
                    s.start,
                    s.pages,
                    Permissions::WRITE,
                    Source::Anonymous,
                )?;
                memory.write(space, s.address, image.data(s))?;
            }
        }
        for i in 0..self.images.iter().flatten().count() {
            let mut failure = None;
            self.relocations(
                i,
                |address, bytes, n| {
                    if let Err(e) = memory.write(space, address, &bytes[..n]) {
                        failure = Some(e);
                        return Err(ElfError::Bounds);
                    }
                    Ok(())
                },
                |_| Ok(()),
            )
            .map_err(|e| failure.map_or(super::Error::Elf(e), super::Error::Copy))?;
        }
        if self.tls {
            if self.module_base == 0 {
                memory.map(space, TLS_BASE, 2, Permissions::WRITE, Source::Anonymous)?;
            }
            // TCB self pointer, DTV pointer, then generation/length and (address,static) pairs.
            memory.write(space, TLS_POINTER, &TLS_POINTER.to_le_bytes())?;
            memory.write(space, TLS_POINTER + 8, &(TLS_POINTER + 32).to_le_bytes())?;
            memory.write(space, TLS_POINTER + 32, &1u64.to_le_bytes())?;
            for (i, image) in self
                .images
                .iter()
                .enumerate()
                .filter_map(|(i, p)| p.as_ref().map(|p| (i, p)))
            {
                if let Some(tls) = image.tls {
                    let start = (TLS_POINTER as i64 + self.tls_offsets[i]) as u64;
                    let zero = [0; 256];
                    for offset in (0..tls.memory as usize).step_by(zero.len()) {
                        let n = zero.len().min(tls.memory as usize - offset);
                        memory.write(space, start + offset as u64, &zero[..n])?;
                    }
                    memory.write(
                        space,
                        start,
                        &image.bytes[tls.offset..tls.offset + tls.bytes],
                    )?;
                    memory.write(
                        space,
                        TLS_POINTER + 48 + (self.module_base as u64 + i as u64 + 1) * 16,
                        &start.to_le_bytes(),
                    )?;
                    memory.write(
                        space,
                        TLS_POINTER + 56 + (self.module_base as u64 + i as u64 + 1) * 16,
                        &tls.memory.to_le_bytes(),
                    )?;
                }
            }
        }
        for image in self.images.iter().flatten() {
            for s in image.segments() {
                memory.protect(space, s.start, s.permissions)?;
            }
            if let Some(r) = image.relro.filter(|r| r.memory != 0) {
                let start = r.address & !(PAGE_SIZE - 1);
                let end = (r.address + r.memory) & !(PAGE_SIZE - 1);
                // GNU_RELRO covers full pages only; never seal mutable trailing data.
                if end > start {
                    let s = image
                        .segments()
                        .find(|s| s.start <= start && end <= s.start + s.pages as u64 * PAGE_SIZE)
                        .ok_or(ElfError::Bounds)?;
                    if start > s.start {
                        memory.split_region(space, start)?;
                    }
                    if end < s.start + s.pages as u64 * PAGE_SIZE {
                        memory.split_region(space, end)?;
                    }
                    if !self.has_ifunc() {
                        memory.protect(space, start, Permissions::READ)?;
                    }
                }
            }
        }
        Ok(())
    }
    fn has_ifunc(&self) -> bool {
        let mut found = false;
        for i in 0..self.images.iter().flatten().count() {
            self.relocations(
                i,
                |_, _, _| Ok(()),
                |_| {
                    found = true;
                    Ok(())
                },
            )
            .expect("validated relocations");
        }
        found
    }
    pub fn lifecycle(&self) -> Result<super::lifecycle::Loader, ElfError> {
        use super::lifecycle::{Hook, Loader};
        let mut loader = Loader::EMPTY;
        if self.module_base != 0 && self.image(0).dynamic.arrays[0].is_some() {
            return Err(ElfError::Unsupported);
        }
        for i in 0..self.images.iter().flatten().count() {
            self.relocations(i, |_, _, _| Ok(()), |fixup| loader.fixup(fixup))?;
            if let Some(r) = self.image(i).relro {
                loader.relro[i] = Some((
                    r.address & !(PAGE_SIZE - 1),
                    (r.address + r.memory) & !(PAGE_SIZE - 1),
                ));
            }
        }
        if let Some((address, count)) = self.image(0).dynamic.arrays[0] {
            loader.hook(
                false,
                Hook::Array {
                    address,
                    count,
                    reverse: false,
                },
            )?;
        }
        // Dependency postorder, cycle safe and stable in DT_NEEDED order.
        fn visit(
            p: &LinkPlan<'_>,
            index: usize,
            seen: &mut u8,
            order: &mut [usize; 6],
            count: &mut usize,
        ) -> Result<(), ElfError> {
            if *seen & (1 << index) != 0 {
                return Ok(());
            }
            *seen |= 1 << index;
            for name in p.image(index).needed() {
                let name = name?;
                // Dependency order was already validated; use each module's SONAME
                // when available, otherwise the recorded breadth-first names.
                let mut names = [Name::EMPTY; LIBRARIES];
                let mut n = 0;
                dependencies(p.image(0), &mut names, &mut n)?;
                let mut at = 0;
                while at < n {
                    dependencies(p.image(at + 1), &mut names, &mut n)?;
                    at += 1;
                }
                let child = names[..n]
                    .iter()
                    .position(|v| v.as_str() == name)
                    .ok_or(ElfError::Bounds)?
                    + 1;
                visit(p, child, seen, order, count)?;
            }
            order[*count] = index;
            *count += 1;
            Ok(())
        }
        let mut order = [0; 6];
        let mut count = 0;
        let mut seen = 0;
        visit(self, 0, &mut seen, &mut order, &mut count)?;
        for &i in &order[..count] {
            let d = self.image(i).dynamic;
            if i != 0 && d.arrays[0].is_some() {
                return Err(ElfError::Unsupported);
            }
            if let Some(address) = d.init {
                loader.hook(false, Hook::Direct(address))?;
            }
            if let Some((address, count)) = d.arrays[1] {
                loader.hook(
                    false,
                    Hook::Array {
                        address,
                        count,
                        reverse: false,
                    },
                )?;
            }
        }
        for &i in order[..count].iter().rev() {
            let d = self.image(i).dynamic;
            if let Some((address, count)) = d.arrays[2] {
                loader.hook(
                    true,
                    Hook::Array {
                        address,
                        count,
                        reverse: true,
                    },
                )?;
            }
            if let Some(address) = d.fini {
                loader.hook(true, Hook::Direct(address))?;
            }
        }
        loader.sealed = !self.has_ifunc();
        loader.tls_used = self.tls_used;
        Ok(loader)
    }
    pub fn modules(&self) -> [Option<super::dload::Module>; 5] {
        array::from_fn(|i| {
            self.images[i].as_ref().map(|image| super::dload::Module {
                bias: image.bias,
                symbols: image.dynamic.symbols,
                strings: image.dynamic.strings,
                versions: image.dynamic.versions.symbol_table(),
                tls: image.tls.map(|tls| {
                    (
                        (TLS_POINTER as i64 + self.tls_offsets[i]) as u64,
                        tls.memory,
                    )
                }),
            })
        })
    }
    pub fn mappings(&self) -> Result<[Option<u64>; 32], ElfError> {
        let mut out = [None; 32];
        let mut n = 0;
        for image in self.images.iter().flatten() {
            for s in image.segments() {
                if n == out.len() {
                    return Err(ElfError::Capacity);
                }
                out[n] = Some(s.start);
                n += 1;
            }
            if let Some(r) = image.relro {
                let start = r.address & !(PAGE_SIZE - 1);
                let end = (r.address + r.memory) & !(PAGE_SIZE - 1);
                if end <= start {
                    continue;
                }
                let s = image
                    .segments()
                    .find(|s| s.start <= start && end <= s.start + s.pages as u64 * PAGE_SIZE)
                    .ok_or(ElfError::Bounds)?;
                for address in [start, end] {
                    if address > s.start && address < s.start + s.pages as u64 * PAGE_SIZE {
                        if n == out.len() {
                            return Err(ElfError::Capacity);
                        }
                        out[n] = Some(address);
                        n += 1;
                    }
                }
            }
        }
        Ok(out)
    }
}
