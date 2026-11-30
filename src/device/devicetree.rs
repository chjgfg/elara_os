//! Allocation-free flattened Device Tree v17 validation and node discovery.
//! Untranslated bus addresses never silently become CPU physical addresses.
use super::Error;
fn word(b: &[u8], at: usize) -> Result<u32, Error> {
    Ok(u32::from_be_bytes(
        b.get(at..at.checked_add(4).ok_or(Error::Invalid)?)
            .ok_or(Error::Invalid)?
            .try_into()
            .unwrap(),
    ))
}
fn align(at: usize) -> Result<usize, Error> {
    at.checked_add(3).map(|v| v & !3).ok_or(Error::Invalid)
}
fn string(b: &[u8], at: usize) -> Result<(&str, usize), Error> {
    let bytes = b.get(at..).ok_or(Error::Invalid)?;
    let len = bytes.iter().position(|v| *v == 0).ok_or(Error::Invalid)?;
    let name = core::str::from_utf8(&bytes[..len]).map_err(|_| Error::Protocol)?;
    Ok((name, at + len + 1))
}
fn number(b: &[u8]) -> u64 {
    b.chunks_exact(4).fold(0, |v, b| {
        (v << 32) | u32::from_be_bytes(b.try_into().unwrap()) as u64
    })
}
#[derive(Clone, Copy, Debug)]
struct Translation<'a> {
    ranges: Option<&'a [u8]>,
    child: u8,
    parent: u8,
    size: u8,
}
impl Translation<'_> {
    const EMPTY: Self = Self {
        ranges: None,
        child: 0,
        parent: 0,
        size: 0,
    };
    fn apply(self, address: u64, size: u64) -> Result<u64, Error> {
        let ranges = self.ranges.ok_or(Error::Unsupported)?;
        if !(1..=2).contains(&self.child)
            || !(1..=2).contains(&self.parent)
            || !(1..=2).contains(&self.size)
        {
            return Err(Error::Unsupported);
        }
        let end = address.checked_add(size).ok_or(Error::Invalid)?;
        if ranges.is_empty() {
            if self.parent == 1 && end > 1 << 32 {
                return Err(Error::Capacity);
            }
            return Ok(address);
        }
        let ca = self.child as usize * 4;
        let pa = self.parent as usize * 4;
        let stride = ca + pa + self.size as usize * 4;
        if !ranges.len().is_multiple_of(stride) {
            return Err(Error::Protocol);
        }
        let mut result = None;
        for b in ranges.chunks_exact(stride) {
            let child = number(&b[..ca]);
            let parent = number(&b[ca..ca + pa]);
            let bytes = number(&b[ca + pa..]);
            let limit = child.checked_add(bytes).ok_or(Error::Invalid)?;
            parent.checked_add(bytes).ok_or(Error::Invalid)?;
            if bytes == 0 {
                return Err(Error::Invalid);
            }
            if address >= child && end <= limit {
                if result.is_some() {
                    return Err(Error::Conflict);
                }
                let translated = parent.checked_add(address - child).ok_or(Error::Invalid)?;
                if self.parent == 1 && translated.checked_add(size).ok_or(Error::Invalid)? > 1 << 32
                {
                    return Err(Error::Capacity);
                }
                result = Some(translated);
            }
        }
        result.ok_or(Error::Absent)
    }
}
#[derive(Clone, Copy, Debug)]
pub struct Node<'a> {
    pub name: &'a str,
    pub depth: usize,
    pub enabled: bool,
    compatible: &'a [u8],
    reg: &'a [u8],
    address_cells: u8,
    size_cells: u8,
    translations: [Translation<'a>; 31],
    count: usize,
}
impl Node<'_> {
    pub fn compatible(self, name: &str) -> bool {
        self.compatible
            .split(|b| *b == 0)
            .any(|b| b == name.as_bytes())
    }
    pub fn register(self, index: usize) -> Result<(u64, u64), Error> {
        if !self.enabled {
            return Err(Error::Absent);
        }
        if !(1..=2).contains(&self.address_cells) || !(1..=2).contains(&self.size_cells) {
            return Err(Error::Unsupported);
        }
        let stride = (self.address_cells + self.size_cells) as usize * 4;
        if !self.reg.len().is_multiple_of(stride) {
            return Err(Error::Protocol);
        }
        let start = index.checked_mul(stride).ok_or(Error::Invalid)?;
        let b = self
            .reg
            .get(start..start.checked_add(stride).ok_or(Error::Invalid)?)
            .ok_or(Error::Absent)?;
        let mut address = number(&b[..self.address_cells as usize * 4]);
        let size = number(&b[self.address_cells as usize * 4..]);
        if size == 0 || address.checked_add(size).is_none() {
            return Err(Error::Invalid);
        }
        for translation in self.translations[..self.count].iter().rev() {
            address = translation.apply(address, size)?;
        }
        Ok((address, size))
    }
}
#[derive(Clone, Copy)]
struct Frame<'a> {
    node: Node<'a>,
    child_address: u8,
    child_size: u8,
    ranges: Option<&'a [u8]>,
    properties: u8,
    children: bool,
}
impl Frame<'_> {
    const fn empty() -> Self {
        Self {
            node: Node {
                name: "",
                depth: 0,
                enabled: true,
                compatible: &[],
                reg: &[],
                address_cells: 2,
                size_cells: 1,
                translations: [Translation::EMPTY; 31],
                count: 0,
            },
            child_address: 2,
            child_size: 1,
            ranges: None,
            properties: 0,
            children: false,
        }
    }
}
pub struct Fdt<'a> {
    bytes: &'a [u8],
    structure: &'a [u8],
    strings: &'a [u8],
}
impl<'a> Fdt<'a> {
    pub fn parse(input: &'a [u8]) -> Result<Self, Error> {
        if word(input, 0)? != 0xd00dfeed
            || word(input, 20)? < 17
            || word(input, 24)? > 17
            || word(input, 24)? > word(input, 20)?
        {
            return Err(Error::Unsupported);
        }
        let total = word(input, 4)? as usize;
        if !(40..=1024 * 1024).contains(&total) {
            return Err(Error::Capacity);
        }
        let bytes = input.get(..total).ok_or(Error::Invalid)?;
        let structure = word(bytes, 8)? as usize;
        let strings = word(bytes, 12)? as usize;
        let reserved = word(bytes, 16)? as usize;
        let struct_size = word(bytes, 36)? as usize;
        let string_size = word(bytes, 32)? as usize;
        let span = |start: usize, len: usize| -> Result<&'a [u8], Error> {
            if start < 40 {
                return Err(Error::Invalid);
            }
            bytes
                .get(start..start.checked_add(len).ok_or(Error::Invalid)?)
                .ok_or(Error::Invalid)
        };
        let s = span(structure, struct_size)?;
        let names = span(strings, string_size)?;
        if !structure.is_multiple_of(4)
            || !struct_size.is_multiple_of(4)
            || !reserved.is_multiple_of(8)
            || reserved < 40
        {
            return Err(Error::Invalid);
        }
        let overlaps = |a: usize, b: usize, c: usize, d: usize| a < c + d && c < a + b;
        if overlaps(structure, struct_size, strings, string_size) {
            return Err(Error::Conflict);
        }
        let mut end = reserved;
        loop {
            let b = span(end, 16)?;
            end += 16;
            let address = u64::from_be_bytes(b[..8].try_into().unwrap());
            let size = u64::from_be_bytes(b[8..].try_into().unwrap());
            if address == 0 && size == 0 {
                break;
            }
            if size == 0 || address.checked_add(size).is_none() {
                return Err(Error::Invalid);
            }
        }
        if overlaps(reserved, end - reserved, structure, struct_size)
            || overlaps(reserved, end - reserved, strings, string_size)
        {
            return Err(Error::Conflict);
        }
        let result = Self {
            bytes,
            structure: s,
            strings: names,
        };
        result.visit(|_| Ok(()))?;
        Ok(result)
    }
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
    pub fn visit(
        &self,
        mut visitor: impl FnMut(Node<'a>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let b = self.structure;
        let mut stack = [Frame::empty(); 32];
        let mut depth = 0usize;
        let mut at = 0;
        let mut root = false;
        while at < b.len() {
            let token = word(b, at)?;
            at += 4;
            match token {
                1 => {
                    let (name, next) = string(b, at)?;
                    at = align(next)?;
                    if name.contains('/')
                        || (depth == 0 && (root || !name.is_empty()))
                        || (depth > 0 && name.is_empty())
                    {
                        return Err(Error::Protocol);
                    }
                    if depth == stack.len() {
                        return Err(Error::Capacity);
                    }
                    let mut frame = Frame::empty();
                    frame.node.name = name;
                    frame.node.depth = depth;
                    if depth == 0 {
                        root = true;
                    } else {
                        let parent = &mut stack[depth - 1];
                        parent.children = true;
                        frame.node.enabled = parent.node.enabled;
                        frame.node.address_cells = parent.child_address;
                        frame.node.size_cells = parent.child_size;
                        frame.node.translations = parent.node.translations;
                        frame.node.count = parent.node.count;
                        if depth > 1 {
                            frame.node.translations[frame.node.count] = Translation {
                                ranges: parent.ranges,
                                child: parent.child_address,
                                parent: parent.node.address_cells,
                                size: parent.child_size,
                            };
                            frame.node.count += 1;
                        }
                    }
                    stack[depth] = frame;
                    depth += 1;
                }
                2 => {
                    if depth == 0 {
                        return Err(Error::Protocol);
                    }
                    depth -= 1;
                    visitor(stack[depth].node)?;
                }
                3 => {
                    if depth == 0 || stack[depth - 1].children {
                        return Err(Error::Protocol);
                    }
                    let len = word(b, at)? as usize;
                    let off = word(b, at + 4)? as usize;
                    at += 8;
                    let value = b
                        .get(at..at.checked_add(len).ok_or(Error::Invalid)?)
                        .ok_or(Error::Invalid)?;
                    at = align(at + len)?;
                    let (name, _) = string(self.strings, off)?;
                    if name.is_empty() {
                        return Err(Error::Protocol);
                    }
                    let f = &mut stack[depth - 1];
                    let bit = match name {
                        "compatible" => 1,
                        "reg" => 2,
                        "status" => 4,
                        "#address-cells" => 8,
                        "#size-cells" => 16,
                        "ranges" => 32,
                        _ => 0,
                    };
                    if f.properties & bit != 0 {
                        return Err(Error::Conflict);
                    }
                    f.properties |= bit;
                    match name {
                        "compatible" => {
                            if value.is_empty() || value.last() != Some(&0) {
                                return Err(Error::Protocol);
                            }
                            for v in value[..value.len() - 1].split(|b| *b == 0) {
                                if v.is_empty() || core::str::from_utf8(v).is_err() {
                                    return Err(Error::Protocol);
                                }
                            }
                            f.node.compatible = value;
                        }
                        "reg" => f.node.reg = value,
                        "status" => {
                            let (status, end) = string(value, 0)?;
                            if end != value.len() {
                                return Err(Error::Protocol);
                            }
                            f.node.enabled &= status == "ok" || status == "okay";
                        }
                        "#address-cells" | "#size-cells" => {
                            if value.len() != 4 {
                                return Err(Error::Protocol);
                            }
                            let count = word(value, 0)?;
                            if count > 3 {
                                return Err(Error::Unsupported);
                            }
                            if name == "#address-cells" {
                                f.child_address = count as u8;
                            } else {
                                f.child_size = count as u8;
                            }
                        }
                        "ranges" => f.ranges = Some(value),
                        _ => {}
                    }
                }
                4 => {}
                9 => {
                    if !root || depth != 0 || b[at..].iter().any(|b| *b != 0) {
                        return Err(Error::Protocol);
                    }
                    return Ok(());
                }
                _ => return Err(Error::Protocol),
            }
        }
        Err(Error::Protocol)
    }
}
