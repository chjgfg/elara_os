//! Wire v1: 256 bytes, little endian, CRC32C over bytes 0..252.
//! Reserved bytes must be zero; Rust/C layout is never serialized.
pub const EVENT_BYTES: usize = 256;
pub const FORMAT_VERSION: u16 = 1;
pub const TEXT_BYTES: usize = 64;
pub const TASK_VALID: u32 = 1;
pub const TRUNCATED: u32 = 2;
pub const INCOMPLETE: u32 = 4;
pub const SAMPLED: u32 = 8;
pub const ADDRESS_PAYLOAD: u32 = 16;
pub const BOOT_VALID: u32 = 32;
pub const BUILD_VALID: u32 = 64;
/// Timer sample contains register anchors but no validated stack frames.
pub const SAMPLE_STACK_UNAVAILABLE: u32 = 0x80;
/// Stack-unavailable reason is a small code in event flag bits 16..23.
pub const SAMPLE_STACK_REASON_SHIFT: u32 = 16;
pub const SAMPLE_STACK_REASON_MASK: u32 = 0x00ff_0000;
pub const SAMPLE_STACK_REASON_IRQ_MAPPING_UNVALIDATED: u32 = 1 << SAMPLE_STACK_REASON_SHIFT;
pub const REDACTED: u32 = 0x100;
pub const STAMP_VALID: u16 = 1;
pub const STAMP_COMPARABLE: u16 = 2;

#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Boot = 1,
    Task = 2,
    Schedule = 3,
    Syscall = 4,
    Exception = 5,
    Memory = 6,
    Device = 7,
    Irq = 8,
    Ipc = 9,
    File = 10,
    Authorization = 11,
    UserLog = 12,
    Sample = 13,
    Health = 14,
    Network = 15,
    Crash = 16,
}
impl Kind {
    pub const fn mask(self) -> u64 {
        1 << (self as u16 - 1)
    }
    pub fn from_raw(raw: u16) -> Result<Self, FormatError> {
        Ok(match raw {
            1 => Self::Boot,
            2 => Self::Task,
            3 => Self::Schedule,
            4 => Self::Syscall,
            5 => Self::Exception,
            6 => Self::Memory,
            7 => Self::Device,
            8 => Self::Irq,
            9 => Self::Ipc,
            10 => Self::File,
            11 => Self::Authorization,
            12 => Self::UserLog,
            13 => Self::Sample,
            14 => Self::Health,
            15 => Self::Network,
            16 => Self::Crash,
            _ => return Err(FormatError::Kind),
        })
    }
}
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Trace = 0,
    Debug = 1,
    Info = 2,
    Warning = 3,
    Error = 4,
    Fatal = 5,
}
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Kernel = 0,
    User = 1,
    Firmware = 2,
    External = 3,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Identity {
    pub namespace: u64,
    pub slot: u32,
    pub generation: u32,
    pub pid: u64,
    pub tid: u64,
}
impl Identity {
    pub const UNKNOWN: Self = Self {
        namespace: 0,
        slot: 0,
        generation: 0,
        pid: 0,
        tid: 0,
    };
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stamp {
    pub domain: u64,
    pub ticks: u64,
    pub flags: u16,
}
impl Stamp {
    pub const UNKNOWN: Self = Self {
        domain: 0,
        ticks: 0,
        flags: 0,
    };
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    pub kind: Kind,
    pub id: u32,
    pub severity: Severity,
    pub module: u16,
    pub cpu: u16,
    pub source: Source,
    pub flags: u32,
    pub boot: u64,
    pub session: u64,
    pub sequence: u64,
    pub generation: u64,
    pub clock: Stamp,
    pub identity: Identity,
    pub values: [u64; 4],
    pub text: [u8; TEXT_BYTES],
    pub text_len: u16,
    pub build: [u8; 32],
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormatError {
    Length,
    Magic,
    Version,
    Checksum,
    Reserved,
    Kind,
    Severity,
    Source,
    Text,
    Flags,
    Identity,
    Clock,
}
impl Event {
    pub const fn new(kind: Kind, id: u32, cpu: u16) -> Self {
        Self {
            kind,
            id,
            cpu,
            severity: Severity::Info,
            module: 0,
            source: Source::Kernel,
            flags: 0,
            boot: 0,
            session: 0,
            sequence: 0,
            generation: 0,
            clock: Stamp::UNKNOWN,
            identity: Identity::UNKNOWN,
            values: [0; 4],
            text: [0; 64],
            text_len: 0,
            build: [0; 32],
        }
    }
    /// Controls (including Unicode C1) are replaced; UTF-8 is never split.
    /// Invalid UTF-8 bytes become `?` so display cannot inject terminal controls.
    pub fn set_text(&mut self, text: &[u8]) {
        self.text = [0; TEXT_BYTES];
        let mut n = 0;
        if let Ok(text) = core::str::from_utf8(text) {
            for character in text.chars() {
                let mut encoded = [0; 4];
                let bytes = if character.is_control() {
                    b" "
                } else {
                    character.encode_utf8(&mut encoded).as_bytes()
                };
                if n + bytes.len() > TEXT_BYTES {
                    self.flags |= TRUNCATED;
                    break;
                }
                self.text[n..n + bytes.len()].copy_from_slice(bytes);
                n += bytes.len();
            }
        } else {
            n = text.len().min(TEXT_BYTES);
            for (out, input) in self.text[..n].iter_mut().zip(text) {
                *out = if input.is_ascii_control() {
                    b' '
                } else if input.is_ascii() {
                    *input
                } else {
                    b'?'
                };
            }
        }
        self.text_len = n as u16;
        if text.len() > TEXT_BYTES {
            self.flags |= TRUNCATED;
        }
    }
    pub fn validate(&self) -> Result<(), FormatError> {
        if self.flags
            & !(TASK_VALID
                | TRUNCATED
                | INCOMPLETE
                | SAMPLED
                | ADDRESS_PAYLOAD
                | BOOT_VALID
                | BUILD_VALID
                | SAMPLE_STACK_UNAVAILABLE
                | SAMPLE_STACK_REASON_IRQ_MAPPING_UNVALIDATED
                | REDACTED)
            != 0
        {
            return Err(FormatError::Flags);
        }
        if self.flags & BOOT_VALID != 0 && self.boot == 0
            || self.flags & BUILD_VALID != 0 && self.build == [0; 32]
        {
            return Err(FormatError::Flags);
        }
        if self.clock.flags & !(STAMP_VALID | STAMP_COMPARABLE) != 0
            || self.clock.flags & STAMP_COMPARABLE != 0 && self.clock.flags & STAMP_VALID == 0
        {
            return Err(FormatError::Clock);
        }
        if self.flags & TASK_VALID != 0
            && (self.identity.namespace == 0
                || self.identity.generation == 0
                || self.identity.pid == 0)
        {
            return Err(FormatError::Identity);
        }
        let stack_reason = self.flags & SAMPLE_STACK_REASON_MASK;
        let stack_unavailable = self.flags & SAMPLE_STACK_UNAVAILABLE != 0;
        let valid_stack_reason = self.kind == Kind::Sample
            && stack_unavailable
            && self.flags & SAMPLED != 0
            && stack_reason == SAMPLE_STACK_REASON_IRQ_MAPPING_UNVALIDATED;
        if (stack_unavailable || stack_reason != 0) && !valid_stack_reason {
            return Err(FormatError::Flags);
        }
        if self.clock.flags & STAMP_VALID != 0 && self.clock.domain == 0 {
            return Err(FormatError::Clock);
        }
        if self.text_len as usize > TEXT_BYTES
            || self.text[self.text_len as usize..].iter().any(|b| *b != 0)
        {
            return Err(FormatError::Text);
        }
        if core::str::from_utf8(&self.text[..self.text_len as usize])
            .map_or(true, |text| text.chars().any(char::is_control))
        {
            return Err(FormatError::Text);
        }
        Ok(())
    }
    pub fn encode(&self) -> [u8; EVENT_BYTES] {
        let mut b = [0; EVENT_BYTES];
        b[..4].copy_from_slice(b"ELDE");
        put16(&mut b, 4, FORMAT_VERSION);
        put16(&mut b, 6, EVENT_BYTES as u16);
        put16(&mut b, 8, self.kind as u16);
        b[10] = self.severity as u8;
        b[11] = self.source as u8;
        put32(&mut b, 12, self.id);
        put16(&mut b, 16, self.module);
        put16(&mut b, 18, self.cpu);
        put32(&mut b, 20, self.flags);
        for (at, value) in [
            (24, self.boot),
            (32, self.session),
            (40, self.sequence),
            (48, self.generation),
            (56, self.clock.domain),
            (64, self.clock.ticks),
            (72, self.identity.namespace),
            (88, self.identity.pid),
            (96, self.identity.tid),
        ] {
            put64(&mut b, at, value);
        }
        put32(&mut b, 80, self.identity.slot);
        put32(&mut b, 84, self.identity.generation);
        put16(&mut b, 104, self.clock.flags);
        put16(&mut b, 106, self.text_len);
        for i in 0..4 {
            put64(&mut b, 112 + i * 8, self.values[i]);
        }
        b[144..208].copy_from_slice(&self.text);
        b[208..240].copy_from_slice(&self.build);
        let crc = crc32c(&b[..252]);
        put32(&mut b, 252, crc);
        b
    }
    pub fn decode(b: &[u8]) -> Result<Self, FormatError> {
        if b.len() != EVENT_BYTES {
            return Err(FormatError::Length);
        }
        if &b[..4] != b"ELDE" {
            return Err(FormatError::Magic);
        }
        if get16(b, 4) != FORMAT_VERSION {
            return Err(FormatError::Version);
        }
        if get16(b, 6) as usize != EVENT_BYTES {
            return Err(FormatError::Length);
        }
        if get32(b, 252) != crc32c(&b[..252]) {
            return Err(FormatError::Checksum);
        }
        if b[108..112].iter().chain(&b[240..252]).any(|b| *b != 0) {
            return Err(FormatError::Reserved);
        }
        let severity = match b[10] {
            0 => Severity::Trace,
            1 => Severity::Debug,
            2 => Severity::Info,
            3 => Severity::Warning,
            4 => Severity::Error,
            5 => Severity::Fatal,
            _ => return Err(FormatError::Severity),
        };
        let source = match b[11] {
            0 => Source::Kernel,
            1 => Source::User,
            2 => Source::Firmware,
            3 => Source::External,
            _ => return Err(FormatError::Source),
        };
        let mut e = Self::new(Kind::from_raw(get16(b, 8))?, get32(b, 12), get16(b, 18));
        e.severity = severity;
        e.source = source;
        e.module = get16(b, 16);
        e.flags = get32(b, 20);
        e.boot = get64(b, 24);
        e.session = get64(b, 32);
        e.sequence = get64(b, 40);
        e.generation = get64(b, 48);
        e.clock = Stamp {
            domain: get64(b, 56),
            ticks: get64(b, 64),
            flags: get16(b, 104),
        };
        e.identity = Identity {
            namespace: get64(b, 72),
            slot: get32(b, 80),
            generation: get32(b, 84),
            pid: get64(b, 88),
            tid: get64(b, 96),
        };
        e.text_len = get16(b, 106);
        for i in 0..4 {
            e.values[i] = get64(b, 112 + i * 8);
        }
        e.text.copy_from_slice(&b[144..208]);
        e.build.copy_from_slice(&b[208..240]);
        e.validate()?;
        Ok(e)
    }
}
pub fn crc32c(b: &[u8]) -> u32 {
    let mut c = !0u32;
    for byte in b {
        c ^= u32::from(*byte);
        for _ in 0..8 {
            c = (c >> 1) ^ (0x82f6_3b78u32.wrapping_mul(c & 1));
        }
    }
    !c
}
fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}
fn get16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().expect("bounded word"))
}
fn get32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().expect("bounded word"))
}
fn get64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("bounded word"))
}
