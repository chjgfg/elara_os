use core::matches;
pub const SERVICES: usize = 8;
pub const CONFIG_BYTES: usize = 8192;
pub const STRINGS: usize = 4;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Text<const N: usize> {
    bytes: [u8; N],
    len: usize,
}
impl<const N: usize> Text<N> {
    pub const EMPTY: Self = Self {
        bytes: [0; N],
        len: 0,
    };
    pub fn new(s: &str) -> Result<Self, ConfigError> {
        if s.len() > N || s.bytes().any(|b| b < 32 || b == 127) {
            return Err(ConfigError::Value);
        }
        let mut t = Self::EMPTY;
        t.bytes[..s.len()].copy_from_slice(s.as_bytes());
        t.len = s.len();
        Ok(t)
    }
    pub fn text(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len]).expect("validated UTF-8")
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Task,
    Daemon,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ready {
    Notify,
    Completed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Restart {
    Never,
    Failure,
    Always,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub pages: usize,
    pub priority: u8,
    pub io_bytes: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Definition {
    pub name: Text<32>,
    pub path: Text<128>,
    pub cwd: Text<128>,
    pub args: [Text<64>; STRINGS],
    pub argc: usize,
    pub env: [Text<64>; STRINGS],
    pub envc: usize,
    pub kind: Kind,
    pub ready: Ready,
    pub restart: Restart,
    pub limits: Limits,
    pub start: u64,
    pub stop: u64,
    pub backoff: u64,
    pub max_backoff: u64,
    pub burst: u8,
    pub window: u64,
    pub after: u8,
    pub requires: u8,
}
impl Definition {
    const EMPTY: Self = Self {
        name: Text::EMPTY,
        path: Text::EMPTY,
        cwd: Text::EMPTY,
        args: [Text::EMPTY; STRINGS],
        argc: 0,
        env: [Text::EMPTY; STRINGS],
        envc: 0,
        kind: Kind::Daemon,
        ready: Ready::Notify,
        restart: Restart::Never,
        limits: Limits {
            pages: 128,
            priority: 10,
            io_bytes: 81920,
        },
        start: 100,
        stop: 100,
        backoff: 1,
        max_backoff: 100,
        burst: 3,
        window: 1000,
        after: 0,
        requires: 0,
    };
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    Bytes,
    Capacity,
    Fields,
    Value,
    Duplicate,
    Missing,
    Cycle,
    Edges,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub(super) definitions: [Definition; SERVICES],
    pub(super) len: usize,
    pub(super) order: [usize; SERVICES],
}
fn number(s: &str) -> Result<u64, ConfigError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ConfigError::Value);
    }
    s.parse().map_err(|_| ConfigError::Value)
}
fn path(s: &str) -> Result<(), ConfigError> {
    if s != "/" && crate::user_runtime::validate_service_path(s).is_err() {
        return Err(ConfigError::Value);
    }
    Ok(())
}
fn strings(s: &str, out: &mut [Text<64>; STRINGS], env: bool) -> Result<usize, ConfigError> {
    if s == "-" {
        return Ok(0);
    }
    let mut n = 0;
    for text in s.split(',') {
        if n == STRINGS
            || text.is_empty()
            || (env
                && !text.split_once('=').is_some_and(|(key, _)| {
                    !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                }))
        {
            return Err(ConfigError::Value);
        }
        if env {
            let key = text.split_once('=').unwrap().0;
            if out[..n]
                .iter()
                .any(|s| s.text().split_once('=').unwrap().0 == key)
            {
                return Err(ConfigError::Duplicate);
            }
        }
        out[n] = Text::new(text)?;
        n += 1;
    }
    Ok(n)
}
impl Config {
    const EMPTY: Self = Self {
        definitions: [Definition::EMPTY; SERVICES],
        len: 0,
        order: [0; SERVICES],
    };

    pub fn definition(&self, index: usize) -> Result<&Definition, ConfigError> {
        self.definitions[..self.len]
            .get(index)
            .ok_or(ConfigError::Missing)
    }
    /// Nineteen pipe-separated fields, no quoting/expansion; '-' is an empty list.
    pub fn parse(bytes: &[u8]) -> Result<Self, ConfigError> {
        if bytes.is_empty() || bytes.len() > CONFIG_BYTES {
            return Err(ConfigError::Bytes);
        }
        let input = core::str::from_utf8(bytes).map_err(|_| ConfigError::Value)?;
        let mut c = Self::EMPTY;
        let mut refs = [[""; 2]; SERVICES];
        for line in input.lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if c.len == SERVICES {
                return Err(ConfigError::Capacity);
            }
            let mut fields = [""; 19];
            let mut count = 0;
            for field in line.split('|') {
                if count == 19 {
                    return Err(ConfigError::Fields);
                }
                fields[count] = field;
                count += 1;
            }
            if count != 19 {
                return Err(ConfigError::Fields);
            }
            let f = fields;
            let mut d = Definition::EMPTY;
            if f[0].is_empty()
                || !f[0]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return Err(ConfigError::Value);
            }
            if c.definitions[..c.len].iter().any(|d| d.name.text() == f[0]) {
                return Err(ConfigError::Duplicate);
            }
            d.name = Text::new(f[0])?;
            path(f[1])?;
            if f[1] == "/" {
                return Err(ConfigError::Value);
            }
            d.path = Text::new(f[1])?;
            d.kind = match f[2] {
                "task" => Kind::Task,
                "daemon" => Kind::Daemon,
                _ => return Err(ConfigError::Value),
            };
            d.ready = match f[3] {
                "notify" => Ready::Notify,
                "completed" => Ready::Completed,
                _ => return Err(ConfigError::Value),
            };
            if matches!(
                (d.kind, d.ready),
                (Kind::Task, Ready::Notify) | (Kind::Daemon, Ready::Completed)
            ) {
                return Err(ConfigError::Value);
            }
            d.restart = match f[4] {
                "never" => Restart::Never,
                "failure" => Restart::Failure,
                "always" => Restart::Always,
                _ => return Err(ConfigError::Value),
            };
            d.start = number(f[5])?;
            d.stop = number(f[6])?;
            d.backoff = number(f[7])?;
            d.max_backoff = number(f[8])?;
            d.burst = u8::try_from(number(f[9])?).map_err(|_| ConfigError::Value)?;
            d.window = number(f[10])?;
            d.limits.pages = usize::try_from(number(f[11])?).map_err(|_| ConfigError::Value)?;
            d.limits.priority = u8::try_from(number(f[12])?).map_err(|_| ConfigError::Value)?;
            d.limits.io_bytes = number(f[13])?;
            if d.start == 0
                || d.stop == 0
                || d.backoff == 0
                || d.max_backoff < d.backoff
                || d.burst == 0
                || d.burst > 16
                || d.window == 0
                || d.limits.pages < 16
                || d.limits.pages > 128
                || d.limits.priority > 31
                || d.limits.io_bytes == 0
                || d.limits.io_bytes > 81920
            {
                return Err(ConfigError::Value);
            }
            path(f[14])?;
            d.cwd = Text::new(f[14])?;
            refs[c.len] = [f[15], f[16]];
            d.argc = strings(f[17], &mut d.args, false)?;
            d.envc = strings(f[18], &mut d.env, true)?;
            c.definitions[c.len] = d;
            c.len += 1;
        }
        if c.len == 0 {
            return Err(ConfigError::Bytes);
        }
        let mut edges = 0;
        for (i, lists) in refs.iter().enumerate().take(c.len) {
            for (kind, list) in lists.iter().enumerate() {
                if *list == "-" {
                    continue;
                }
                let mut mask = 0;
                for name in list.split(',') {
                    let j = c.definitions[..c.len]
                        .iter()
                        .position(|d| d.name.text() == name)
                        .ok_or(ConfigError::Missing)?;
                    if i == j {
                        return Err(ConfigError::Cycle);
                    }
                    if mask & (1 << j) != 0 {
                        return Err(ConfigError::Duplicate);
                    }
                    mask |= 1 << j;
                    edges += 1;
                }
                if kind == 0 {
                    c.definitions[i].after = mask;
                } else {
                    c.definitions[i].requires = mask;
                }
            }
        }
        if edges > 32 {
            return Err(ConfigError::Edges);
        }
        let mut done = 0u8;
        for k in 0..c.len {
            let i = (0..c.len)
                .find(|i| {
                    done & (1 << i) == 0
                        && (c.definitions[*i].after | c.definitions[*i].requires) & !done == 0
                })
                .ok_or(ConfigError::Cycle)?;
            done |= 1 << i;
            c.order[k] = i;
        }
        Ok(c)
    }
    pub fn index(&self, name: &str) -> Result<usize, ConfigError> {
        self.definitions[..self.len]
            .iter()
            .position(|d| d.name.text() == name)
            .ok_or(ConfigError::Missing)
    }
}
