//! Per-process cwd and bounded namespace calls. Filesystem authority stays in services.
use super::{Call, DeviceIo, Errno, Pid, Runtime, SysResult, PATH_BYTES};
use crate::memory::{Access, Backend};
use crate::task_runtime::policy::IoAdmission;
#[derive(Clone, Copy)]
pub(super) struct Path {
    pub bytes: [u8; PATH_BYTES],
    pub len: usize,
}
impl Path {
    pub const ROOT: Self = {
        let mut bytes = [0; PATH_BYTES];
        bytes[0] = b'/';
        Self { bytes, len: 1 }
    };
    pub fn text(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len]).expect("normalized path")
    }
    pub fn resolve(cwd: Self, input: &[u8]) -> Result<Self, Errno> {
        let text = core::str::from_utf8(input).map_err(|_| Errno::Invalid)?;
        if input.is_empty() || input.iter().any(|b| *b < 32 || *b == b'\\') {
            return Err(Errno::Invalid);
        }
        let mut out = if text.starts_with('/') {
            Self::ROOT
        } else {
            cwd
        };
        for component in text.split('/') {
            match component {
                "" | "." => {}
                ".." => {
                    if out.len > 1 {
                        out.len = out.bytes[..out.len]
                            .iter()
                            .rposition(|b| *b == b'/')
                            .unwrap()
                            .max(1);
                    }
                }
                _ => {
                    let separator = usize::from(out.len > 1);
                    let end = out
                        .len
                        .checked_add(separator + component.len())
                        .filter(|n| *n < PATH_BYTES)
                        .ok_or(Errno::TooBig)?;
                    if separator != 0 {
                        out.bytes[out.len] = b'/';
                    }
                    out.bytes[out.len + separator..end].copy_from_slice(component.as_bytes());
                    out.len = end;
                }
            }
        }
        Ok(out)
    }
}
fn word(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("namespace word"))
}
pub(super) fn execute<
    B: Backend,
    const F: usize,
    const V: usize,
    const M: usize,
    const C: usize,
>(
    r: &mut Runtime<B, F, V, M, C>,
    pid: Pid,
    call: Call,
    io: &mut impl DeviceIo,
) -> SysResult {
    if call.args[1] != 64 || call.args[2] != 0 {
        return SysResult::Error(Errno::Invalid);
    }
    let result = (|| -> Result<i64, Errno> {
        let p = r.process(pid).map_err(super::program::as_errno)?;
        let mut request = [0; 64];
        r.copy_from(pid, call.args[0], &mut request)?;
        let operation = word(&request, 0);
        let count = word(&request, 16);
        let out = word(&request, 40);
        let capacity = word(&request, 48);
        let extra = word(&request, 56);
        if operation > 8 {
            return Err(Errno::Invalid);
        }
        let path = if operation == 0 {
            r.cwd[p.task.slot()]
        } else {
            if count == 0 || count >= PATH_BYTES as u64 {
                return Err(Errno::Invalid);
            }
            let mut bytes = [0; PATH_BYTES];
            r.copy_from(pid, word(&request, 8), &mut bytes[..count as usize])?;
            Path::resolve(r.cwd[p.task.slot()], &bytes[..count as usize])?
        };
        let mut destination = None;
        if operation == 7 {
            let n = word(&request, 32);
            if n == 0 || n >= PATH_BYTES as u64 {
                return Err(Errno::Invalid);
            }
            let mut bytes = [0; PATH_BYTES];
            r.copy_from(pid, word(&request, 24), &mut bytes[..n as usize])?;
            destination = Some(Path::resolve(r.cwd[p.task.slot()], &bytes[..n as usize])?);
        }
        let needed = match operation {
            0 | 8 => path.len + 1,
            2 => 24,
            3 => 272,
            _ => 0,
        };
        if needed != 0 {
            if capacity < needed as u64 {
                return Err(Errno::TooBig);
            }
            r.memory
                .check_access(p.space, out, needed, Access::Write)
                .map_err(|_| Errno::Fault)?;
        }
        if operation == 6
            && r.processes.iter().flatten().any(|q| {
                let cwd = r.cwd[q.task.slot()].text();
                cwd == path.text()
                    || cwd
                        .strip_prefix(path.text())
                        .is_some_and(|s| s.starts_with('/'))
            })
        {
            return Err(Errno::Busy);
        }
        let mut renamed = r.cwd;
        if operation == 7 {
            let to = destination.as_ref().expect("rename");
            for q in r.processes.iter().flatten() {
                let old = r.cwd[q.task.slot()];
                let suffix = if old.text() == path.text() {
                    Some("")
                } else {
                    old.text()
                        .strip_prefix(path.text())
                        .filter(|s| s.starts_with('/'))
                };
                if let Some(suffix) = suffix {
                    let n = to.len + suffix.len();
                    if n >= PATH_BYTES {
                        return Err(Errno::TooBig);
                    }
                    let next = &mut renamed[q.task.slot()];
                    next.bytes[..to.len].copy_from_slice(&to.bytes[..to.len]);
                    next.bytes[to.len..n].copy_from_slice(suffix.as_bytes());
                    next.len = n;
                }
            }
        }
        let first = out & !4095;
        let last = out.saturating_add(needed.saturating_sub(1) as u64) & !4095;
        if needed != 0 {
            r.memory
                .pin_access(p.space, first, Access::Write)
                .map_err(|_| Errno::Fault)?;
            if last != first && r.memory.pin_access(p.space, last, Access::Write).is_err() {
                r.memory.unpin(p.space, first).expect("namespace pin");
                return Err(Errno::Fault);
            }
        }
        let outcome = (|| {
            if operation == 0 || operation == 8 {
                let mut bytes = path.bytes;
                bytes[path.len] = 0;
                r.memory
                    .write(p.space, out, &bytes[..path.len + 1])
                    .map_err(|_| Errno::Fault)?;
                return Ok(path.len as i64);
            }
            let files = io.files().ok_or(Errno::NotImplemented)?;
            let cost = files.reservation(100 + operation, None).max(1);
            let permit = match r.io.admit(p.task, cost, r.now()) {
                IoAdmission::Permit(p) => p,
                IoAdmission::Wait { .. } => return Err(Errno::Again),
                _ => return Err(Errno::Invalid),
            };
            r.io.complete(permit, 0).expect("namespace permit");
            match operation {
                1 => {
                    files.directory(pid, path.text())?;
                    r.cwd[p.task.slot()] = path;
                    Ok(0)
                }
                2 => {
                    let info = files.stat(pid, path.text())?;
                    let mut bytes = [0; 24];
                    for (i, value) in [info.kind, info.length, info.mode].into_iter().enumerate() {
                        bytes[i * 8..i * 8 + 8].copy_from_slice(&value.to_le_bytes());
                    }
                    r.memory
                        .write(p.space, out, &bytes)
                        .map_err(|_| Errno::Fault)?;
                    Ok(0)
                }
                3 => {
                    let item = files.readdir(
                        pid,
                        path.text(),
                        usize::try_from(extra).map_err(|_| Errno::Invalid)?,
                    )?;
                    match item {
                        None => Ok(0),
                        Some(item) => {
                            if item.length == 0 || item.length > 255 {
                                return Err(Errno::Io);
                            }
                            let mut bytes = [0; 272];
                            bytes[..8].copy_from_slice(&(item.length as u64).to_le_bytes());
                            bytes[8..16].copy_from_slice(&item.kind.to_le_bytes());
                            bytes[16..16 + item.length].copy_from_slice(&item.name[..item.length]);
                            r.memory
                                .write(p.space, out, &bytes)
                                .map_err(|_| Errno::Fault)?;
                            Ok(1)
                        }
                    }
                }
                4 => files.mkdir(pid, path.text()).map(|()| 0),
                5 | 6 => files.remove(pid, path.text(), operation == 6).map(|()| 0),
                7 => {
                    files.rename(
                        pid,
                        path.text(),
                        destination.as_ref().expect("rename").text(),
                    )?;
                    r.cwd = renamed;
                    Ok(0)
                }
                _ => Err(Errno::Invalid),
            }
        })();
        if needed != 0 {
            r.memory.unpin(p.space, first).expect("namespace pin");
            if last != first {
                r.memory.unpin(p.space, last).expect("namespace pin");
            }
        }
        outcome
    })();
    match result {
        Ok(n) => SysResult::Return(n),
        Err(e) => SysResult::Error(e),
    }
}
