//! CPU seed instructions stay inside this independent unsafe hardware crate.
use core::arch::x86_64::{__cpuid, __cpuid_count, _rdseed64_step};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capabilities {
    pub supported: bool,
    pub virtualized: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unsupported;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WordResult {
    Ready([u8; 8]),
    Retry,
}

pub struct CpuRdseed {
    capabilities: Capabilities,
}
impl CpuRdseed {
    pub fn detect() -> Self {
        // CPUID is available in the required x86-64 execution environment.
        let maximum = unsafe { __cpuid(0) }.eax;
        let virtualized = maximum >= 1 && unsafe { __cpuid(1) }.ecx & (1 << 31) != 0;
        // Intel SDM: CPUID.(EAX=7, ECX=0):EBX[18] enumerates RDSEED.
        let supported = maximum >= 7 && unsafe { __cpuid_count(7, 0) }.ebx & (1 << 18) != 0;
        Self {
            capabilities: Capabilities {
                supported,
                virtualized,
            },
        }
    }
}
impl CpuRdseed {
    pub fn capabilities(&self) -> Capabilities {
        self.capabilities
    }
    pub fn try_word(&mut self) -> Result<WordResult, Unsupported> {
        // Recheck on the executing CPU: migration must never bypass CPUID.
        let current = Self::detect().capabilities;
        if !self.capabilities.supported || current != self.capabilities {
            return Err(Unsupported);
        }
        let mut word = 0u64;
        // The capability check precedes the target-feature instruction. The
        // intrinsic returns one iff CF reports a valid hardware seed word.
        let available = unsafe { _rdseed64_step(&mut word) } == 1;
        Ok(if available { WordResult::Ready(word.to_le_bytes()) } else { WordResult::Retry })
    }
}
