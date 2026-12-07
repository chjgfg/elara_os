use super::*;
use core::assert_eq;

#[test]
fn identity_domain_exhaustion_cannot_alias_tagged_objects() {
    // The former OR-tag construction aliases when raw IDs enter the tag bit.
    assert_eq!(1 | OBJECT_DOMAIN, (OBJECT_DOMAIN + 1) | OBJECT_DOMAIN);
    let identities = AtomicU64::new(OBJECT_DOMAIN - 1);
    let last = allocate_identity(&identities).unwrap();
    assert_eq!(last, OBJECT_DOMAIN - 1);
    assert_eq!(last | OBJECT_DOMAIN, i64::MAX as u64);
    for _ in 0..2 {
        assert_eq!(allocate_identity(&identities), Err(Error::Exhausted));
        assert_eq!(identities.load(Ordering::Relaxed), OBJECT_DOMAIN);
    }
    let zero = AtomicU64::new(0);
    assert_eq!(allocate_identity(&zero), Err(Error::Exhausted));
    assert_eq!(zero.load(Ordering::Relaxed), 0);
    for invalid in [OBJECT_DOMAIN + 1, u64::MAX] {
        let exhausted = AtomicU64::new(invalid);
        assert_eq!(allocate_identity(&exhausted), Err(Error::Exhausted));
        assert_eq!(exhausted.load(Ordering::Relaxed), invalid);
    }
    let ordinary = AtomicU64::new(1);
    assert_eq!(allocate_identity(&ordinary), Ok(1));
    assert_eq!(allocate_identity(&ordinary), Ok(2));
}

#[test]
fn generation_exhaustion_leaves_source_retired() {
    let mut service = Service::new(Stub::ready()).unwrap();
    service.approve(Approval::TrustCpuRdseed).unwrap();
    service.identity.generation = u64::MAX;
    let old = service.identity();
    assert_eq!(service.replace(Stub::ready()), Err(Error::Exhausted));
    assert_eq!(service.identity(), old);
    assert_eq!(
        service.approve(Approval::TrustCpuRdseed),
        Err(Error::Retired)
    );
    let mut output = [0xa5; 80];
    assert_eq!(
        service.read_packet(old.object, &mut output),
        Err(Error::Retired)
    );
    assert_eq!(output, [0xa5; 80]);
    assert_eq!(service.provider.calls, 0);
}

struct Stub {
    supported: bool,
    words: usize,
    calls: usize,
    fail_after: usize,
}
impl Stub {
    fn ready() -> Self {
        Self {
            supported: true,
            words: 0,
            calls: 0,
            fail_after: usize::MAX,
        }
    }
}
impl Provider for Stub {
    fn descriptor(&self) -> Descriptor {
        Descriptor {
            source: Source::CpuRdseed,
            quality: Quality::HardwareSeed,
            supported: self.supported,
            virtualized: true,
        }
    }
    fn try_word(&mut self) -> Result<WordResult, Error> {
        self.calls += 1;
        if self.words >= self.fail_after {
            return Ok(WordResult::Retry);
        }
        self.words += 1;
        Ok(WordResult::Ready([0x5a; 8]))
    }
}
#[test]
fn approval_is_required_before_provider_use() {
    let mut service = Service::new(Stub::ready()).unwrap();
    let mut output = [0xa5; 80];
    assert_eq!(
        service.read_packet(service.identity().object, &mut output),
        Err(Error::Unapproved)
    );
    assert_eq!(output, [0xa5; 80]);
    assert_eq!(service.provider.calls, 0);
    service.approve(Approval::TrustCpuRdseed).unwrap();
    assert_eq!(
        service.read_packet(service.identity().object, &mut output),
        Ok(80)
    );
    assert_eq!(&output[..4], b"ERS1");
    assert_eq!(&output[48..], &[0x5a; 32]);
    assert_eq!(service.provider.calls, 4);
}
#[test]
fn unsupported_never_executes_provider() {
    let mut provider = Stub::ready();
    provider.supported = false;
    let mut service = Service::new(provider).unwrap();
    assert_eq!(
        service.approve(Approval::TrustCpuRdseed),
        Err(Error::Unsupported)
    );
    assert_eq!(service.provider.calls, 0);
    let mut output = [0xa5; 80];
    assert_eq!(
        service.read_packet(service.identity().object, &mut output),
        Err(Error::Unsupported)
    );
    assert_eq!(output, [0xa5; 80]);
}
#[test]
fn worst_case_retry_cost_is_explicit_and_bounded() {
    assert_eq!(
        cost(49),
        Ok(Cost {
            admission_bytes: 176,
            max_word_attempts: 16
        })
    );
    assert_eq!(
        cost(80),
        Ok(Cost {
            admission_bytes: 560,
            max_word_attempts: 64
        })
    );
    assert_eq!(
        cost(256),
        Ok(Cost {
            admission_bytes: 3376,
            max_word_attempts: 416
        })
    );
    for bytes in [0, 48, 257, usize::MAX] {
        assert_eq!(cost(bytes), Err(Error::InvalidLength));
    }
}
#[test]
fn partial_fill_is_bounded_and_does_not_publish() {
    let mut provider = Stub::ready();
    provider.fail_after = 1;
    let mut service = Service::new(provider).unwrap();
    service.approve(Approval::TrustCpuRdseed).unwrap();
    let mut output = [0xa5; 80];
    assert_eq!(
        service.read_packet(service.identity().object, &mut output),
        Err(Error::Unavailable)
    );
    assert_eq!(output, [0xa5; 80]);
    assert_eq!(service.provider.calls, 1 + WORD_ATTEMPTS);
}
#[test]
fn foreign_objects_and_replacement_cannot_reuse_approval() {
    let mut service = Service::new(Stub::ready()).unwrap();
    let foreign = Service::new(Stub::ready()).unwrap();
    service.approve(Approval::TrustCpuRdseed).unwrap();
    let old = service.identity();
    let mut output = [0xa5; 80];
    assert_eq!(
        service.read_packet(foreign.identity().object, &mut output),
        Err(Error::Identity)
    );
    service.replace(Stub::ready()).unwrap();
    assert_eq!(service.identity().instance, old.instance);
    assert_eq!(service.identity().generation, old.generation + 1);
    assert_eq!(
        service.read_packet(old.object, &mut output),
        Err(Error::Identity)
    );
    assert_eq!(
        service.read_packet(service.identity().object, &mut output),
        Err(Error::Unapproved)
    );
    service.approve(Approval::TrustCpuRdseed).unwrap();
    service.revoke();
    assert_eq!(
        service.approve(Approval::TrustCpuRdseed),
        Err(Error::Retired)
    );
    assert_eq!(
        service.read_packet(service.identity().object, &mut output),
        Err(Error::Retired)
    );
    assert_eq!(output, [0xa5; 80]);
}
#[test]
fn lengths_are_checked_before_provider_and_max_packet_is_supported() {
    let mut service = Service::new(Stub::ready()).unwrap();
    service.approve(Approval::TrustCpuRdseed).unwrap();
    for len in [0, 1, HEADER_BYTES, PACKET_BYTES + 1] {
        let mut output = [0xa5; PACKET_BYTES + 1];
        assert_eq!(
            service.read_packet(service.identity().object, &mut output[..len]),
            Err(Error::InvalidLength)
        );
        assert_eq!(output, [0xa5; PACKET_BYTES + 1]);
    }
    assert_eq!(service.provider.calls, 0);
    let mut output = [0; PACKET_BYTES];
    assert_eq!(
        service.read_packet(service.identity().object, &mut output),
        Ok(PACKET_BYTES)
    );
    assert_eq!(
        u16::from_le_bytes([output[40], output[41]]) as usize,
        SEED_BYTES
    );
    assert_eq!(&output[42..48], &[0; 6]);
    assert_eq!(service.provider.calls, SEED_BYTES.div_ceil(8));
}
