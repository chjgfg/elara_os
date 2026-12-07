//! Real Runtime/syscall tests intentionally retain the default unsupported provider.
use super::*;

fn words() -> [u64; 8] {
    [10, 0, 0x20010db812345678, 0x9abcdef013572468, 3, 1, 0, 0]
}

#[test]
fn echo6_valid_syscall_reaches_default_notimplemented_without_socket_or_handle() {
    let (mut r, p, mut io) = setup();
    let before = r.io_totals();
    let handles = r.process(p.pid).unwrap().handles.iter().flatten().count();
    assert_eq!(
        request(&mut r, p, &mut io, 0, words()),
        SysResult::Error(Errno::NotImplemented)
    );
    assert_eq!(r.io_totals(), (before.0 + 1, before.1));
    assert_eq!(
        r.process(p.pid).unwrap().handles.iter().flatten().count(),
        handles
    );
    assert!(io.net.objects.is_empty() && io.net.sent.is_empty());
    assert_eq!(r.stats().physical.pinned, 0);
}

#[test]
fn echo6_malformed_open_never_charges_or_reaches_any_existing_transport() {
    let (mut r, p, mut io) = setup();
    let before = r.io_totals();
    for (index, value) in [(1, 1), (6, 1), (7, 1), (4, 0), (4, 4), (5, 2), (0, 11)] {
        let mut header = words();
        header[index] = value;
        assert_eq!(
            request(&mut r, p, &mut io, 0, header),
            SysResult::Error(Errno::Invalid)
        );
    }
    for bytes in [0, 63, 65] {
        assert_eq!(
            invoke(&mut r, &mut io, 49, [0, STACK_BASE, bytes]),
            SysResult::Error(Errno::Invalid)
        );
    }
    assert_eq!(r.io_totals(), before);
    assert!(
        io.net.objects.is_empty()
            && io.net.udp6_opened.is_empty()
            && io.net.tcp_opened.is_empty()
            && io.net.tcp6_opened.is_empty()
    );
    assert_eq!(r.stats().physical.pinned, 0);
}
