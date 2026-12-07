//! Thin unified-kernel binding; policy and ABI remain in this module's directory.
use crate::service_manager::{self, Control, Outcome};
use crate::{context_for, machine, resume, Call, Exit, Kernel, Spawn, SysResult, APP};
use alloc::{boxed::Box, format};
use core::{assert, assert_eq, format_args, matches};
#[inline(never)]
pub fn syscall(k: &mut Kernel, call: Call) -> SysResult {
    if call.number == service_manager::ABI {
        if let Some(control) = k.services.as_mut() {
            return service_manager::dispatch(control, &mut k.runtime, &mut k.io, call);
        }
        return SysResult::Error(crate::Errno::Permission);
    }
    k.runtime.syscall(call, &mut k.io)
}
#[inline(never)]
pub fn poll(k: &mut Kernel) {
    if let Some(control) = k.services.as_mut() {
        assert!(
            !matches!(
                control.poll(&mut k.runtime, &mut k.io),
                Outcome::Rejected(_)
            ),
            "service supervisor poll"
        );
        #[cfg(feature = "network-netd-supervision")]
        k.io.network.supervise(&mut k.runtime, control);
    }
}
pub fn launch(k: &mut Kernel) -> usize {
    let parent = k
        .runtime
        .spawn(
            APP,
            Spawn {
                bandwidth: crate::task_runtime::policy::Bandwidth {
                    bytes: 1_048_576,
                    period: 1,
                    burst: 1_048_576,
                },
                ..Spawn::default()
            },
        )
        .unwrap();
    k.io.volume.bind(parent.pid).unwrap();
    let output = k.runtime.grant(parent.pid, 1, false, true).unwrap();
    let env = format!("ELARA_STDOUT={output}");
    let child = k
        .runtime
        .spawn_path(
            parent.pid,
            "/bin/init",
            &[b"init"],
            &[env.as_bytes()],
            &[output],
            &mut k.io,
        )
        .expect("real Ring3 init load");
    k.runtime.exit(parent.pid, Exit::Code(0)).unwrap();
    k.runtime.flush_io(&mut k.io).unwrap();
    k.services = Some(Box::new(Control::bind(child.pid.raw(), child.task)));
    k.boots[0] = Some(child);
    let next = k.runtime.dispatch_on(0).unwrap().unwrap();
    k.runtime.reap_root(parent.pid).unwrap();
    machine::print(format_args!(
        "SERVICE_INIT_BOUND pid={} task={}\n",
        child.pid.raw(),
        child.task.slot()
    ));
    resume(context_for(k, next))
}
pub fn finish(k: &mut Kernel) -> ! {
    let control = k.services.as_ref().unwrap();
    let m = control.manager.as_ref().expect("init configured services");
    assert!(m.idle(), "service domain still owned");
    assert_eq!(m.timers(), 0, "service timers leaked");
    #[cfg(feature = "network-netd-supervision")]
    {
        k.io.network.supervision_done(&mut k.runtime);
        k.free += crate::network_probe::DMA_PAGES;
    }
    assert_eq!(
        k.runtime.reap_root(k.boots[0].unwrap().pid).unwrap(),
        Exit::Code(84),
        "real init lifecycle assertions"
    );
    assert_eq!(
        k.runtime.service_resources()[..2],
        [0, 0],
        "service task slots leaked"
    );
    assert_eq!(
        k.runtime.stats().physical.free,
        k.free,
        "service physical pages leaked"
    );
    assert_eq!(k.io.volume.open_descriptions(), 0, "service FDs leaked");
    assert_eq!(
        k.io.volume.bound_processes(),
        0,
        "service file owners leaked"
    );
    assert_eq!(
        k.runtime.service_resources()[3..],
        [0, 0, 0, 0, 0],
        "service IPC/device/retirement resources leaked"
    );
    assert_eq!(
        k.runtime.service_io_owners(),
        0,
        "service I/O owners leaked"
    );
    crate::pass("service_init_ring3_supervision_reboot_reclaim");
    machine::print(format_args!(
        "SERVICE_ACCEPTANCE_OK tasks=0 pages={} fd=0 ipc=0 device=0 timers=0\n",
        k.free
    ));
    machine::print(format_args!("USER_ACCEPTANCE_OK\n"));
    machine::exit(true)
}
