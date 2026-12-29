//! Thin unified-kernel binding; policy and ABI remain in this module's directory.
use crate::service_manager::{self, Control, Outcome};
use crate::{context_for, machine, resume, Call, Exit, Kernel, Spawn, SysResult, APP};
use alloc::{boxed::Box, format};
use core::{assert, assert_eq, format_args, matches};
#[inline(never)]
pub fn syscall(k: &mut Kernel, call: Call) -> SysResult {
    if call.number == service_manager::ABI {
        if let Some(control) = k.services.as_mut() {
            let result = service_manager::dispatch(control, &mut k.runtime, &mut k.io, call);
            #[cfg(feature = "network-default-boot")]
            if let (15, SysResult::Return(raw)) = (call.args[0], result) {
                // op15 already checked the exact controller, and spawn inherited
                // the boot volume binding. Grant before the first user dispatch.
                let console = k.runtime.lookup(raw as u64).expect("new console");
                k.io.volume
                    .grant_policy_writer(console)
                    .expect("bound console");
                k.io.volume
                    .grant_manual_writer(console)
                    .expect("bound console manual writer");
            }
            return result;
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
                pages: if cfg!(feature = "network-https-lifecycle-probe") {
                    512
                } else {
                    128
                },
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
    let output = k
        .runtime
        .grant(
            parent.pid,
            if cfg!(feature = "network-https-lifecycle-probe") {
                3
            } else {
                1
            },
            cfg!(feature = "network-https-lifecycle-probe"),
            true,
        )
        .unwrap();
    let env = format!("ELARA_STDOUT={output}");
    #[cfg(feature = "network-https-lifecycle-probe")]
    let (settings, handles) = {
        let entropy = k
            .runtime
            .grant(parent.pid, k.io.entropy.identity().object, true, false)
            .unwrap();
        k.io.time.prepare(k.runtime.now());
        let time = k
            .runtime
            .grant(parent.pid, k.io.time.object(), true, false)
            .unwrap();
        #[cfg(feature = "network-authenticated-time")]
        let time_control = k
            .runtime
            .grant(parent.pid, k.io.time.control_object(), true, true)
            .unwrap();
        #[cfg(feature = "network-authenticated-time")]
        let result = (
            [
                env.clone(),
                format!("ELARA_ENTROPY={entropy}"),
                format!("ELARA_TLS_TIME={time}"),
                format!("ELARA_TIME_CONTROL={time_control}"),
            ],
            [output, entropy, time, time_control],
        );
        #[cfg(not(feature = "network-authenticated-time"))]
        let result = (
            [
                env.clone(),
                format!("ELARA_ENTROPY={entropy}"),
                format!("ELARA_TLS_TIME={time}"),
            ],
            [output, entropy, time],
        );
        result
    };
    #[cfg(feature = "network-https-lifecycle-probe")]
    let (environment, inherited) = (settings.each_ref().map(|s| s.as_bytes()), &handles[..]);
    #[cfg(not(feature = "network-https-lifecycle-probe"))]
    let (environment, inherited) = ([env.as_bytes()], &[output][..]);
    let child = k
        .runtime
        .spawn_path(
            parent.pid,
            "/bin/init",
            &[b"init"],
            &environment,
            inherited,
            &mut k.io,
        )
        .expect("real Ring3 init load");
    #[cfg(feature = "network-authenticated-time")]
    {
        // NSS can reach a previously untouched page of the retained controller
        // stack. Establish its bounded ownership before init compares child
        // resources; final controller exit still must reclaim every page.
        for page in 0..crate::user_runtime::STACK_PAGES {
            k.runtime
                .fault(
                    child.pid,
                    crate::user_runtime::STACK_BASE + page as u64 * crate::memory::PAGE_SIZE,
                    crate::memory::Access::Write,
                )
                .expect("resident authenticated-time controller stack");
        }
    }
    #[cfg(feature = "network-https-lifecycle-probe")]
    {
        k.io.network.lifecycle_start(&mut k.runtime, child.pid);
        k.runtime.bind_terminal(child.pid, 3).unwrap();
    }
    #[cfg(feature = "network-default-boot")]
    {
        k.runtime
            .grant_diagnostics(child.pid, crate::user_runtime::DIAG_ALL)
            .expect("trusted init diagnostic grant");
        k.diagnostic_owner = Some(k.runtime.io_owner(child.pid).expect("init drain owner"));
    }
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
    #[cfg(feature = "network-default-boot")]
    {
        k.diagnostic_owner = None;
    }
    let control = k.services.as_ref().unwrap();
    let m = control.manager.as_ref().expect("init configured services");
    assert!(m.idle(), "service domain still owned");
    assert_eq!(m.timers(), 0, "service timers leaked");
    #[cfg(feature = "network-netd-supervision")]
    {
        #[cfg(feature = "network-https-lifecycle-probe")]
        k.io.entropy.finish();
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
