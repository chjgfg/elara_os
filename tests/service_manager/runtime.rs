use super::*;
use crate::service_manager::{Backend as ServiceBackend, Collection, Domain, Instance};
use std::{assert, assert_eq, matches, panic, vec};
struct Files {
    key: ServiceKey,
    actor: Pid,
    image: Vec<u8>,
    denied: u8,
    reads: usize,
    actors: Vec<Pid>,
    path: &'static str,
}
struct NetworkFiles {
    files: Files,
    sockets: crate::network_runtime::sockets::Service<'static>,
}
impl DeviceIo for NetworkFiles {
    fn read(&mut self, _: u64, _: &mut [u8]) -> IoResult {
        panic!("unexpected read")
    }
    fn write(&mut self, _: u64, _: &[u8]) -> IoResult {
        panic!("unexpected write")
    }
    fn files(&mut self) -> Option<&mut dyn FileServices> {
        Some(&mut self.files)
    }
    fn sockets(&mut self) -> Option<&mut dyn SocketServices> {
        Some(&mut self.sockets)
    }
}
#[test]
fn restricted_service_cannot_inherit_controller_diagnostics_but_shell_child_can() {
    let mut r = runtime();
    let owner = controller(&mut r);
    r.grant_diagnostics(owner.pid, DIAG_ALL).unwrap();
    let mut files = Files::new(owner.pid, 0);
    let normal = r
        .spawn_path(owner.pid, "/bin/prog", &[b"prog"], &[], &[], &mut files)
        .unwrap();
    let service = ServiceAdapter {
        runtime: &mut r,
        io: &mut files,
    }
    .launch(owner_id(owner), domain(owner), &definition())
    .unwrap();
    let restricted = r.lookup(service.pid).unwrap();
    assert_eq!(r.process(normal.pid).unwrap().diagnostics, DIAG_ALL);
    assert_eq!(r.process(restricted).unwrap().diagnostics, 0);
    assert_eq!(r.process(owner.pid).unwrap().diagnostics, DIAG_ALL);
}
#[test]
fn restricted_service_does_not_inherit_controller_network_grants_but_ordinary_child_does() {
    use crate::network::{InterfaceConfig, Ipv4, Mac, Network};
    use crate::network_runtime::sockets::{Policy, Service};
    use crate::user_runtime::sockets::{DhcpAction, SocketAddress, UdpOpen};
    let mut r = runtime();
    let owner = controller(&mut r);
    let mut network = Network::new().unwrap();
    let interface = network
        .add_interface(
            InterfaceConfig::ethernet(Mac([2, 0, 0, 0, 0, 1]), Ipv4([10, 0, 2, 15]), 24, 1500)
                .unwrap(),
        )
        .unwrap();
    let mut sockets = Service::new(network).unwrap();
    sockets
        .authorize(
            &mut r,
            owner.pid,
            Policy::udp(
                interface,
                [53000; 2],
                Ipv4([10, 0, 2, 3]),
                32,
                [53; 2],
                [true; 2],
            )
            .unwrap(),
        )
        .unwrap();
    sockets
        .authorize_query(&mut r, owner.pid, [interface])
        .unwrap();
    sockets
        .authorize_dhcp(
            &mut r,
            owner.pid,
            interface,
            crate::network::dhcp::Config::bounded(42),
        )
        .unwrap();
    let mut io = NetworkFiles {
        files: Files::new(owner.pid, 0),
        sockets,
    };
    let normal = r
        .spawn_path(owner.pid, "/bin/prog", &[b"prog"], &[], &[], &mut io)
        .unwrap();
    let service = ServiceAdapter {
        runtime: &mut r,
        io: &mut io,
    }
    .launch(owner_id(owner), domain(owner), &definition())
    .unwrap();
    let child = r.lookup(service.pid).unwrap();
    let mut query = [0; 1024];
    assert_eq!(
        io.sockets.query_network(child, &mut query),
        Err(Errno::Permission)
    );
    let mut status = [0; 256];
    assert_eq!(
        io.sockets
            .control_dhcp(child, DhcpAction::Status, &mut status),
        Err(Errno::Permission)
    );
    let request = UdpOpen {
        local_port: 53000,
        peer: SocketAddress {
            ipv4: [10, 0, 2, 3],
            port: 53,
        },
        read: true,
        write: true,
    };
    assert_eq!(io.sockets.open_udp(child, request), Err(Errno::Permission));
    io.sockets.query_network(normal.pid, &mut query).unwrap();
    io.sockets
        .control_dhcp(normal.pid, DhcpAction::Status, &mut status)
        .unwrap();
    let fd = io.sockets.open_udp(normal.pid, request).unwrap();
    io.sockets.close(fd);
    assert_eq!(io.sockets.stats().sockets, 0);
}
impl Files {
    fn new(actor: Pid, denied: u8) -> Self {
        Self {
            key: ServiceKey::new().unwrap(),
            actor,
            image: elf(),
            denied,
            reads: 0,
            actors: vec![actor],
            path: "/bin/prog",
        }
    }
}
impl FileServices for Files {
    fn key(&self) -> &ServiceKey {
        &self.key
    }
    fn directory(&mut self, actor: Pid, path: &str) -> Result<(), Errno> {
        if self.denied == 1 || !self.actors.contains(&actor) || path != "/home" {
            return Err(Errno::Permission);
        }
        Ok(())
    }
    fn executable(&mut self, actor: Pid, path: &str, _: usize) -> Result<&[u8], Errno> {
        self.reads += 1;
        if self.denied == 2 || !self.actors.contains(&actor) || path != self.path {
            return Err(Errno::Permission);
        }
        Ok(&self.image)
    }
    fn inherit(&mut self, parent: Pid, child: Pid) -> Result<(), Errno> {
        if self.denied == 3 || !self.actors.contains(&parent) {
            return Err(Errno::Permission);
        }
        self.actors.push(child);
        Ok(())
    }
    fn forget(&mut self, pid: Pid) {
        self.actors.retain(|p| *p != pid);
    }
}
impl DeviceIo for Files {
    fn read(&mut self, _: u64, _: &mut [u8]) -> IoResult {
        panic!("unexpected synchronous read")
    }
    fn write(&mut self, _: u64, _: &[u8]) -> IoResult {
        panic!("unexpected synchronous write")
    }
    fn files(&mut self) -> Option<&mut dyn FileServices> {
        Some(self)
    }
}
#[path = "runtime/manual_config/mod.rs"]
mod manual_config;
fn definition() -> crate::service_manager::Definition {
    *crate::service_manager::Config::parse(
        b"a|/bin/prog|daemon|notify|never|10|5|2|8|3|100|64|10|81920|/home|-|-|prog|MODE=test",
    )
    .unwrap()
    .definition(0)
    .unwrap()
}
fn owner_id(owner: Boot) -> Instance {
    Instance {
        pid: owner.pid.raw(),
        task: owner.task,
        domain: domain(owner),
    }
}
fn controller(r: &mut TestRuntime) -> Boot {
    use crate::task_runtime::policy::Bandwidth;
    r.spawn(
        &elf(),
        Spawn {
            bandwidth: Bandwidth {
                bytes: 1_048_576,
                period: 1,
                burst: 1_048_576,
            },
            ..Spawn::default()
        },
    )
    .unwrap()
}
#[test]
fn authorized_service_launch_reuses_loader_cwd_and_budget_and_rolls_back_every_failure() {
    for denied in [1, 2, 3, 4, 5] {
        let mut r = runtime();
        let owner = if denied == 5 {
            r.spawn(&elf(), Spawn::default()).unwrap()
        } else {
            controller(&mut r)
        };
        let mut files = Files::new(owner.pid, denied);
        let before = r.service_resources();
        let mut d = definition();
        if denied == 4 {
            d.limits.pages = 129;
        }
        assert_eq!(
            ServiceAdapter {
                runtime: &mut r,
                io: &mut files
            }
            .launch(owner_id(owner), domain(owner), &d),
            Err(if denied == 5 {
                Errno::Again
            } else {
                Errno::Permission
            })
        );
        assert_eq!(
            r.service_resources(),
            before,
            "failed launch left resources: {denied}"
        );
        assert_eq!(files.actors, vec![files.actor]);
        assert_eq!(files.reads, if denied == 2 || denied == 3 { 1 } else { 0 });
        assert_eq!(r.service_io_owners(), 1);
    }
}
#[test]
fn authorized_spawn_and_exec_descendants_keep_the_original_service_domain() {
    let mut r = runtime();
    let owner = controller(&mut r);
    let mut files = Files::new(owner.pid, 0);
    let instance = ServiceAdapter {
        runtime: &mut r,
        io: &mut files,
    }
    .launch(owner_id(owner), domain(owner), &definition())
    .unwrap();
    let pid = r.lookup(instance.pid).unwrap();
    assert_eq!(r.process(pid).unwrap().limit, 64);
    assert_eq!(r.cwd[instance.task.slot()].text(), "/home");
    let child = r
        .spawn_path(pid, "/bin/prog", &[b"prog"], &[], &[], &mut files)
        .unwrap();
    assert_eq!(
        r.process(child.pid).unwrap().service_domain,
        Some(instance.domain)
    );
    r.dispatch().unwrap();
    r.dispatch().unwrap();
    r.dispatch().unwrap();
    assert_eq!(r.current(), Some(child.pid));
    r.tick().unwrap();
    r.exec_path(child.pid, "/bin/prog", &[b"prog"], &[], &mut files)
        .unwrap();
    assert_eq!(
        r.process(child.pid).unwrap().service_domain,
        Some(instance.domain)
    );
    ServiceAdapter {
        runtime: &mut r,
        io: &mut files,
    }
    .signal(owner_id(owner), instance, true)
    .unwrap();
    r.dispatch().unwrap();
    assert_eq!(
        ServiceAdapter {
            runtime: &mut r,
            io: &mut files
        }
        .collect(instance),
        Ok(Collection::Released(Exit::Signal(9)))
    );
    assert_eq!(files.actors, vec![owner.pid]);
    assert_eq!(r.service_io_owners(), 1);
}
struct DeferredDevice {
    source: IoSource,
    ticket: Option<IoTicket>,
    ack: bool,
}
impl DeviceIo for DeferredDevice {
    fn read(&mut self, _: u64, _: &mut [u8]) -> IoResult {
        panic!("unexpected synchronous read")
    }
    fn write(&mut self, _: u64, _: &[u8]) -> IoResult {
        panic!("unexpected synchronous write")
    }
    fn supports_async(&self, object: u64, _: bool) -> bool {
        object == 44
    }
    fn start_async(&mut self, _: u64, _: bool, _: &[u8]) -> Result<IoTicket, Errno> {
        let t = self.source.issue()?;
        self.ticket = Some(t);
        Ok(t)
    }
    fn poll_async(&mut self, t: IoTicket, _: &mut [u8]) -> IoPoll {
        assert_eq!(self.ticket, Some(t));
        IoPoll::Pending
    }
    fn cancel_async(&mut self, t: IoTicket) -> IoCancel {
        assert_eq!(self.ticket, Some(t));
        if self.ack {
            self.ticket = None;
            IoCancel::Complete
        } else {
            IoCancel::Draining
        }
    }
}
#[test]
fn service_collection_retains_published_device_ownership_until_cancel_drain_ack() {
    let mut r = runtime();
    let owner = r.spawn(&elf(), Spawn::default()).unwrap();
    let (boot, instance) = member(&mut r, owner);
    let fd = r.grant(boot.pid, 44, true, true).unwrap();
    let mut device = DeferredDevice {
        source: IoSource::new(),
        ticket: None,
        ack: false,
    };
    r.dispatch().unwrap();
    r.dispatch().unwrap();
    assert_eq!(
        r.syscall(
            Call {
                number: 22,
                args: [fd, USER_END - 16, 1]
            },
            &mut device
        ),
        SysResult::Switch
    );
    r.exit(boot.pid, Exit::Code(0)).unwrap();
    r.dispatch().unwrap();
    assert_eq!(
        ServiceAdapter {
            runtime: &mut r,
            io: &mut device
        }
        .collect(instance),
        Ok(Collection::Exiting(Exit::Code(0)))
    );
    assert_eq!(r.pending_device_io(), 1);
    assert!(r.process(boot.pid).is_ok());
    device.ack = true;
    r.complete_device_io(&mut device).unwrap();
    assert_eq!(
        ServiceAdapter {
            runtime: &mut r,
            io: &mut device
        }
        .collect(instance),
        Ok(Collection::Released(Exit::Code(0)))
    );
    assert_eq!(r.pending_device_io(), 0);
    assert_eq!(r.service_io_owners(), 1);
}
fn domain(owner: Boot) -> Domain {
    Domain {
        manager: owner.task,
        service: 0,
        generation: 1,
    }
}
fn member(r: &mut TestRuntime, owner: Boot) -> (Boot, Instance) {
    let boot = r
        .spawn(
            &elf(),
            Spawn {
                parent: Some(owner.pid),
                ..Spawn::default()
            },
        )
        .unwrap();
    let domain = domain(owner);
    r.processes[boot.task.slot()]
        .as_mut()
        .unwrap()
        .service_domain = Some(domain);
    (
        boot,
        Instance {
            pid: boot.pid.raw(),
            task: boot.task,
            domain,
        },
    )
}
#[test]
fn service_collection_retains_remote_cr3_and_consumes_only_mapping_owned_pins_after_detach() {
    for pinned in [false, true] {
        let mut r = runtime();
        let free = r.stats().physical.free;
        let owner = r.spawn(&elf(), Spawn::default()).unwrap();
        let (boot, instance) = member(&mut r, owner);
        let mut device = io();
        if pinned {
            r.memory
                .pin_access(boot.space, STACK_BASE, Access::Write)
                .unwrap();
        }
        r.memory.backend().remote.set(Some(boot.space));
        r.exit(boot.pid, Exit::Code(7)).unwrap();
        assert_eq!(r.wait(owner.pid, boot.pid), Err(Error::Parent));
        r.dispatch().unwrap();
        assert_eq!(
            ServiceAdapter {
                runtime: &mut r,
                io: &mut device
            }
            .collect(instance),
            Ok(Collection::Exiting(Exit::Code(7)))
        );
        assert!(
            r.process(boot.pid).is_ok(),
            "pending collection lost service ownership"
        );
        // Mapping-owned pins are consumed by destroy after the original stop and
        // active-CR3 gates pass. Published device buffers have a separate drain gate.
        r.memory.backend().remote.set(None);
        r.dispatch().unwrap();
        assert_eq!(
            ServiceAdapter {
                runtime: &mut r,
                io: &mut device
            }
            .collect(instance),
            Ok(Collection::Released(Exit::Code(7)))
        );
        assert!(r.process(boot.pid).is_err());
        r.exit(owner.pid, Exit::Code(0)).unwrap();
        r.dispatch().unwrap();
        r.reap_root(owner.pid).unwrap();
        assert_eq!(r.service_resources(), [0, 0, free as u64, 0, 0, 0, 0, 0]);
    }
}
#[test]
fn service_domain_survives_fork_orphan_and_group_change_and_cannot_signal_outside_domain() {
    let mut r = runtime();
    let owner = r.spawn(&elf(), Spawn::default()).unwrap();
    let (boot, instance) = member(&mut r, owner);
    let outsider = r.spawn(&elf(), Spawn::default()).unwrap();
    let mut device = io();
    r.dispatch().unwrap();
    assert_eq!(r.dispatch().unwrap().unwrap().pid, boot.pid);
    let child = r.fork(boot.pid, &mut device).unwrap();
    assert_eq!(
        r.process(child.pid).unwrap().service_domain,
        Some(instance.domain)
    );
    r.exit(boot.pid, Exit::Code(0)).unwrap();
    r.dispatch().unwrap();
    assert_eq!(r.process(child.pid).unwrap().parent, None);
    assert_eq!(r.reap_root(child.pid), Err(Error::Parent));
    assert_eq!(
        ServiceAdapter {
            runtime: &mut r,
            io: &mut device
        }
        .collect(instance),
        Ok(Collection::Exiting(Exit::Code(0)))
    );
    let owner_id = Instance {
        pid: owner.pid.raw(),
        task: owner.task,
        domain: domain(owner),
    };
    let forged = Instance {
        pid: outsider.pid.raw(),
        task: outsider.task,
        ..instance
    };
    assert_eq!(
        ServiceAdapter {
            runtime: &mut r,
            io: &mut device
        }
        .signal(owner_id, forged, true),
        Err(Errno::Permission)
    );
    ServiceAdapter {
        runtime: &mut r,
        io: &mut device,
    }
    .signal(owner_id, instance, true)
    .unwrap();
    r.dispatch().unwrap();
    assert_eq!(
        ServiceAdapter {
            runtime: &mut r,
            io: &mut device
        }
        .collect(instance),
        Ok(Collection::Released(Exit::Code(0)))
    );
    assert!(!matches!(
        r.state(outsider.pid).unwrap(),
        ProcessState::Zombie { .. }
    ));
    assert!(
        ServiceAdapter {
            runtime: &mut r,
            io: &mut device
        }
        .collect(instance)
        .is_err(),
        "duplicate exit must not reap again"
    );
}
#[test]
fn management_copyout_checks_entire_range_before_writing_and_unpins_both_pages() {
    let mut r = runtime();
    let p = r.spawn(&elf(), Spawn::default()).unwrap();
    let at = STACK_BASE + 4096 - 64;
    service_copy_out(&mut r, p.pid, at, &[19; 128]).unwrap();
    let mut result = [0; 128];
    r.read_user(p.pid, at, &mut result).unwrap();
    assert_eq!(result, [19; 128]);
    assert_eq!(
        service_copy_out(&mut r, p.pid, USER_END - 64, &[7; 128]),
        Err(Errno::Fault)
    );
    assert_eq!(
        service_copy_out(&mut r, p.pid, p.entry, &[7; 128]),
        Err(Errno::Fault)
    );
    r.exit(p.pid, Exit::Code(0)).unwrap();
    r.dispatch().unwrap();
    assert_eq!(r.reap_root(p.pid), Ok(Exit::Code(0)));
}
#[test]
fn real_management_abi_requires_controller_task_and_validated_configuration() {
    use crate::service_manager::{dispatch as manage, Control, ABI};
    let mut r = runtime();
    let owner = r.spawn(&elf(), Spawn::default()).unwrap();
    let foreign = r.spawn(&elf(), Spawn::default()).unwrap();
    r.dispatch().unwrap();
    let mut device = io();
    let mut c = Control::bind(foreign.pid.raw(), foreign.task);
    let call = Call {
        number: ABI,
        args: [0, STACK_BASE, 1],
    };
    assert_eq!(
        manage(&mut c, &mut r, &mut device, call),
        SysResult::Error(Errno::Permission)
    );
    c = Control::bind(owner.pid.raw(), owner.task);
    assert_eq!(
        manage(&mut c, &mut r, &mut device, call),
        SysResult::Error(Errno::Invalid)
    );
    assert!(c.manager.is_none());
    assert_eq!(r.service_resources()[0], 2);
}

#[test]
fn controller_console_domain_cleans_orphaned_jobs_before_collecting_and_rejects_foreign_calls() {
    use crate::service_manager::{dispatch as manage, Control, ABI};
    let mut r = runtime();
    let owner = controller(&mut r);
    let outsider = r.spawn(&elf(), Spawn::default()).unwrap();
    r.grant_diagnostics(owner.pid, DIAG_ALL).unwrap();
    let mut files = Files::new(owner.pid, 0);
    let token = r.grant(owner.pid, 44, true, false).unwrap();
    let header = STACK_BASE;
    let path = header + 128;
    let handles = path + 32;
    let mut launch = [0u8; 64];
    for (i, value) in [path, 9, 0, 0, 0, 0, handles, 1].iter().enumerate() {
        launch[i * 8..i * 8 + 8].copy_from_slice(&u64::to_le_bytes(*value));
    }
    r.write_user_for_test(owner.pid, header, &launch).unwrap();
    r.write_user_for_test(owner.pid, path, b"/bin/prog")
        .unwrap();
    r.write_user_for_test(owner.pid, handles, &token.to_le_bytes())
        .unwrap();
    r.dispatch().unwrap();
    let mut c = Control::bind(owner.pid.raw(), owner.task);
    c.manager = Some(crate::service_manager::Manager::new(
        crate::service_manager::Config::parse(
            b"a|/bin/prog|daemon|notify|never|10|5|2|8|3|100|64|10|81920|/home|-|-|prog|MODE=test",
        )
        .unwrap(),
        owner.pid.raw(),
        owner.task,
    ));
    let start = Call {
        number: ABI,
        args: [15, header, 0],
    };
    let baseline = r.service_resources();
    let wrong_task = c.task;
    c.task = outsider.task;
    assert_eq!(
        manage(&mut c, &mut r, &mut files, start),
        SysResult::Error(Errno::Permission)
    );
    c.task = wrong_task;
    files.denied = 2;
    assert_eq!(
        manage(&mut c, &mut r, &mut files, start),
        SysResult::Error(Errno::Permission)
    );
    assert_eq!(r.service_resources(), baseline);
    assert_eq!(files.actors, vec![owner.pid]);
    files.denied = 0;
    let instance_pid = match manage(&mut c, &mut r, &mut files, start) {
        SysResult::Return(pid) if pid > 0 => pid as u64,
        other => panic!("console domain launch must succeed: {other:?}"),
    };
    let console = r.lookup(instance_pid).unwrap();
    let domain = r.process(console).unwrap().service_domain.unwrap();
    assert_eq!(domain.service, u8::MAX);
    assert_eq!(r.process(console).unwrap().diagnostics, DIAG_ALL);
    assert!(r
        .process(console)
        .unwrap()
        .handles
        .iter()
        .flatten()
        .any(|h| h.token == token));
    assert_eq!(
        manage(&mut c, &mut r, &mut files, start),
        SysResult::Error(Errno::Busy)
    );
    assert_eq!(
        manage(
            &mut c,
            &mut r,
            &mut files,
            Call {
                number: ABI,
                args: [16, instance_pid, 0]
            }
        ),
        SysResult::Error(Errno::Again)
    );
    r.dispatch().unwrap();
    assert_eq!(r.current(), Some(outsider.pid));
    assert_eq!(
        manage(&mut c, &mut r, &mut files, start),
        SysResult::Error(Errno::Permission)
    );
    r.dispatch().unwrap();
    assert_eq!(r.current(), Some(console));
    let job = r.fork(console, &mut files).unwrap();
    r.processes[job.task.slot()].as_mut().unwrap().group = job.pid.raw();
    r.exit(console, Exit::Signal(9)).unwrap();
    r.dispatch().unwrap();
    r.dispatch().unwrap();
    while r.current() != Some(owner.pid) {
        r.dispatch().unwrap();
    }
    assert_eq!(r.process(job.pid).unwrap().parent, None);
    assert_eq!(r.process(job.pid).unwrap().service_domain, Some(domain));
    let collect = Call {
        number: ABI,
        args: [16, instance_pid, 0],
    };
    assert_eq!(
        manage(&mut c, &mut r, &mut files, collect),
        SysResult::Error(Errno::Again)
    );
    assert!(matches!(
        r.state(job.pid).unwrap(),
        ProcessState::Zombie { .. }
    ));
    r.dispatch().unwrap();
    while r.current() != Some(owner.pid) {
        r.dispatch().unwrap();
    }
    assert_eq!(
        manage(&mut c, &mut r, &mut files, collect),
        SysResult::Return(Exit::Signal(9).status())
    );
    assert!(r.lookup(instance_pid).is_err());
    assert!(r.lookup(job.pid.raw()).is_err());
    assert!(!matches!(
        r.state(outsider.pid).unwrap(),
        ProcessState::Zombie { .. }
    ));
    assert_eq!(r.service_resources(), baseline);
    assert_eq!(
        manage(&mut c, &mut r, &mut files, collect),
        SysResult::Error(Errno::NotFound)
    );
    let next_pid = match manage(&mut c, &mut r, &mut files, start) {
        SysResult::Return(pid) if pid > 0 => pid as u64,
        other => panic!("replacement console: {other:?}"),
    };
    let next = r.lookup(next_pid).unwrap();
    assert_eq!(
        r.process(next).unwrap().service_domain.unwrap().generation,
        domain.generation + 1
    );
    assert_eq!(
        manage(&mut c, &mut r, &mut files, collect),
        SysResult::Error(Errno::Permission)
    );
    r.exit(next, Exit::Code(7)).unwrap();
    r.dispatch().unwrap();
    while r.current() != Some(owner.pid) {
        r.dispatch().unwrap();
    }
    assert_eq!(
        manage(
            &mut c,
            &mut r,
            &mut files,
            Call {
                number: ABI,
                args: [16, next_pid, 0]
            }
        ),
        SysResult::Return(7)
    );
    assert_eq!(r.service_resources(), baseline);
    // Loss of the bound controller also closes its console domain through poll.
    let final_pid = match manage(&mut c, &mut r, &mut files, start) {
        SysResult::Return(pid) if pid > 0 => pid as u64,
        other => panic!("final console: {other:?}"),
    };
    r.exit(owner.pid, Exit::Code(1)).unwrap();
    c.poll(&mut r, &mut files);
    assert!(matches!(
        r.state(r.lookup(final_pid).unwrap()).unwrap(),
        ProcessState::Zombie { .. }
    ));
    r.dispatch().unwrap();
    c.poll(&mut r, &mut files);
    assert!(r.lookup(final_pid).is_err());
}
