//! Actual ServiceAdapter launch, Runtime identity and network grant, no PID fixture.
use super::*;
use crate::network::{InterfaceConfig, Mac, Network};
use crate::network_runtime::sockets::Service;
use crate::service_manager::{Config, Manager, Phase};
use crate::user_runtime::sockets::{ManualConfigAction, ManualIpv4Config};
use core::{assert, assert_eq};

const CONFIG: &[u8] =
    b"netd|/bin/netd|daemon|notify|never|10|5|2|8|3|100|64|10|81920|/home|-|-|netd,--supervised|-";
fn network_files(owner: Pid) -> (NetworkFiles, crate::network::InterfaceId) {
    configured_files(owner, false)
}
fn configured_files(owner: Pid, ipv6: bool) -> (NetworkFiles, crate::network::InterfaceId) {
    let mut network = Network::new().unwrap();
    let interface = network
        .add_interface(
            InterfaceConfig::ethernet_unconfigured(Mac([2, 0, 0, 0, 0, 42]), 1500).unwrap(),
        )
        .unwrap();
    if ipv6 {
        use crate::network::{Ipv6, Ipv6Config};
        let link = Ipv6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        network
            .configure_ipv6(interface, Ipv6Config::new(link, 64, None).unwrap(), 0, 0)
            .unwrap();
    }
    let mut files = Files::new(owner, 0);
    files.path = "/bin/netd";
    (
        NetworkFiles {
            files,
            sockets: Service::new(network).unwrap(),
        },
        interface,
    )
}
fn launch(r: &mut TestRuntime, owner: Boot, io: &mut NetworkFiles) -> Manager {
    let mut manager = Manager::new(Config::parse(CONFIG).unwrap(), owner.pid.raw(), owner.task);
    let instance = ServiceAdapter { runtime: r, io }
        .launch(
            manager.owner,
            domain(owner),
            manager.config.definition(0).unwrap(),
        )
        .unwrap();
    manager.records[0].phase = Phase::Starting;
    manager.records[0].generation = 1;
    manager.records[0].instance = Some(instance);
    manager
}
#[test]
fn managed_ipv6_grant_checks_actual_manager_generation_root_and_program() {
    use crate::network::dhcp::Config as Dhcp;
    use crate::user_runtime::sockets::ManagedIpv6Action as Action;
    let mut r = runtime();
    let owner = controller(&mut r);
    let (mut io, interface) = configured_files(owner.pid, true);
    let mut manager = launch(&mut r, owner, &mut io);
    let pid = r.supervised_process(&manager, 0).unwrap();
    let iid = 17u64.to_be_bytes();
    let service = &mut io.sockets;
    service
        .authorize_dhcp(&mut r, pid, interface, Dhcp::bounded(1))
        .unwrap();
    service.authorize_dhcp_policy(&mut r, pid).unwrap();
    manager.records[0].generation = 2;
    assert_eq!(
        service.authorize_supervised_ipv6(&r, &manager, interface, iid),
        Err(Errno::Permission),
        "IPV6_MANAGER_GENERATION"
    );
    manager.records[0].generation = 1;
    manager.config = Config::parse(b"netd|/bin/other|daemon|notify|never|10|5|2|8|3|100|64|10|81920|/home|-|-|netd,--supervised|-").unwrap();
    assert_eq!(
        service.authorize_supervised_ipv6(&r, &manager, interface, iid),
        Err(Errno::Permission),
        "IPV6_MANAGER_PATH"
    );
    manager.config = Config::parse(CONFIG).unwrap();
    manager.records[0].phase = Phase::Stopping;
    assert_eq!(
        service.authorize_supervised_ipv6(&r, &manager, interface, iid),
        Err(Errno::Permission)
    );
    manager.records[0].phase = Phase::Ready;
    let mut out = [0xa5; 256];
    assert_eq!(
        service.control_managed_ipv6(pid, Action::Start, &mut out),
        Err(Errno::Permission)
    );
    assert_eq!(out, [0xa5; 256]);
    service
        .authorize_supervised_ipv6(&r, &manager, interface, iid)
        .unwrap();
    service
        .control_managed_ipv6(pid, Action::Start, &mut out)
        .unwrap();
    assert_eq!(u64::from_le_bytes(out[32..40].try_into().unwrap()), 2);
    assert_eq!(
        service.control_managed_ipv6(owner.pid, Action::Stop, &mut out),
        Err(Errno::Permission)
    );
    assert_eq!(
        service.query_ipv6(pid, 1, &mut [0; 1024]),
        Err(Errno::Permission)
    );
    assert_eq!(
        service.control_manual_config(pid, ManualConfigAction::Read, &mut out),
        Err(Errno::Permission)
    );
    let child = r
        .spawn_path(
            pid,
            "/bin/netd",
            &[b"netd", b"--supervised"],
            &[],
            &[],
            &mut io,
        )
        .unwrap();
    assert_eq!(
        io.sockets
            .control_managed_ipv6(child.pid, Action::Stop, &mut out),
        Err(Errno::Permission)
    );
    io.sockets.forget(pid);
    assert_eq!(
        io.sockets
            .control_managed_ipv6(pid, Action::Start, &mut out),
        Err(Errno::Permission)
    );
}
#[test]
fn manual_config_supervised_grant_uses_actual_root_without_controller_or_descendant_authority() {
    let mut r = runtime();
    let owner = controller(&mut r);
    let (mut io, interface) = network_files(owner.pid);
    let mut manager = launch(&mut r, owner, &mut io);
    let pid = r.supervised_process(&manager, 0).unwrap();
    let mut out = [0xa5; 256];
    assert_eq!(
        io.sockets
            .control_manual_config(pid, ManualConfigAction::Read, &mut out),
        Err(Errno::Permission)
    );
    io.sockets
        .authorize_supervised_manual_config(&mut r, &manager, interface)
        .unwrap();
    io.sockets
        .control_manual_config(pid, ManualConfigAction::Read, &mut out)
        .unwrap();
    assert_eq!(
        io.sockets
            .control_manual_config(owner.pid, ManualConfigAction::Read, &mut out),
        Err(Errno::Permission)
    );
    assert_eq!(
        io.sockets.query_network(pid, &mut [0; 1024]),
        Err(Errno::Permission)
    );
    let child = r
        .spawn_path(
            pid,
            "/bin/netd",
            &[b"netd", b"--supervised"],
            &[],
            &[],
            &mut io,
        )
        .unwrap();
    assert_eq!(
        io.sockets
            .control_manual_config(child.pid, ManualConfigAction::Read, &mut out),
        Err(Errno::Permission)
    );
    let previous = manager.records[0].instance;
    manager.records[0].instance = Some(Instance {
        pid: child.pid.raw(),
        task: child.task,
        domain: domain(owner),
    });
    assert_eq!(r.supervised_process(&manager, 0), Err(Errno::Permission));
    assert_eq!(
        io.sockets
            .authorize_supervised_manual_config(&mut r, &manager, interface),
        Err(Errno::Permission)
    );
    manager.records[0].instance = previous;
    let config = ManualIpv4Config {
        address: [10, 0, 0, 42],
        prefix: 24,
        dns: [Some([10, 0, 0, 53]), None],
        routes: [None; 8],
    };
    io.sockets
        .control_manual_config(pid, ManualConfigAction::Apply(config), &mut out)
        .unwrap();
    io.sockets.forget(pid);
    assert_eq!(
        io.sockets
            .control_manual_config(pid, ManualConfigAction::Read, &mut out),
        Err(Errno::Permission)
    );
    // A replacement is a genuinely launched new root with a new domain, not a
    // reused numeric PID. The old configuration outlives the old grant.
    let next_domain = Domain {
        generation: 2,
        ..domain(owner)
    };
    let replacement = ServiceAdapter {
        runtime: &mut r,
        io: &mut io,
    }
    .launch(
        manager.owner,
        next_domain,
        manager.config.definition(0).unwrap(),
    )
    .unwrap();
    manager.records[0].instance = Some(replacement);
    manager.records[0].generation = 2;
    io.sockets
        .authorize_supervised_manual_config(&mut r, &manager, interface)
        .unwrap();
    let next = r.lookup(replacement.pid).unwrap();
    io.sockets
        .control_manual_config(next, ManualConfigAction::Read, &mut out)
        .unwrap();
    assert_eq!(&out[96..], &config.encode());
    assert_eq!(u64::from_le_bytes(out[32..40].try_into().unwrap()), 1);
    assert_eq!(
        io.sockets.query_network(next, &mut [0; 1024]),
        Err(Errno::Permission)
    );
    assert_ne!(pid, next);
}
#[test]
fn manual_config_supervised_grant_rejects_forged_records_before_binding_or_configuration() {
    let mut r = runtime();
    let owner = controller(&mut r);
    let (mut io, interface) = network_files(owner.pid);
    let mut manager = launch(&mut r, owner, &mut io);
    let instance = manager.records[0].instance.unwrap();
    let ordinary = r
        .spawn_path(
            owner.pid,
            "/bin/netd",
            &[b"netd", b"--supervised"],
            &[],
            &[],
            &mut io,
        )
        .unwrap();
    let before = io.sockets.stats();
    for phase in [
        Phase::Dormant,
        Phase::Queued,
        Phase::Completed,
        Phase::Stopping,
        Phase::Backoff,
        Phase::Stopped,
        Phase::Failed,
    ] {
        manager.records[0].phase = phase;
        assert_eq!(
            io.sockets
                .authorize_supervised_manual_config(&mut r, &manager, interface),
            Err(Errno::Permission)
        );
    }
    manager.records[0].phase = Phase::Starting;
    for changed in [
        Instance {
            pid: ordinary.pid.raw(),
            task: ordinary.task,
            ..instance
        },
        Instance {
            task: owner.task,
            ..instance
        },
        Instance {
            domain: Domain {
                generation: 2,
                ..instance.domain
            },
            ..instance
        },
        Instance {
            domain: Domain {
                service: 1,
                ..instance.domain
            },
            ..instance
        },
        Instance {
            domain: Domain {
                manager: ordinary.task,
                ..instance.domain
            },
            ..instance
        },
    ] {
        manager.records[0].instance = Some(changed);
        assert_eq!(
            io.sockets
                .authorize_supervised_manual_config(&mut r, &manager, interface),
            Err(Errno::Permission)
        );
    }
    manager.records[0].instance = Some(instance);
    manager.records[0].generation = 0;
    assert_eq!(
        io.sockets
            .authorize_supervised_manual_config(&mut r, &manager, interface),
        Err(Errno::Permission)
    );
    manager.records[0].generation = 2;
    assert_eq!(
        io.sockets
            .authorize_supervised_manual_config(&mut r, &manager, interface),
        Err(Errno::Permission)
    );
    manager.records[0].generation = 1;
    let original_owner = manager.owner;
    manager.owner.task = ordinary.task;
    assert_eq!(
        io.sockets
            .authorize_supervised_manual_config(&mut r, &manager, interface),
        Err(Errno::Permission)
    );
    manager.owner = original_owner;
    assert_eq!(
        r.supervised_process(&manager, usize::MAX),
        Err(Errno::Permission)
    );
    assert_eq!(io.sockets.stats().actors, before.actors);
    assert!(io
        .sockets
        .control_manual_config(
            r.lookup(instance.pid).unwrap(),
            ManualConfigAction::Read,
            &mut [0; 256]
        )
        .is_err());
    manager.records[0].phase = Phase::Ready;
    io.sockets
        .authorize_supervised_manual_config(&mut r, &manager, interface)
        .unwrap();
    let pid = r.lookup(instance.pid).unwrap();
    r.exit(pid, Exit::Code(0)).unwrap();
    assert_eq!(r.supervised_process(&manager, 0), Err(Errno::Permission));
}
#[test]
fn manual_config_supervised_grant_rejects_name_path_args_kind_ready_and_environment_substitution() {
    let mut r = runtime();
    let owner = controller(&mut r);
    let (mut io, interface) = network_files(owner.pid);
    let mut manager = launch(&mut r, owner, &mut io);
    for config in [
        "other|/bin/netd|daemon|notify|never|10|5|2|8|3|100|64|10|81920|/home|-|-|netd,--supervised|-",
        "netd|/bin/prog|daemon|notify|never|10|5|2|8|3|100|64|10|81920|/home|-|-|netd,--supervised|-",
        "netd|/bin/netd|task|completed|never|10|5|2|8|3|100|64|10|81920|/home|-|-|netd,--supervised|-",
        "netd|/bin/netd|daemon|notify|never|10|5|2|8|3|100|64|10|81920|/home|-|-|other,--supervised|-",
        "netd|/bin/netd|daemon|notify|never|10|5|2|8|3|100|64|10|81920|/home|-|-|netd,--for-ticks|-",
        "netd|/bin/netd|daemon|notify|never|10|5|2|8|3|100|64|10|81920|/home|-|-|netd,--supervised,extra|-",
        "netd|/bin/netd|daemon|notify|never|10|5|2|8|3|100|64|10|81920|/home|-|-|netd,--supervised|MODE=test",
    ] {
        manager.config=Config::parse(config.as_bytes()).unwrap();
        assert_eq!(io.sockets.authorize_supervised_manual_config(&mut r,&manager,interface),Err(Errno::Permission));
    }
    manager.config = Config::parse(CONFIG).unwrap();
    io.sockets
        .authorize_supervised_manual_config(&mut r, &manager, interface)
        .unwrap();
    assert_eq!(
        io.sockets
            .authorize_supervised_manual_config(&mut r, &manager, interface),
        Err(Errno::Busy)
    );
}
