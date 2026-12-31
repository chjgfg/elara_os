//! The default release may grant only the actual Manager-owned netd root.
use super::*;
use crate::service_manager::{Kind, Manager, Ready};
impl Service<'_> {
    pub fn authorize_supervised_manual_config<
        B: Backend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
    >(
        &mut self,
        runtime: &mut Runtime<B, F, V, M, C>,
        manager: &Manager,
        interface: InterfaceId,
    ) -> Result<(), Errno> {
        let pid = Self::supervised_netd(runtime, manager)?;
        self.authorize_manual_config(runtime, pid, interface)
    }

    pub(in crate::network_runtime::sockets) fn supervised_netd<
        B: Backend,
        const F: usize,
        const V: usize,
        const M: usize,
        const C: usize,
    >(
        runtime: &Runtime<B, F, V, M, C>,
        manager: &Manager,
    ) -> Result<Pid, Errno> {
        let index = manager
            .config
            .index("netd")
            .map_err(|_| Errno::Permission)?;
        let definition = manager
            .config
            .definition(index)
            .map_err(|_| Errno::Permission)?;
        if definition.path.text() != "/bin/netd"
            || definition.kind != Kind::Daemon
            || definition.ready != Ready::Notify
            || definition.argc != 2
            || definition.args[0].text() != "netd"
            || definition.args[1].text() != "--supervised"
            || definition.envc != 0
        {
            return Err(Errno::Permission);
        }
        runtime.supervised_process(manager, index)
    }
}
