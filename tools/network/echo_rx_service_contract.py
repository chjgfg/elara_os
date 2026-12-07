"""Declarative Service Echo RX tests and single-mechanism controls.

Importing this module never builds, runs a guest, or changes host networking.
The mainline runner must strictly compile every mutation and observe its
designated business assertion failure before recording it as necessary.
"""

PREFIX = 'network_runtime::tests::socket_tests::echo_tests::rx_tests::'
ADDED_RUST = [PREFIX + name for name in [
    'echo4_rx_uses_the_actual_readable_creator_before_backend_acceptance',
    'echo4_rx_task_wait_preserves_frame_budget_totals_and_waiting_state',
    'echo4_rx_global_wait_preserves_frame_budget_totals_and_waiting_state',
    'echo4_rx_description_and_complete_interface_binding_guards_are_read_only',
    'echo4_rx_wrong_tuple_and_received_reply_charge_the_worker',
    'echo4_rx_unreferenced_and_foreign_runtime_remain_typed_worker_costs',
    'echo4_rx_creator_dup_and_smallest_live_inherited_reader_follow_original_handles',
]]
RUST_FILES = [
    'src/network_runtime/sockets/mod.rs',
    'src/network_runtime/sockets/echo/mod.rs',
    'src/network_runtime/sockets/echo/tests.rs',
    'src/network_runtime/sockets/echo/rx/mod.rs',
    'src/network_runtime/sockets/echo/rx_tests.rs',
]
RX = 'src/network_runtime/sockets/echo/rx/mod.rs'
GUARDS = PREFIX + 'echo4_rx_description_and_complete_interface_binding_guards_are_read_only'
RUST_CASES = [
    dict(name='echo-original-runtime-admission',
         file='src/network_runtime/sockets/mod.rs',
         old='''        let charged_owner = self
            .rx_attribution(runtime, interface, bytes, owner)
            .owner();''',
         new='        let charged_owner = owner;',
         test=ADDED_RUST[0],
         assertion='actual Echo RX Complete must charge the selected original Runtime reader',
         secondary_assertion='right: Some((IoOwner { pid: Pid(1)'),
    dict(name='echo-live-family9-reference', file=RX,
         old='            SocketIoKind::Echo,',
         new='            SocketIoKind::Datagram,',
         test=ADDED_RUST[0],
         assertion='exact waiting Echo reply must charge the live readable creator',
         secondary_assertion='left: IoOwner { pid: Pid(2)'),
    dict(name='echo-complete-interface-identity', file=RX,
         old='            if description.interface != ingress.interface() {',
         new='            if false && description.interface != ingress.interface() {',
         test=GUARDS,
         assertion='complete foreign InterfaceId cannot borrow an equal-tuple Echo reader',
         secondary_assertion='left: Echo'),
    dict(name='echo-unique-description', file=RX,
         old='            if found.is_some() {',
         new='            if false && found.is_some() {',
         test=GUARDS,
         assertion='duplicate Echo descriptions cannot select a reader',
         secondary_assertion='right: EchoControl'),
    dict(name='echo-readable-description', file=RX,
         old='        if !description.read {',
         new='        if false && !description.read {',
         test=GUARDS,
         assertion='Echo RX description guard mode=1',
         secondary_assertion='right: EchoControl'),
    dict(name='echo-live-description-reference', file=RX,
         old='        if description.references == 0 {',
         new='        if false && description.references == 0 {',
         test=GUARDS,
         assertion='Echo RX description guard mode=0',
         secondary_assertion='right: EchoControl'),
    dict(name='echo-complete-original-binding', file=RX,
         old='        if self.echo_binding(description.interface) != Ok(description.binding) {',
         new='        if false && self.echo_binding(description.interface) != Ok(description.binding) {',
         test=GUARDS,
         assertion='same local address does not replace the complete original binding',
         secondary_assertion='right: EchoControl'),
    dict(name='echo-exact-reply-identifier', file=RX,
         old='            || description.identifier != ingress.identifier()',
         new='            || false && description.identifier != ingress.identifier()',
         test=GUARDS,
         assertion='Echo RX description guard mode=5',
         secondary_assertion='right: EchoControl'),
]
