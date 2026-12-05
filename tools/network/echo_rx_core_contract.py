"""Reviewed Echo4 core identities and real-mechanism mutation declarations only."""

RUST_FILES = [
    'src/network/engine.rs',
    'src/network/engine/ingress/mod.rs',
    'src/network/ingress/mod.rs',
    'src/network/engine/ingress/echo4/mod.rs',
    'src/network/engine/ingress/echo4/tests.rs',
]

ADDED_RUST = [
    'network::engine::ingress::echo4::tests::echo4_preview_carries_complete_interface_and_wire_tuple_without_acceptance',
    'network::engine::ingress::echo4::tests::echo4_preview_is_read_only_for_clock_queues_history_counters_and_budget',
    'network::engine::ingress::echo4::tests::echo4_preview_keeps_non_echo_and_malformed_other_transports_on_original_path',
    'network::engine::ingress::echo4::tests::echo4_preview_requires_reply_type_zero_code_length_and_checksum',
    'network::engine::ingress::echo4::tests::echo4_preview_reuses_original_ipv4_checksum_fragment_and_local_source_gates',
    'network::engine::ingress::echo4::tests::echo4_preview_reuses_original_filter_without_recording_hits',
    'network::engine::ingress::echo4::tests::echo4_preview_reuses_original_ethernet_destination_and_source_validation',
    'network::engine::ingress::echo4::tests::echo4_preview_requires_live_full_interface_and_frame_bound',
]

RUST_CASES = [
    dict(name='echo4-core-reply-type', file='src/network/engine/ingress/echo4/mod.rs',
         old='if ip.data[0] != 0 {', new='if false && ip.data[0] != 0 {',
         test=ADDED_RUST[3], assertion='left: Ok(Candidate',
         secondary_assertion='right: Ok(Worker(NotReply))'),
    dict(name='echo4-core-zero-code', file='src/network/engine/ingress/echo4/mod.rs',
         old='if ip.data[1] != 0 {', new='if false && ip.data[1] != 0 {',
         test=ADDED_RUST[3], assertion='left: Ok(Candidate',
         secondary_assertion='right: Ok(Worker(InvalidCode))'),
    dict(name='echo4-core-icmp-checksum', file='src/network/engine/ingress/echo4/mod.rs',
         old='if wire::checksum(ip.data) != 0 {', new='if false && wire::checksum(ip.data) != 0 {',
         test=ADDED_RUST[3], assertion='left: Ok(Candidate',
         secondary_assertion='right: Ok(Worker(Checksum))'),
    dict(name='echo4-core-ipv4-checksum', file='src/network/wire.rs',
         old='if checksum(&bytes[..header]) != 0 {',
         new='if false && checksum(&bytes[..header]) != 0 {',
         test=ADDED_RUST[4], assertion='left: Ok(Candidate',
         secondary_assertion='right: Err(Packet(Checksum))'),
    dict(name='echo4-core-unfragmented', file='src/network/engine.rs',
         old='''        if header.fragmented() {
            return Ok(Worker(Echo4Skip::Fragmented));
        }''', new='        let _ = header;',
         test=ADDED_RUST[4], assertion='left: Ok(Candidate',
         secondary_assertion='right: Ok(Worker(Fragmented))',
         additional_changes=[dict(file='src/network/wire.rs',
             old='''    if packet.fragmented() {
        return Err(PacketError::Fragment);
    }''', new='')]),
    dict(name='echo4-core-ingress-filter', file='src/network/engine.rs',
         old='''        if decision.action == Action::Drop {
            return Ok(Worker(Echo4Skip::Filtered));
        }''', new='        let _ = decision;',
         test=ADDED_RUST[5], assertion='left: Ok(Candidate',
         secondary_assertion='right: Ok(Worker(Filtered))'),
    dict(name='echo4-core-ethernet-destination', file='src/network/engine.rs',
         old='''                if frame.destination != mac {
                    return Ok(Worker(Echo4Skip::WrongDestination));
                }''', new='                let _ = mac;',
         test=ADDED_RUST[6], assertion='left: Ok(Candidate',
         secondary_assertion='right: Ok(Worker(WrongDestination))'),
    dict(name='echo4-core-local-ipv4', file='src/network/engine.rs',
         old='''        if !self.validate_ip(at, &ip, source_mac)? {
            return Ok(Worker(Echo4Skip::NotLocal));
        }''', new='        let _ = source_mac;',
         test=ADDED_RUST[4], assertion='left: Ok(Candidate',
         secondary_assertion='right: Ok(Worker(NotLocal))'),
    dict(name='echo4-core-full-interface', file='src/network/engine/ingress/echo4/mod.rs',
         old='let at = self.interface_index(interface)?;', new='let at = interface.slot;',
         test=ADDED_RUST[7], assertion='left: Ok(Candidate',
         secondary_assertion='right: Err(StaleInterface)',
         additional_changes=[dict(file='src/network/engine.rs',
             old='''        use ingress::LocalIpv4Ingress::{Candidate, Worker};
        let at = self.interface_index(interface)?;''',
             new='''        use ingress::LocalIpv4Ingress::{Candidate, Worker};
        let at = interface.slot;''')]),
]
