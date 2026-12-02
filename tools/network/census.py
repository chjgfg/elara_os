"""Named shared-source census. Historical JSON stays immutable."""
from collections import Counter
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
STREAM_TESTS = frozenset([
    'network::tcp::channels::tests::failed_pool_open_keeps_all_external_buffers_and_original_transport_available',
    'network::tcp::channels::tests::foreign_pool_and_network_cannot_release_or_reopen_original_channel',
    'network::tcp::channels::tests::passive_port_rearm_chooses_original_slot_after_unrelated_earlier_slot_is_free',
    'network::tcp::channels::tests::real_tcp_channel_handshake_partial_stream_fin_and_eof_use_original_core',
    'network::tcp::channels::tests::release_requires_active_identity_and_reuses_registered_buffers_without_reusing_tokens',
    'network::tcp::tests::reserved_tests::prebound_passive_buffers_survive_failed_open_rearm_and_stale_generation',
    'network::tcp::tests::reserved_tests::prebound_passive_open_rejects_foreign_lease_and_retains_original_slot',
    'network::tcp::tests::reserved_tests::prebound_passive_open_uses_real_handshake_and_original_byte_buffers',
    'network::tcp::channels::tests::closed_tcp_channel_drains_buffered_payload_before_fin_eof',
])
ABI_TESTS = frozenset([
    'user_runtime::tests::service_tests::socket_tests::tcp4_connect_listen_and_half_close_use_network_stream_capabilities',
    'user_runtime::tests::service_tests::socket_tests::tcp4_open_rejects_malformed_listener_tuple_and_keeps_udp_abi_unchanged',
    'user_runtime::tests::service_tests::socket_tests::tcp4_shutdown_requires_write_capability_before_backend_or_charge',
    'user_runtime::tests::service_tests::socket_tests::tcp4_shutdown_uses_original_task_metadata_budget_and_retries_without_side_effects',
    'network_runtime::tests::socket_tests::denied_tcp_channel_keeps_tombstone_until_every_inherited_reference_closes',
])
BASELINE_TESTS = frozenset([
    'timekeeping::tests::calendar_vectors_and_boundaries',
    'timekeeping::tests::sample_units_fraction_clock_identity_and_wall_adjustment_are_independent',
    'timekeeping::tests::strict_format_and_offset_keep_epoch',
    'timekeeping::tests::rtc_bcd_binary_12_24_and_century',
    'user_runtime::tests::signal_tests::foreground_ticket_capacity_rejects_without_mutation_and_exit_preserves_outer_return',
    'user_runtime::tests::signal_tests::nested_shell_foreground_returns_are_lifo_and_cannot_be_forged',
])
LISTENER_TESTS = frozenset([
    'network::tcp::channels::tests::tcp_quiescence_requires_fin_confirmation_and_drained_flow_queues_without_blocking_siblings',
    'network::tcp::channels::tests::listener_preflight_is_atomic_and_foreign_tokens_cannot_consume_backlog',
    'network::tcp::channels::tests::shared_channel_retirement_isolates_sibling_staged_core_receive_and_sent_history',
    'network::tcp::channels::tests::shared_listener_accepts_distinct_streams_and_close_preserves_accepted_data_and_history',
    'network::tcp::channels::tests::shared_listener_buffer_exhaustion_is_explicit_and_release_rearms_with_fresh_identity',
    'network::tcp::channels::tests::shared_listener_exact_connection_precedes_rearmed_wildcard_for_retransmitted_syn',
    'network::tcp::channels::tests::shared_listener_fifo_follows_handshake_completion_instead_of_socket_slot',
    'network::tcp::channels::tests::shared_listener_fin_before_accept_preserves_payload_then_eof_and_other_ready_peer',
    'network::tcp::channels::tests::shared_listener_half_open_reset_revokes_old_peer_before_same_poll_rebind',
    'network::tcp::channels::tests::shared_listener_queued_reset_discards_only_aborted_peer_and_replenishes_backlog',
    'network::tcp::channels::tests::shared_listener_timeout_prunes_ready_tokens_and_rearms_original_buffers',
    'network::tcp::channels::tests::shared_reservation_cannot_bypass_listener_port_ownership_through_legacy_listen',
    'network::tests::sent_history::tcp_flow_revocation_preserves_sibling_and_udp_ambiguous_notifications',
    'network_runtime::tests::socket_tests::listener_tests::tcp4_backlog_provider_accepts_real_streams_and_final_listener_close_preserves_accepted_references',
    'network_runtime::tests::socket_tests::listener_tests::tcp4_backlog_provider_filters_peer_without_exposing_stream_and_enforces_accepted_rights',
    'user_runtime::tests::service_tests::socket_tests::tcp4_backlog_accept_budget_wait_is_free_and_blocking_wait_drops_pins_before_retry',
    'user_runtime::tests::service_tests::socket_tests::tcp4_backlog_accept_checks_rights_peer_copy_and_distinct_listener_kind_before_dequeue',
    'user_runtime::tests::service_tests::socket_tests::tcp4_backlog_accept_interruption_restarts_and_revalidates_original_service_identity',
    'user_runtime::tests::service_tests::socket_tests::tcp4_backlog_malformed_requests_and_full_handle_table_do_not_consume_pending_peer',
])
IPV6_TESTS = frozenset([
    'network::ipv6::tests::dual_family_same_port_uses_shared_eight_socket_slots_and_distinct_datagrams',
    'network::ipv6::tests::wrong_family_and_foreign_handles_cannot_inspect_send_or_consume_the_other_family',
    'network::ipv6::tests::closing_either_family_purges_only_its_own_same_port_wire_and_preserves_fifo',
    'network::ipv6::tests::selective_udp6_purge_keeps_shared_queue_siblings_and_owned_payload_order',
    'network::ipv6::tests::ipv6_checksum_is_mandatory_and_covers_payload_both_addresses_and_length',
    'network::ipv6::tests::ipv6_base_header_lengths_extensions_and_ethertype_never_become_ipv4_fragments',
    'network::ipv6::tests::ipv6_hop_zero_is_local_and_tx_preserves_flow_label_without_ipv4_id_or_checksum_writes',
    'network::ipv6::tests::ipv6_max_datagram_and_zero_payload_charge_original_packet_and_byte_budgets',
    'network::ipv6::tests::ipv6_send_and_receive_backpressure_keep_payload_and_share_four_entry_queues',
    'network::ipv6::tests::ipv6_recorded_handoff_is_typed_exemption_and_preserves_ipv4_same_port_history',
    'network::ipv6::tests::ipv6_routes_sources_interfaces_time_and_link_lifecycle_are_explicit',
    'network::ipv6::tests::closing_ipv6_does_not_revoke_incomplete_ipv4_reassembly',
    'network::ipv6::tests::ipv6_filter_prefix_boundaries_family_scope_ports_and_order_are_exact',
    'network::ipv6::tests::ipv6_policy_replacement_purges_only_newly_forbidden_family_and_enforces_both_directions',
])
BASE_RECEIPT = 'docs/network-socket-acceptance-2026-11-30.json'
POLICY_SET_TESTS = frozenset(
    'network_runtime::tests::socket_tests::policy_set_tests::'+name for name in [
        'one_process_uses_original_udp_then_tcp_and_listener_for_both_grant_orders',
        'transport_grants_never_mix_ports_prefixes_directions_or_interfaces',
        'duplicate_grants_are_rejected_and_single_or_existing_domains_cannot_expand',
        'foreign_second_interface_fails_atomically_without_binding_runtime_provider',
        'full_policy_set_is_inherited_and_forget_preserves_existing_references',
        'combined_grants_reject_foreign_runtime_and_exited_process_before_mutation',
    ])
DNS_PIPELINE_TESTS = frozenset(
    'network::dns::pipeline::tests::'+name for name in [
        'bad_frame_lengths_and_early_eof_fail_all_flights_without_cache',
        'cancelling_expired_query_reports_every_collateral_failure',
        'cancelling_partly_written_query_aborts_connection_and_accounts_for_sibling',
        'cancelling_queued_query_preserves_live_connection_and_other_request',
        'completed_queries_reuse_connection_without_new_port_or_storage',
        'expired_flight_keeps_timeout_and_fails_only_other_inflight_queries',
        'foreign_network_and_revocation_teardown_do_not_consume_wrong_ownership',
        'four_queries_pipeline_before_any_response_and_match_reverse_split_replies',
        'idle_deadline_retires_connection_and_clears_partial_unsolicited_frame',
        'invalid_configuration_and_exclusive_attachment_do_not_consume_reserved_slot',
        'peer_fin_drains_complete_response_before_retirement',
        'query_budget_retires_then_reconnects_original_buffers_with_fresh_identity',
        'unknown_id_wrong_question_and_duplicate_reply_never_complete_sibling',
        'zero_work_port_wait_and_clock_reversal_cannot_extend_absolute_deadline',
    ])
EDNS_TESTS = frozenset(
    'network::dns::edns::tests::'+name for name in [
        'configured_udp_capacity_never_relaxes_legacy_or_tcp_limits',
        'duplicate_misplaced_compressed_and_unsolicited_opt_are_rejected',
        'extended_rcodes_cannot_be_truncated_into_success_or_nxdomain',
        'hostile_edns_sweep_is_bounded_without_panics',
        'invalid_payload_sizes_fail_before_any_network_reservation',
        'legacy_downgrade_is_typed_and_cannot_accept_oversized_udp',
        'malformed_opt_preserves_pending_metadata_and_empty_cache',
        'opt_metadata_is_not_ttl_authentication_or_cached_server_configuration',
        'option_lengths_boundaries_unknown_options_and_work_limit_are_checked',
        'query_opt_bytes_are_exact_and_legacy_advertises_nothing',
        'retries_preserve_opt_identity_and_original_deadline',
        'tcp_fallback_preserves_opt_for_single_and_persistent_core',
    ])
ND_TESTS = frozenset(
    'network::ipv6::nd::tests::'+name for name in [
        'configuration_requires_static_unicast_ethernet_mtu_and_unique_scoped_identity',
        'dad_never_completes_from_queue_age_failed_budget_or_backend_backpressure',
        'dad_probe_wire_has_unspecified_source_no_option_exact_multicast_and_checksum',
        'tentative_conflicts_from_valid_ns_or_na_disable_address_and_purge_own_wire',
        'malformed_nd_hop_code_checksum_target_and_options_cannot_poison_dad',
        'policy_purge_and_link_cycle_require_a_new_dad_handoff',
        'two_original_stacks_resolve_nd_then_exchange_ethernet_udp_both_directions',
        'unsolicited_unpublished_expired_and_missing_option_na_never_learn_neighbors',
        'ipv4_and_ipv6_compete_for_original_eight_neighbor_slots_and_typed_hops',
        'intended_udp_policy_blocks_before_probe_and_ingress_policy_blocks_learning',
        'multicast_l2_mapping_membership_and_ipv6_destination_are_exact',
        'static_gateway_resolves_next_hop_but_keeps_remote_ipv6_destination',
        'ethernet_udp_mtu_queue_and_byte_packet_budgets_remain_original_and_bounded',
        'nd_unknown_options_are_skipped_but_duplicate_known_and_mac_mismatch_fail',
        'neighbor_retry_deadline_queue_backpressure_and_reachability_expiry_are_explicit',
        'clock_reversal_and_overflow_never_promote_an_unusable_address',
        'minimum_mtu_and_ethernet_source_and_destination_gates_apply_before_delivery',
        'ethernet_socket_close_purges_only_owned_udp_family_and_keeps_sibling_fifo',
        'preferred_address_defends_dad_with_unsolicited_all_nodes_advertisement',
        'filtered_unsent_neighbor_probe_is_revoked_and_rx_budget_is_charged_once',
        'three_neighbor_probes_timeout_without_retaining_or_silently_sending_payload',
        'bounded_nd_truncation_and_mutation_sweep_never_panics_or_accepts_partial_header',
        'link_local_source_never_escapes_its_interface_scope_through_gateway',
    ])
UDP6_RUNTIME_TESTS = frozenset([
    'network_runtime::tests::socket_tests::udp6_tests::udp6_and_udp4_share_eight_descriptions_and_final_close_releases_exact_family',
    'network_runtime::tests::socket_tests::udp6_tests::udp6_duplicate_is_unusable_and_service_clock_never_moves_backwards',
    'network_runtime::tests::socket_tests::udp6_tests::udp6_ethernet_dad_and_nd_use_same_worker_time_budget_and_original_network',
    'network_runtime::tests::socket_tests::udp6_tests::udp6_policy_inherits_without_enlargement_and_foreign_runtime_cannot_authorize',
    'network_runtime::tests::socket_tests::udp6_tests::udp6_policy_rejects_invalid_bounds_and_every_unauthorized_tuple',
    'network_runtime::tests::socket_tests::udp6_tests::udp6_real_connected_receive_filters_peer_keeps_short_buffer_and_zero_message',
    'network_runtime::tests::socket_tests::udp6_tests::udp6_requires_separate_family_grants_and_triples_never_merge_bounds',
    'network_runtime::tests::socket_tests::udp6_tests::udp6_syscall49_uses_actual_service_network_bidirectional_datagrams_and_exit_cleanup',
    'user_runtime::tests::service_tests::socket_tests::udp6_tests::udp6_blocking_network_wait_revalidates_on_wake_without_retaining_user_pins',
    'user_runtime::tests::service_tests::socket_tests::udp6_tests::udp6_exec_cloexec_and_explicit_spawn_inheritance_preserve_exact_socket_references',
    'user_runtime::tests::service_tests::socket_tests::udp6_tests::udp6_fork_network_retain_and_domain_failures_roll_back_all_prior_service_effects',
    'user_runtime::tests::service_tests::socket_tests::udp6_tests::udp6_interrupted_wait_can_restart_but_exited_process_never_replays_it',
    'user_runtime::tests::service_tests::socket_tests::udp6_tests::udp6_malformed_words_and_request_faults_fail_before_backend_or_budget',
    'user_runtime::tests::service_tests::socket_tests::udp6_tests::udp6_open_preserves_network_order_all_address_bits_rights_and_cloexec',
    'user_runtime::tests::service_tests::socket_tests::udp6_tests::udp6_original_task_budget_wait_is_free_and_failure_retains_full_reservation',
    'user_runtime::tests::service_tests::socket_tests::udp6_tests::udp6_usercopy_rights_short_buffer_and_empty_datagrams_reuse_original_gates',
    'user_runtime::tests::service_tests::socket_tests::udp6_tests::udp6_wrong_provider_cannot_transfer_or_partially_release_file_and_socket',
])
TCP6_TESTS = frozenset(
    'network::tcp::ipv6::tests::'+name for name in [
        'tcp6_and_tcp4_compete_for_same_four_ingress_slots_in_fifo_order',
        'tcp6_and_tcp4_share_four_descriptors_and_never_reuse_cross_family_ports',
        'tcp6_corrupt_checksum_header_ports_and_source_never_enter_receive_queue',
        'tcp6_ethernet_nd_real_stream_half_close_quiescence_and_reclaim',
        'tcp6_filter_ports_reject_before_neighbor_disclosure',
        'tcp6_flow_pending_and_purge_distinguish_both_families_and_remote_peers',
        'tcp6_forged_source_mtu_and_stale_lease_fail_before_nd_or_queue_commit',
        'tcp6_loopback_real_handshake_stream_uses_same_service_and_two_original_slots',
        'tcp6_original_four_ingress_slots_and_budget_remain_bounded',
        'tcp6_original_pool_dual_family_streams_release_rearm_and_preserve_buffers',
        'tcp6_reserved_failure_keeps_buffers_identity_port_and_passive_family',
        'tcp6_retirement_purges_staged_core_tx_and_rx_but_keeps_ipv4_sibling',
        'tcp6_route_capacity_failure_rolls_back_address_port_identity_and_buffers',
        'tcp6_tentative_and_absent_routes_do_not_consume_reserved_buffers_or_ports',
        'tcp6_wire_rejection_retains_frame_credit_and_explicit_history_exemption',
    ])
TCP6_RUNTIME_TESTS = frozenset([
    *('network_runtime::tests::socket_tests::tcp6_tests::'+name for name in [
        'tcp6_and_tcp4_exhaust_original_four_channels_without_consuming_failed_open',
        'tcp6_four_protocol_grants_keep_every_order_and_bound_without_extra_pools',
        'tcp6_grants_reject_unicast_prefix_and_direction_violations_independently',
        'tcp6_policy_validates_canonical_prefix_ports_rights_and_default_deny',
        'tcp6_poll_rejects_unauthorized_passive_peer_and_keeps_reference_tombstone',
        'tcp6_real_original_service_streams_partial_reads_eof_fin_and_rearm',
        'tcp6_single_grants_never_authorize_another_transport_or_family',
        'tcp6_synchronous_io_checks_passive_peer_before_background_authorization',
        'tcp6_syscall49_actual_service_partial_stream_eof_dup_and_exit_reclaims_all',
        'ethernet_tests::tcp6_ethernet_original_runtime_dad_nd_and_read_only_policy_share_same_network',
    ]),
    *('user_runtime::tests::service_tests::socket_tests::tcp6_tests::'+name for name in [
        'tcp6_blocking_network_wait_revalidates_on_wake_without_retaining_user_pins',
        'tcp6_direction_usercopy_and_half_close_rights_reuse_original_stream_gates',
        'tcp6_exec_cloexec_and_explicit_spawn_inheritance_preserve_exact_socket_references',
        'tcp6_fork_network_retain_and_domain_failures_roll_back_all_prior_service_effects',
        'tcp6_interrupted_wait_can_restart_but_exited_process_never_replays_it',
        'tcp6_malformed_connect_passive_and_reserved_words_fail_before_backend_or_charge',
        'tcp6_old_provider_compiles_and_returns_explicit_not_implemented_without_fallback',
        'tcp6_open_decodes_all_address_bits_passive_tuple_rights_cloexec_and_stream_kind',
        'tcp6_original_task_budget_wait_is_free_and_failure_retains_full_reservation',
        'tcp6_wrong_provider_cannot_transfer_or_partially_release_file_and_socket',
    ]),
])
SOCKET_ISOLATION_TESTS = frozenset([
    'user_runtime::tests::service_tests::socket_tests::isolation_tests::network_stream_never_aliases_local_ipc_or_charges_generic_read_write',
])
LISTENER6_CORE_TESTS = frozenset(
    'network::tcp::channels::listeners::ipv6_tests::'+name for name in [
        'tcp6_half_open_backlog_consumes_one_original_slot_without_growing',
        'tcp6_listener_fifo_follows_wire_completion_and_close_preserves_binary_streams',
        'tcp6_listener_original_capacity_wait_and_rearm_never_reuse_stream_identity',
        'tcp6_listener_preflight_stale_tokens_and_shared_port_history_are_atomic',
        'tcp6_listener_reset_prunes_only_aborted_peer_and_rearms_original_buffers',
        'tcp6_listener_wrong_family_keeps_pending_and_ready_connections_untouched',
    ])
LISTENER6_RUNTIME_TESTS = frozenset([
    *('network_runtime::tests::socket_tests::listener6_tests::'+name for name in [
        'listener6_requires_own_protocol_grant_without_borrowing_tcp4_or_udp6',
        'listener6_local_port_and_read_write_grants_fail_before_reserving_buffers',
        'listener6_wrong_family_never_dequeues_and_streams_outlive_final_listener_reference',
        'listener6_peer_rejection_releases_only_denied_flow_and_keeps_accepted_rights',
        'listener6_accept_cannot_expand_listener_rights_before_removing_ready_peer',
        'listener6_and_ipv4_listeners_share_pool_and_reject_cross_family_accepts',
        'listener6_denied_peer_returns_original_buffer_before_new_full_backlog',
    ]),
    'network_runtime::tests::socket_tests::tcp6_tests::listener6_syscall49_actual_service_accepts_two_streams_and_exit_reclaims_original_pool',
    *('user_runtime::tests::service_tests::socket_tests::listener6_tests::'+name for name in [
        'listener6_legacy_provider_returns_explicit_not_implemented_without_ipv4_fallback',
        'listener6_open_and_accept_copy_exact_twenty_bytes_across_pages_and_keep_stream_kind',
        'listener6_malformed_backlog_and_accept_frames_fail_before_backend_or_charge',
        'listener6_twenty_byte_write_preflight_rejects_readonly_second_page_without_dequeue',
        'listener6_wrong_family_and_handle_kind_preserve_ready_peer_and_listener_authority',
        'listener6_handle_capacity_and_provider_identity_fail_before_pending_peer_is_removed',
        'listener6_blocking_accept_reuses_task_budget_and_releases_pins_before_wake',
        'listener6_interrupted_accept_restarts_once_and_revalidates_original_provider',
        'listener6_dup_fork_exit_keep_accepted_stream_independent_and_reclaim_exact_references',
    ]),
])
EGRESS_TESTS = frozenset('network::engine::egress::tests::'+name for name in [
    'dual_family_udp_same_port_has_exact_socket_generation_and_full_tuple',
    'repeated_peek_preserves_budget_clock_history_and_original_fifo',
    'rejected_and_backpressured_handoffs_keep_origin_bytes_and_history',
    'exhausted_packet_or_wire_credit_prevents_metadata_handoff_and_charge',
    'port_reuse_interface_recreation_and_foreign_instances_do_not_alias',
    'fragmented_udp_uses_original_tuple_even_when_last_piece_has_no_ports',
    'tcp_origin_includes_family_complete_tuple_and_fresh_transport_epoch',
    'control_and_unbound_transport_have_explicit_cost_paths_without_socket_guessing',
    'dad_peek_never_marks_probe_submitted_or_starts_its_wait',
    'full_recorded_history_prevents_origin_callback_without_consuming_queued_packet',
])
SOCKET_OWNER_TESTS = frozenset('user_runtime::tests::service_tests::socket_tests::ownership_tests::'+name for name in [
    'socket_owner_requires_bound_exact_provider_even_for_matching_object',
    'file_and_local_ipc_object_collisions_never_assign_network_owner',
    'datagram_stream_and_listener_require_exact_network_kind_and_object',
    'only_owned_authorized_network_references_can_supply_a_task',
    'dup_and_fork_keep_creator_until_its_last_reference_then_select_heir',
    'inherited_owner_uses_smallest_pid_after_earlier_task_slot_is_reused',
    'exit_reassignment_never_reuses_retired_task_or_foreign_runtime_owner',
    'exec_cloexec_and_nonlive_states_revalidate_current_network_references',
    'selected_owner_uses_original_task_credit_and_failure_reservation',
    'inherited_selection_charges_heir_bucket_without_worker_or_retired_creator_fallback',
])
WIRE_CHARGE_TESTS = frozenset('network_runtime::tests::socket_tests::wire_tests::'+name for name in [
    'udp4_actual_abi_wait_preserves_queue_and_charges_socket_not_worker',
    'udp6_same_local_port_keeps_family_and_actual_socket_identity',
    'rejection_and_backpressure_charge_full_frame_without_dequeue',
    'same_peer_datagrams_from_distinct_local_ports_keep_separate_objects',
    'forked_holder_inherits_actual_wire_after_last_creator_reference_closes',
    'foreign_runtime_is_denied_before_wire_or_budget_changes',
    'missing_wire_credit_prevents_admission_and_callback',
    'unreferenced_description_is_explicit_separately_accounted_control',
    'tcp4_pending_listener_and_actual_accepting_child_are_charged',
    'tcp6_pending_listener_and_actual_accepting_child_are_charged',
]) | frozenset('network::tcp::channels::tests::wire_tests::'+name for name in [
    'wire_binding_requires_full_tuple_epoch_and_exact_interface',
    'shared_port_pending_binding_becomes_exact_accepted_channel',
])
SELECTION_TESTS = frozenset([
    'network::engine::selection::tests::selected_middle_entry_keeps_unselected_order_and_tracks_exact_bytes',
    'network::engine::selection::tests::same_udp_socket_keeps_fifo_even_across_different_remote_peers',
    'network::engine::selection::tests::identical_replacement_and_replayed_tokens_never_alias_the_new_packet',
    'network::engine::selection::tests::wrap_and_non_head_removal_never_treat_physical_slots_as_fifo_positions',
    'network::engine::selection::tests::non_head_rejection_and_backpressure_leave_every_cursor_and_credit_untouched',
    'network::engine::selection::tests::non_head_budget_clock_and_full_history_fail_before_any_backend_attempt',
    'network::engine::selection::tests::family_and_socket_generation_and_interface_instance_remain_exact',
    'network::engine::selection::tests::original_filter_purge_and_link_reset_cannot_resurrect_selected_packets',
    'network::engine::selection::tests::tcp_distinct_tuples_may_interleave_but_same_stream_never_overtakes',
    'network::engine::selection::tests::control_flow_stays_fifo_while_an_independent_socket_can_pass',
    'network::engine::selection::tests::selected_fragment_cursor_rejects_replay_and_keeps_original_origin_after_interleaving',
    'network::engine::selection::tests::candidate_reads_are_pure_and_selected_dad_probe_commits_only_on_accept',
    'network::queue::tests::wrapped_middle_removal_and_refill_keep_logical_fifo',
    'network::queue::tests::every_wrap_length_and_removal_matches_fifo_model',
    'network::queue::tests::zero_capacity_and_out_of_range_reads_never_index_the_ring',
    'network::fragment::tests::outbound_ticket_exhaustion_never_wraps_or_consumes_ipv4_identifiers',
])
FAIR_TESTS = frozenset(
    'network_runtime::tests::socket_tests::fair_tests::'+name for name in [
        'single_packet_refill_cannot_starve_a_continuously_backlogged_socket',
        'continuous_small_and_large_flows_are_fair_by_real_wire_bytes_and_keep_fifo',
        'exhausted_head_is_skipped_without_borrowing_worker_or_overtaking_same_socket',
        'rejection_and_backpressure_debit_deficit_once_and_preserve_original_packet',
        'all_owner_waits_retain_individual_reasons_and_no_backend_cost',
        'original_wire_budget_blocks_every_candidate_without_runtime_admission',
        'foreign_runtime_cannot_admit_fair_candidates_or_charge_any_bucket',
        'creator_close_reassigns_queued_wire_to_actual_heir_and_final_close_purges_it',
        'denied_control_owner_is_reported_without_blocking_an_independent_owned_socket',
    ]) | frozenset(
    'network_runtime::sockets::fair::scheduler::tests::'+name for name in [
        'drained_turn_advances_before_single_packet_flow_refills',
        'continuous_datagram_preserves_credit_but_fifo_drain_and_refill_cannot_reuse_it',
        'changed_owner_key_cannot_inherit_credit_even_for_identical_live_datagram',
        'blocked_flow_cannot_bank_quanta_across_repeated_waits',
        'unavailable_first_packet_never_selects_later_packet_of_same_key',
        'empty_observation_discards_every_flow_and_turn',
    ])
DHCP_TESTS = frozenset('network::dhcp::tests::'+name for name in [
    'dhcp_exchange_applies_address_route_and_real_udp',
    'dhcp_bootstrap_does_not_enable_general_broadcast_or_zero_source',
    'dhcp_offer_and_ack_require_actual_backend_commit',
    'dhcp_probe_wait_starts_only_after_backend_acceptance_and_next_clock',
    'dhcp_invalid_identity_server_and_options_do_not_change_state',
    'dhcp_ingress_and_egress_filter_and_budget_are_authoritative',
    'dhcp_filter_purge_retries_probe_instead_of_assuming_it_was_sent',
    'dhcp_arp_conflict_declines_and_never_applies_candidate',
    'dhcp_route_capacity_blocks_atomic_application_until_capacity_returns',
    'dhcp_active_tcp_blocks_address_change_without_destroying_transport',
    'dhcp_t1_renews_same_address_without_revoking_udp_capability',
    'dhcp_t2_purges_unsent_unicast_and_broadcasts_rebinding_request',
    'dhcp_nak_revokes_address_route_old_handles_and_pending_frames',
    'dhcp_expiry_via_regular_time_gate_preserves_ipv6_identity_queue_and_socket',
    'dhcp_stop_preserves_manual_route_and_disables_owned_address',
    'dhcp_bounded_attempts_and_checked_identity_do_not_spin_or_wrap',
    'dhcp_two_unconfigured_interfaces_still_reject_duplicate_mac',
    'dhcp_withdrawal_revokes_deferred_icmp_with_accurate_reason',
    'dhcp_removing_owned_route_does_not_steal_later_identical_manual_route',
    'dhcp_same_address_renewal_is_allowed_with_active_transport',
    'dhcp_ack_rejects_wrong_selected_server_and_malformed_lease_without_mutation',
    'dhcp_rebinding_accepts_new_valid_server_and_exposes_its_lease',
    'dhcp_checked_lease_deadline_overflow_leaves_address_disabled',
    'dhcp_applyblocked_conflict_must_not_bind_duplicate_address',
    'dhcp_transport_blocked_candidate_conflict_survives_transport_release',
    'dhcp_blocked_conflict_preserves_original_ingress_filter_and_budget',
    'dhcp_blocked_probe_proof_is_invalidated_by_link_down',
    'dhcp_same_configuration_blocked_renewal_does_not_monitor_new_address_conflicts',
]) | frozenset([
    'network_runtime::sockets::dhcp::tests::dhcp_management_uses_original_network_and_time_gate',
])
CONFIG_CONTROL_TESTS = frozenset([
    'network::engine::query::tests::query_route_view_never_includes_other_interfaces_or_mutates_route_selection',
    'network::engine::query::tests::query_snapshots_validate_instance_generation_and_read_current_configuration',
    'network_runtime::sockets::dhcp_control::tests::dhcp_control_domain_capacity_fails_before_any_existing_grant_changes',
    'network_runtime::sockets::dhcp_control::tests::dhcp_control_each_operation_rechecks_full_interface_generation',
    'network_runtime::sockets::dhcp_control::tests::dhcp_control_shared_interface_requires_identical_trusted_config',
    'network_runtime::sockets::dhcp_control::tests::dhcp_control_ungranted_actor_cannot_borrow_another_control_record',
    'user_runtime::tests::service_tests::socket_tests::dhcp_control_tests::dhcp_control_abi_drives_real_dora_and_requires_backend_and_full_probe_wait',
    'user_runtime::tests::service_tests::socket_tests::dhcp_control_tests::dhcp_control_authorization_rejects_foreign_stale_and_unsafe_config_atomically',
    'user_runtime::tests::service_tests::socket_tests::dhcp_control_tests::dhcp_control_failed_admitted_calls_keep_cost_and_exact_provider_identity',
    'user_runtime::tests::service_tests::socket_tests::dhcp_control_tests::dhcp_control_grant_is_independent_of_query_and_socket_rights',
    'user_runtime::tests::service_tests::socket_tests::dhcp_control_tests::dhcp_control_identity_exhaustion_never_wraps_or_reuses_xid',
    'user_runtime::tests::service_tests::socket_tests::dhcp_control_tests::dhcp_control_inherited_grants_share_identity_and_exit_does_not_stop_lease',
    'user_runtime::tests::service_tests::socket_tests::dhcp_control_tests::dhcp_control_only_grant_confers_neither_query_nor_socket_authority',
    'user_runtime::tests::service_tests::socket_tests::dhcp_control_tests::dhcp_control_original_budget_denial_and_wait_never_mutate',
    'user_runtime::tests::service_tests::socket_tests::dhcp_control_tests::dhcp_control_start_never_overwrites_a_static_address',
    'user_runtime::tests::service_tests::socket_tests::dhcp_control_tests::dhcp_control_validates_and_pins_output_before_any_configuration_effect',
    'user_runtime::tests::service_tests::socket_tests::query_tests::query_abi_copies_actual_state_across_pages_and_charges_original_bucket',
    'user_runtime::tests::service_tests::socket_tests::query_tests::query_abi_invalid_request_or_user_buffer_does_not_charge_or_disclose',
    'user_runtime::tests::service_tests::socket_tests::query_tests::query_authorization_is_atomic_for_foreign_stale_duplicate_and_empty_interfaces',
    'user_runtime::tests::service_tests::socket_tests::query_tests::query_budget_denial_never_pins_discloses_or_bypasses_original_bucket',
    'user_runtime::tests::service_tests::socket_tests::query_tests::query_exhausted_budget_waits_without_output_or_persistent_pins',
    'user_runtime::tests::service_tests::socket_tests::query_tests::query_explicit_grant_filters_real_interface_and_routes_without_socket_authority',
    'user_runtime::tests::service_tests::socket_tests::query_tests::query_inherit_forget_and_exit_preserve_exact_provider_lifecycle',
    'user_runtime::tests::service_tests::socket_tests::query_tests::query_inner_service_key_is_revalidated_after_runtime_entry_without_charge',
    'user_runtime::tests::service_tests::socket_tests::query_tests::query_missing_independent_grant_keeps_admitted_cost_and_never_copies_snapshot',
    'user_runtime::tests::service_tests::socket_tests::query_tests::query_readonly_destination_is_rejected_before_provider_or_budget',
    'user_runtime::tests::service_tests::socket_tests::query_tests::query_second_pin_failure_releases_first_and_preserves_foreign_pin_without_charge',
    'user_runtime::tests::service_tests::socket_tests::query_tests::query_socket_grant_is_independent_and_existing_grants_cannot_be_replaced',
    'user_runtime::tests::service_tests::socket_tests::query_tests::query_task_and_global_budget_denials_never_enter_provider_or_charge',
    'user_runtime::tests::service_tests::socket_tests::query_tests::query_wrong_or_absent_service_never_calls_provider_or_consumes_budget',
])
TOTAL = 841
GROUPS = {'memory':53, 'device':81, 'network':348, 'network_runtime':87,
          'runtime_policy':42, 'user_runtime':226, 'timekeeping':4}

def expected():
    frozen = json.loads((ROOT/BASE_RECEIPT).read_text(encoding='utf-8'))
    if frozen['schema'] != 'elara.network-socket.v1' or frozen['status'] != 'milestone_passed':
        raise AssertionError('original Socket receipt must be formally accepted')
    original = frozen['evidence']['shared']['test_identities']
    if len(original) != len(set(original)) or len(original) != 535:
        raise AssertionError('exact 535 original shared-source identities')
    if set(original) & (STREAM_TESTS | ABI_TESTS) or len(STREAM_TESTS) != 9 or len(ABI_TESTS) != 5:
        raise AssertionError('exactly named nonoverlapping TCP identities')
    previous = set(original) | STREAM_TESTS | ABI_TESTS | BASELINE_TESTS
    if previous & LISTENER_TESTS or len(LISTENER_TESTS) != 19:
        raise AssertionError('exactly nineteen new nonoverlapping listener identities')
    result = previous | LISTENER_TESTS
    if result & IPV6_TESTS or len(IPV6_TESTS) != 14:
        raise AssertionError('exactly fourteen named nonoverlapping IPv6 foundation tests')
    result |= IPV6_TESTS
    if len(result) != 588 or result & POLICY_SET_TESTS or len(POLICY_SET_TESTS) != 6:
        raise AssertionError('all original 588 identities plus six distinct bounded transport grant tests')
    result |= POLICY_SET_TESTS
    if len(result) != 594 or result & DNS_PIPELINE_TESTS or len(DNS_PIPELINE_TESTS) != 14:
        raise AssertionError('all original 594 identities plus fourteen bounded DNS pipeline tests')
    result |= DNS_PIPELINE_TESTS
    if len(result) != 608 or result & EDNS_TESTS or len(EDNS_TESTS) != 12:
        raise AssertionError('all original 608 identities plus twelve bounded EDNS tests')
    result |= EDNS_TESTS
    if len(result) != 620 or result & ND_TESTS or len(ND_TESTS) != 23:
        raise AssertionError('all original 620 identities plus twenty-three bounded Ethernet ND/DAD tests')
    result |= ND_TESTS
    if len(result) != 643 or result & UDP6_RUNTIME_TESTS or len(UDP6_RUNTIME_TESTS) != 17:
        raise AssertionError("all original 643 identities plus seventeen connected UDP6 Runtime/ABI tests")
    result |= UDP6_RUNTIME_TESTS
    if len(result) != 660 or result & TCP6_TESTS or len(TCP6_TESTS) != 15:
        raise AssertionError('all original 660 identities plus fifteen explicit dual-family TCP6 core tests')
    result |= TCP6_TESTS
    if len(result) != 675 or result & TCP6_RUNTIME_TESTS or len(TCP6_RUNTIME_TESTS) != 20:
        raise AssertionError('all original 675 identities plus twenty explicit TCP6 Runtime/syscall49 tests')
    result |= TCP6_RUNTIME_TESTS
    if len(result) != 695 or result & SOCKET_ISOLATION_TESTS or len(SOCKET_ISOLATION_TESTS) != 1:
        raise AssertionError('all original 695 identities plus one TCP4/TCP6 IPC namespace isolation guard')
    result |= SOCKET_ISOLATION_TESTS
    if len(result) != 696 or result & LISTENER6_CORE_TESTS or len(LISTENER6_CORE_TESTS) != 6:
        raise AssertionError('all original 696 identities plus six IPv6 shared listener backlog tests')
    result |= LISTENER6_CORE_TESTS
    if len(result) != 702 or result & LISTENER6_RUNTIME_TESTS or len(LISTENER6_RUNTIME_TESTS) != 17:
        raise AssertionError('all original 702 identities plus seventeen IPv6 listener Runtime and ABI tests')
    result |= LISTENER6_RUNTIME_TESTS
    if len(result) != 719 or result & EGRESS_TESTS or len(EGRESS_TESTS) != 10:
        raise AssertionError('all original 719 identities plus ten read-only egress provenance guards')
    result |= EGRESS_TESTS
    if len(result) != 729 or result & SOCKET_OWNER_TESTS or len(SOCKET_OWNER_TESTS) != 10:
        raise AssertionError('all original 729 identities plus ten current socket ownership guards')
    result |= SOCKET_OWNER_TESTS
    if len(result) != 739 or result & WIRE_CHARGE_TESTS or len(WIRE_CHARGE_TESTS) != 12:
        raise AssertionError('all original 739 identities plus twelve actual wire charging guards')
    result |= WIRE_CHARGE_TESTS
    if len(result) != 751 or result & SELECTION_TESTS or len(SELECTION_TESTS) != 16:
        raise AssertionError('all original 751 identities plus sixteen exact queue selection tests')
    result |= SELECTION_TESTS
    if len(result) != 767 or result & FAIR_TESTS or len(FAIR_TESTS) != 15:
        raise AssertionError('all original 767 identities plus fifteen byte-fair Service guards')
    result |= FAIR_TESTS
    if len(result) != 782 or result & DHCP_TESTS or len(DHCP_TESTS) != 29:
        raise AssertionError('all original 782 identities plus 28 DHCP core and one original-Service management guard')
    result |= DHCP_TESTS
    if len(result) != 811 or result & CONFIG_CONTROL_TESTS or len(CONFIG_CONTROL_TESTS) != 30:
        raise AssertionError('all original 811 identities plus thirty named query and DHCP control gates')
    result |= CONFIG_CONTROL_TESTS
    if len(result) != TOTAL or dict(Counter(name.split('::',1)[0] for name in result)) != GROUPS:
        raise AssertionError('declared complete current census')
    return result

def validate(identities):
    if len(identities) != len(set(identities)) or set(identities) != expected():
        raise AssertionError('every original and named new shared-source identity must execute once')
    return dict(GROUPS)


def validate_network(identities):
    wanted = {name for name in expected() if name.startswith('network::')}
    if len(identities) != len(set(identities)) or set(identities) != wanted:
        raise AssertionError('every original and named new network identity must execute once')
    return len(wanted)


def original_core():
    frozen = json.loads((ROOT/BASE_RECEIPT).read_text(encoding='utf-8'))
    found = []
    def visit(value):
        if isinstance(value, dict):
            if value.get('schema') == 'elara.network-core.v9':
                found.append(value)
            for child in value.values():
                visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)
    visit(frozen['evidence'])
    if len(found) != 1:
        raise AssertionError('one immutable original core receipt')
    return found[0]


def validate_core(value):
    count = validate_network(value['test_identities'])
    if value['unit_tests'] != count:
        raise AssertionError('core summary and exact executed identities must agree')
    runs = [command for command in value['commands']
            if command.get('command') and Path(command['command'][0]).name == 'network-tests.exe']
    if len(runs) != 1 or runs[0]['exit'] != 0:
        raise AssertionError('one successful standalone core test execution')
    executed = re.findall(r'^test (network::\S+) \.\.\. ok$', runs[0]['output'], re.M)
    validate_network(executed)
    if executed != value['test_identities']:
        raise AssertionError('recorded identities must match actual test output')
    if f'test result: ok. {count} passed; 0 failed; 0 ignored' not in runs[0]['output']:
        raise AssertionError('complete current core summary')
    original = original_core()['negative_controls']
    controls = value['negative_controls']
    wanted = {(item['name'],item['file'],item['guard']) for item in original}
    actual = [(item['name'],item['file'],item['guard']) for item in controls]
    if len(wanted) != 105 or len(actual) != len(set(actual)) or set(actual) != wanted:
        raise AssertionError('all 105 original named necessary core controls must remain')
    for item in controls:
        if (item['compile_exit'] != 0 or item['test_exit'] != 101
                or 'assertion' not in item['output'] or '0 passed; 1 failed' not in item['output']):
            raise AssertionError('original core control must compile then hit its assertion')
    return count
