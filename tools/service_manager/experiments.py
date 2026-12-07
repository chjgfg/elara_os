"""Necessary-gate controls: edit target copies only; compile before one exact assertion."""
import shutil
import hashlib
import json
from pathlib import Path

def run(root,out,snapshot,capture,require,save):
    source=snapshot();results=[]
    policy=json.loads((out/'policy.json').read_text(encoding='utf-8'))
    require(policy['source']==source, 'controls require same-source successful policy run')
    protocol=policy['protocol']
    require(hashlib.sha256(Path(protocol['path']).read_bytes()).hexdigest()==protocol['sha256'], 'protocol artifact changed')
    controls=[
        ('ready-generation','src/service_manager/manager.rs','                    && instance.domain.generation == generation','                    && generation != 0','service_manager::tests::notify_rejects_forgery_old_generation_and_deadline'),
        ('ready-deadline','src/service_manager/manager.rs','                    && now < r.deadline','                    && now <= r.deadline','service_manager::tests::notify_rejects_forgery_old_generation_and_deadline'),
        ('controller','src/service_manager/manager.rs','pid == self.owner.pid && b.identity(pid) == Ok(self.owner.task)','b.identity(pid).is_ok()','service_manager::tests::foreign_task_key_cannot_ready_or_control_manager'),
        ('rollback-scope','src/service_manager/manager.rs','let mask = self.transaction;','let mask = ((1u16 << self.config.len) - 1) as u8;','service_manager::tests::launch_failure_rolls_back_only_current_transaction'),
        ('stop-order','src/service_manager/manager.rs','if blocked {','if false && blocked {','service_manager::tests::stop_is_reverse_dependency_and_waits_for_release'),
        ('crash-bound','src/service_manager/manager.rs','if r.count >= d.burst as usize {','if false && r.count >= d.burst as usize {','service_manager::tests::failure_restart_backoff_capped_and_crash_storm_limited'),
        ('active-cr3','src/memory/virtual_memory.rs','if self.active == Some(id) || self.backend.is_active(id) {','if self.active == Some(id) {','user_runtime::tests::service_manager_runtime::service_collection_retains_remote_cr3_and_consumes_only_mapping_owned_pins_after_detach'),
        ('device-drain','src/service_manager/access.rs','}) || r.pending_device_io() != 0','}) || false','user_runtime::tests::service_manager_runtime::service_collection_retains_published_device_ownership_until_cancel_drain_ack'),
        ('ready-commit','src/service_manager/manager.rs','''                    // Readiness commits the transaction even if the process faults
                    // before the next supervisor poll observes the Ready phase.
                    if (0..self.config.len)
                        .all(|j| self.transaction & (1 << j) == 0 || self.records[j].available())
                    {
                        self.transaction = 0;
                    }''','                    // Transaction completion removed in this target-only control.','service_manager::tests::readiness_commits_start_even_when_exit_precedes_next_poll'),
        ('owner-loss-timer','src/service_manager/manager.rs','            self.stop_mask(all, StopCause::OwnerLost, b);','            let _ = all;','service_manager::tests::owner_loss_cancels_a_pending_restart_immediately'),
        ('domain-signal','src/service_manager/access.rs','if root.task != instance.task || root.service_domain != Some(instance.domain) {','if root.task != instance.task {','user_runtime::tests::service_manager_runtime::service_domain_survives_fork_orphan_and_group_change_and_cannot_signal_outside_domain'),
    ]
    for name,path,old,new,test in controls:
        folder=out/'negative'/source['sha256']/name
        require(not folder.exists(),'negative directory already exists; use a new source digest')
        folder.mkdir(parents=True)
        for tree in ['src','tests']:shutil.copytree(root/tree,folder/tree)
        file=folder/path;text=file.read_text(encoding='utf-8');count=text.count(old)
        require(count==(2 if name=='domain-signal' else 1),'mutation location changed: '+name)
        file.write_text(text.replace(old,new),encoding='utf-8')
        binary=folder/'test.exe'
        build=capture(['rustc','--edition','2021','-D','warnings',*protocol['flags'],'--test',folder/'tests/service_manager/harness.rs','-o',binary])
        result=capture([binary,test,'--exact','--test-threads=1','--nocapture'],expected=101)
        require('assertion' in result['stdout'] and '1 failed' in result['stdout'] and test in result['stdout'] and '0 passed' in result['stdout'],'not the original precise assertion: '+name)
        results.append(dict(gate=name,test=test,build=build,result=result))
        require(snapshot()==source,'production source changed during controls')
        save(out/'negative.json',dict(source=source,results=results))
