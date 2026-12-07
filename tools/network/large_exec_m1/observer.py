"""New canonical18 observer adapter; old precise observer hunks preserved.

The complete observer portion of old proposed_sources is copied verbatim
except the final21/preimage18 assertion. No old loader15 prefix is retained.
"""
from common import ROOT, module, need
old = module('m1_original_observer_primitives', ROOT / 'target/next-large-elf-m1-ring3-candidate-r1/prepare.py')
HERE = old.HERE
require, once, metadata_source = need, old.once, old.metadata_source
MODES, elf_metadata, boot_archive = old.MODES, old.elf_metadata, old.boot_archive

def proposed_sources(mode, meta, canonical):
    require(len(canonical) == 18, 'all canonical eighteen inputs')
    output = dict(canonical)
    preimages = dict(canonical)
    path = 'src/user_runtime/baremetal/main.rs'; text = output[path].decode()
    text = once(text, 'mod cpu;\n', 'mod cpu;\n#[cfg(feature = "large-exec-ring3-probe")]\nmod large_exec_ring3;\n')
    text = once(text, 'struct Kernel {\n', 'struct Kernel {\n    #[cfg(feature = "large-exec-ring3-probe")]\n    large_exec: large_exec_ring3::State,\n')
    text = once(text, '    let mut k = Kernel {\n', '    let mut k = Kernel {\n        #[cfg(feature = "large-exec-ring3-probe")]\n        large_exec: large_exec_ring3::State::new(),\n')
    text = once(text, '    let modes: &[usize] = if EXCEPTION_PROBES {', '    let modes: &[usize] = if cfg!(feature = "large-exec-ring3-probe") {\n        &[]\n    } else if EXCEPTION_PROBES {')
    text = once(text, '    if !EXCEPTION_PROBES {\n        unsafe {\n            (*addr_of_mut!(CONTEXTS)', '    if !EXCEPTION_PROBES && !cfg!(feature = "large-exec-ring3-probe") {\n        unsafe {\n            (*addr_of_mut!(CONTEXTS)')
    text = once(text, '        oom_retries: 0,\n    };\n    let next = k.runtime.dispatch().unwrap().unwrap();\n    let context = context_for(&mut k, next);', '        oom_retries: 0,\n    };\n    #[cfg(feature = "large-exec-ring3-probe")]\n    large_exec_ring3::prepare(&mut k);\n    let next = k.runtime.dispatch().unwrap().unwrap();\n    let context = context_for(&mut k, next);')
    text = once(text, '        let result = k.runtime.syscall(\n            Call {\n                number: context.frame[14],\n                args: [context.frame[8], context.frame[9], context.frame[12]],\n            },\n            &mut k.io,\n        );', '        let call = Call { number: context.frame[14], args: [context.frame[8], context.frame[9], context.frame[12]] };\n        #[cfg(feature = "large-exec-ring3-probe")]\n        let m1_before = large_exec_ring3::before(k, call);\n        let result = k.runtime.syscall(call, &mut k.io);\n        #[cfg(feature = "large-exec-ring3-probe")]\n        large_exec_ring3::observe(k, pid, call, result, m1_before);')
    text = once(text, 'fn finish(k: &mut Kernel) -> usize {\n    machine::out8(0x21, 255);\n    k.runtime.flush_io(&mut k.io).unwrap();', 'fn finish(k: &mut Kernel) -> usize {\n    machine::out8(0x21, 255);\n    k.runtime.flush_io(&mut k.io).unwrap();\n    #[cfg(feature = "large-exec-ring3-probe")]\n    if k.large_exec.active() { large_exec_ring3::finish(k); }')
    output[path] = text.encode()
    path = 'src/user_runtime/baremetal/Cargo.toml'
    output[path] = once(output[path].decode(), 'large-exec = []', 'large-exec = []\nlarge-exec-ring3-probe = ["large-exec"]').encode()
    for name in ('large_exec_ring3.rs', 'm1_sha256.rs'):
        destination = 'src/user_runtime/baremetal/' + name
        require(not (ROOT / destination).exists(), 'observer cannot overwrite existing production source')
        output[destination] = (HERE / name).read_bytes()
    output['src/user_runtime/baremetal/large_exec_ring3_metadata.rs'] = metadata_source(mode, meta)
    require(len(output) == 21 and len(preimages) == 18, 'canonical18 plus exactly three observers')
    return output, preimages
