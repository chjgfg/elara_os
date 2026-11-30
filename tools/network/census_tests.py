"""Reject same-count identity substitutions and stale historical census gates."""
from copy import deepcopy
import json
from pathlib import Path
import census


def main():
    identities = sorted(name for name in census.expected() if name.startswith('network::'))
    count = len(identities)
    output = ''.join('test '+name+' ... ok\n' for name in identities)
    output += f'test result: ok. {count} passed; 0 failed; 0 ignored\n'
    value = {'unit_tests':count,'test_identities':identities,
             'commands':[{'command':['network-tests.exe'],'exit':0,'output':output}],
             'negative_controls':census.original_core()['negative_controls']}
    assert census.validate_core(value) == census.GROUPS['network']
    cases = []
    def rejects(name, change):
        candidate = deepcopy(value)
        change(candidate)
        try:
            census.validate_core(candidate)
        except AssertionError:
            cases.append(name)
        else:
            raise AssertionError('missing necessary census authority: '+name)
    rejects('stale_184_summary',lambda v:v.update(unit_tests=184))
    rejects('same_count_identity_substitution',lambda v:v['test_identities'].__setitem__(0,'network::unexecuted'))
    rejects('duplicate_identity',lambda v:v['test_identities'].__setitem__(0,identities[1]))
    rejects('output_identity_substitution',lambda v:v['commands'][0].update(output=output.replace(identities[0],'network::unexecuted')))
    rejects('missing_original_control',lambda v:v['negative_controls'].pop())
    rejects('uncompiled_control',lambda v:v['negative_controls'][0].update(compile_exit=1))
    assert len(cases) == 6
    result = {'status':'passed','network':count,'original_controls':105,'rejections':cases}
    path = Path(__file__).resolve().parents[2]/'target/network-stream/census-controls.json'
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    assert json.loads(path.read_text(encoding='utf-8')) == result
    print('NETWORK_CENSUS_CONTROLS_OK network='+str(count)+' original_controls=105 rejected=6',flush=True)


if __name__ == '__main__':
    main()
