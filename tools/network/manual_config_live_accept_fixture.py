"""Private peer genuinely initiates a stream into the guest backlog listener."""
import manual_config_live_fixture as base
from manual_config_live_fixture import wire,HTTP,old
INITIAL=bytes((10,0,2,42))
REQUESTS=[b'manual-accepted-before',b'manual-accepted-dup']
RESPONSES=[b'peer-accepted-before',b'peer-accepted-dup']


class Fixture(base.Fixture):
    def __init__(self):
        super().__init__();self.accepted_rows=[];self.passive=None

    def _dns(self,source,target,first,payload):
        super()._dns(source,target,first,payload)
        if first == 53000 and payload[:2] == b'\x5e\x03':
            assert source == INITIAL and self.passive is None,'one exact inbound trigger'
            self.passive=dict(server=700001,client=None,request=b'',responded=0)
            self._send(wire.tcp(HTTP,INITIAL,80,54001,700000,0,2))

    def _tcp(self,p):
        if p['first'] != 54001:return super()._tcp(p)
        state=self.passive
        assert state is not None and p['source'] == INITIAL and p['target'] == HTTP and p['second'] == 80,'exact initiated accepted tuple'
        if p['flags']&4:
            assert state['client'] is not None and not p['payload'],'only established empty reset'
            self.reset_rows.append(p);return
        if p['flags']&2:
            assert p['flags'] == 0x12 and p['ack'] == 700001 and not p['payload'],'real guest SYN/ACK'
            if state['client'] is None:state['client']=p['seq']+1;state['origin']=p['seq']+1
            assert p['seq']+1 == state['client'] and not state['request'],'identical handshake retry only'
            self._send(wire.tcp(HTTP,INITIAL,80,54001,700001,state['client'],0x10));return
        assert p['flags'] in (0x10,0x18) and state['client'] is not None and 700001 <= p['ack'] <= state['server'],'accepted stream remains open'
        data=p['payload']
        if not data:return
        if p['seq'] == state['client']:state['request']+=data;state['client']+=len(data)
        else:
            offset=p['seq']-state['origin'];assert 0 <= offset and offset+len(data) <= len(state['request'])
            assert state['request'][offset:offset+len(data)] == data,'identical inbound retransmission'
        expected=b''.join(REQUESTS);assert expected.startswith(state['request']),'no stale accepted payload'
        index=state['responded']
        if index < 2 and len(state['request']) >= len(b''.join(REQUESTS[:index+1])):
            assert len(state['request']) == len(b''.join(REQUESTS[:index+1])),'one accepted stage at a time'
            response=RESPONSES[index]
            self._send(wire.tcp(HTTP,INITIAL,80,54001,state['server'],state['client'],0x18,response))
            state['server']+=len(response);state['responded']+=1
            self.accepted_rows.append(dict(source=INITIAL.hex(),port=54001,stage=index,
                request_hex=REQUESTS[index].hex(),response_hex=response.hex()))
        else:self._send(wire.tcp(HTTP,INITIAL,80,54001,state['server'],state['client'],0x10))
