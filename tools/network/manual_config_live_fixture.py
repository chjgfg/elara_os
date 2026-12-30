"""Bounded private peer: keep old TCP open across guest manual reconfiguration."""
import manual_config_apply_fixture as base
from manual_config_apply_fixture import old, wire, HTTP, SOURCES


class Fixture(base.Fixture):
    def __init__(self):
        super().__init__()
        self.reset_rows = []

    def _tcp(self,value):
        port = value['first']
        assert value['source'] in SOURCES and value['target'] == HTTP
        assert value['second'] == 80 and port in (54000,54002)
        if port == 54000: assert value['source'] == bytes((10,0,2,42))
        key = (value['source'],port)
        if value['flags'] & 4:
            assert key in self.streams and port == 54000 and not value['payload']
            self.reset_rows.append(value); return
        if value['flags'] & 2:
            assert value['flags'] == 2 and not value['payload']
            state = self.streams.get(key)
            if state is None:
                assert len(self.streams) < 2
                state = dict(client=value['seq']+1,origin=value['seq']+1,syn=110000+port,
                    server=110001+port,request=b'',responded=False,closed=False)
                self.streams[key] = state
            assert not state['responded'] and not state['request'], 'SYN retry only during handshake'
            assert state['origin'] == value['seq']+1
            self._send(wire.tcp(HTTP,value['source'],80,port,state['syn'],state['client'],0x12)); return
        assert key in self.streams
        state = self.streams[key]
        assert value['flags'] & 16 and state['syn'] < value['ack'] <= state['server']
        data = value['payload']
        if data:
            if value['seq'] == state['client']:
                state['request'] += data; state['client'] += len(data)
            else:
                offset = value['seq']-state['origin']
                assert 0 <= offset and offset+len(data) <= len(state['request']), 'no gap or overlap'
                assert state['request'][offset:offset+len(data)] == data, 'identical retransmission bytes'
            expected = b'manual-live-before' if port == 54000 else b'manual-live-after'
            assert expected.startswith(state['request']),'no stale or unexpected payload'
            if state['request'] == expected and not state['responded']:
                response = b'peer-live-before' if port == 54000 else b'peer-live-after'
                self._send(wire.tcp(HTTP,value['source'],80,port,state['server'],state['client'],0x18,response))
                state['server'] += len(response); state['responded'] = True
                self.rows.append(dict(source=value['source'].hex(),port=port,
                    request_hex=state['request'].hex(),response_hex=response.hex()))
            else: self._send(wire.tcp(HTTP,value['source'],80,port,state['server'],state['client'],0x10))
        if value['flags'] & 1:
            assert port == 54002 and state['responded'],'old stream is held, never gracefully closed'
            if not state['closed']:
                assert value['seq']+len(data) == state['client']
                state['client'] += 1; state['closed'] = True
                self._send(wire.tcp(HTTP,value['source'],80,port,state['server'],state['client'],0x11))
                state['server'] += 1
            else: self._send(wire.tcp(HTTP,value['source'],80,port,state['server'],state['client'],0x10))
