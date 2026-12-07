"""Private DHCP/DNS plus the existing reliable HTTP/TCP Ethernet fixture."""
from __future__ import annotations
import http_ethernet_fixture as http
import netd_renewal_fixture as dhcp
import user_http11_ring3_acceptance as oracle

HTTP=bytes((10,0,2,80))
RESPONSE=oracle.REPLIES['/chunked']
BODY=oracle.BODY


class Server(http.Server):
    def __init__(self,scenario):
        if scenario not in ('t1','t2','nak','expiry'):raise ValueError('exact private lease scenario')
        super().__init__({'/chunked':RESPONSE})
        self.scenario=scenario

    def _emit(self,port,state,sequence,flags,payload=b''):
        acknowledgement=(state['client_base']+len(state['received'])+int(state['client_fin']))&http.MASK
        self._send(http.transport.tcp(HTTP,dhcp.ADDRESS,80,port,sequence&http.MASK,acknowledgement,flags,payload))

    def _tcp(self,value):
        if (value['source'],value['target'],value['second'])!=(dhcp.ADDRESS,HTTP,80):
            raise AssertionError('same DHCP DNS answer and explicitly granted private TCP peer')
        # The established fixture owns handshake, sequence, retransmission,
        # response framing and FIN. Translate its original static endpoint
        # internally; only the unchanged granted .80 endpoint is ever sent.
        virtual=dict(value,target=http.HTTP)
        super()._tcp(virtual)

    def _request(self,state):
        super()._request(state)
        if state['row'] is not None:
            state['row']['source_port']=next(port for port,item in self.streams.items() if item is state)

    def _frame(self,frame):
        if len(frame)>=34 and frame[12:14]==bytes.fromhex('0800') and frame[23]==17:
            dhcp.Fixture._frame(self,frame)
            return
        if len(frame)>=14 and frame[12:14]==bytes.fromhex('0806'):
            if len(frame)>=42 and frame[38:42]==HTTP:
                if frame[6:12]!=dhcp.MAC or frame[14:22]!=bytes.fromhex('0001080006040001') or frame[28:32]!=dhcp.ADDRESS:
                    raise AssertionError('exact DHCP-applied HTTP ARP request')
                self._event('TX',frame)
                reply=dhcp.MAC+dhcp.PEER+bytes.fromhex('08060001080006040002')+dhcp.PEER+HTTP+dhcp.MAC+dhcp.ADDRESS
                self._send(reply+bytes(max(0,60-len(reply))))
            else:dhcp.Fixture._frame(self,frame)
            return
        super()._frame(frame)
