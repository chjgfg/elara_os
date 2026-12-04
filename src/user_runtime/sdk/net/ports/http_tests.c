/* Production HTTP pump and typed bounded connector; modeled ABI only. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(c) do{checks++;if(!(c)){fprintf(stderr,"TCP_PORT_HTTP_ASSERT %s line=%d\n",#c,__LINE__);exit(1);}}while(0)
static unsigned checks,cases,opened,closed,used_ports,mode,version;
static el_u64 tick=10,request_size,response_at,first=54000,last=54002;
static unsigned char request_bytes[1536],response[512];
static const char wire[]="HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nbo\r\n2\r\ndy\r\n0\r\n\r\n";
enum { NORMAL,DENY,OPEN_LATE,CLOSE_LATE,CLOSE_FAIL,WOULD_BLOCK };
static el_i64 mock_call(el_u64 call,el_u64 a,el_u64 b,el_u64 c){
    if(call==4)return (el_i64)tick;
    if(call==26){CHECK(a==tick+1&&tick<1000);tick=a;return 0;}
    if(call==8){CHECK(a==7);closed++;if(mode==CLOSE_LATE)tick=1000;return mode==CLOSE_FAIL?-16:0;}
    CHECK(call==49&&c==64);const el_u64 *r=(const el_u64 *)b;
    if(a==3||a==5){CHECK(r[0]==7&&!r[1]&&!r[2]&&!r[3]&&!r[4]&&!r[5]&&!r[6]&&!r[7]);return a==3?0:EL_TCP_FIN_ACKNOWLEDGED;}
    if(a==12){CHECK(r[0]==1&&r[1]==(first|(last<<16))&&r[2]==0x0a000202&&r[3]==80&&r[4]==3&&r[5]==1&&!r[6]&&!r[7]);
        opened++;if(mode==DENY)return -13;if(mode==WOULD_BLOCK)return -EL_AGAIN;
        for(el_u64 port=first;port<=last;port++)if(!(used_ports&(1u<<(port-54000)))){
            used_ports|=1u<<(port-54000);request_size=response_at=0;if(mode==OPEN_LATE)tick=1000;return 7;}
        return -99;
    }
    CHECK(a==1||a==2);CHECK(r[0]==7&&!r[3]&&!r[4]&&!r[5]&&!r[6]&&!r[7]&&r[2]&&r[2]<=1472);
    if(a==1){CHECK(request_size+r[2]<sizeof(request_bytes));memcpy(request_bytes+request_size,(const void *)r[1],r[2]);request_size+=r[2];return (el_i64)r[2];}
    request_bytes[request_size]=0;CHECK(strstr((const char *)request_bytes,version?"GET /robots.txt HTTP/1.1\r\n":"GET /robots.txt HTTP/1.0\r\n"));
    el_u64 n=sizeof(wire)-1-response_at;if(n>r[2])n=r[2];if(n>7)n=7;
    memcpy((void *)r[1],wire+response_at,n);response_at+=n;return (el_i64)n;
}
static el_net_result run(el_net_http_ports_report *report,el_u64 deadline){
    const el_net_http11_limits limits={4096,4096,128,4096};el_u64 used=999;
    el_net_result result=el_net_http_get_ports("www.baidu.com","/robots.txt",0x0a000202,first,last,deadline,version,&limits,response,sizeof(response),&used,report);
    if(result==EL_NET_OK)CHECK(used==report->transfer.info.response.header_bytes+4&&!memcmp(response+used-4,"body",4));
    else CHECK(used==0);
    return result;
}
int main(void){
    el_net_http_ports_report report;
    for(unsigned ordinal=0;ordinal<3;ordinal++){
        version=ordinal&1;CHECK(run(&report,1000)==EL_NET_OK);
        CHECK(report.selection==EL_NET_HTTP_PORT_CONNECTED&&report.transfer.handle==-1&&closed==ordinal+1);
        cases++;
    }
    CHECK(used_ports==7&&opened==3);CHECK(run(&report,1000)==EL_NET_PORT_EXHAUSTED);
    CHECK(report.selection==EL_NET_HTTP_PORT_EXHAUSTED&&report.transfer.system_error==-99&&report.transfer.handle==-1&&closed==3);cases++;
    unsigned before=opened;first=54003;last=54002;CHECK(run(&report,1000)==EL_NET_INVALID&&opened==before&&report.selection==EL_NET_HTTP_PORT_UNOPENED);cases++;
    first=54000;last=54002;tick=1000;CHECK(run(&report,1000)==EL_NET_TIMEOUT&&opened==before&&report.selection==EL_NET_HTTP_PORT_UNOPENED);cases++;
    tick=10;mode=DENY;CHECK(run(&report,1000)==EL_NET_PERMISSION&&report.selection==EL_NET_HTTP_PORT_FAILED&&report.transfer.system_error==-13);cases++;
    mode=WOULD_BLOCK;before=opened;CHECK(run(&report,1000)==EL_NET_IO&&opened==before+1&&report.transfer.system_error==-EL_AGAIN);cases++;
    used_ports=0;mode=OPEN_LATE;before=closed;CHECK(run(&report,1000)==EL_NET_TIMEOUT&&closed==before+1&&report.transfer.handle==-1);cases++;
    tick=10;mode=CLOSE_LATE;CHECK(run(&report,1000)==EL_NET_TIMEOUT&&report.transfer.transfer_result==EL_NET_OK&&report.transfer.handle==-1);cases++;
    tick=10;mode=CLOSE_FAIL;CHECK(run(&report,1000)==EL_NET_IO&&report.transfer.close_error==-16&&report.transfer.handle==7);cases++;
    first=last=54000;used_ports=0;mode=NORMAL;CHECK(run(&report,1000)==EL_NET_OK);
    CHECK(run(&report,1000)==EL_NET_PORT_EXHAUSTED&&used_ports==1);cases+=2;
    const el_net_http11_limits limits={4096,4096,128,4096};el_u64 used=9;
    before=opened;CHECK(el_net_http11_get("www.baidu.com","/",1,0,1000,&limits,response,sizeof(response),&used,&report.transfer)==EL_NET_INVALID&&opened==before);cases++;
    el_net_http_info info;CHECK(el_net_http_get("www.baidu.com","/",1,0,1000,response,sizeof(response),&used,&info)==EL_NET_INVALID&&opened==before);cases++;
    printf("TCP_PORT_HTTP_OK cases=%u checks=%u continuous=3 exhaustion=2 legacy_zero_rejected=2 transport=modeled_only\n",cases,checks);
    return 0;
}
