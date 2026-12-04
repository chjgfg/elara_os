#include "probe.h"
const char *e_host(unsigned index){
    return index&1?"www.youtube.com":"www.baidu.com";
}
el_net_result e_expected(unsigned index){
    if(index==2)return EL_NET_TRUNCATED;
    if(index==3||index==4)return EL_NET_UNSUPPORTED;
    if(index==5||index==6)return EL_NET_INVALID;
    if(index==E_TIMEOUT)return EL_NET_TIMEOUT;
    return EL_NET_OK;
}
el_net_result e_question(unsigned index,unsigned char *p,el_u64 cap,el_u64 *size){
    if(index>=E_CASES)return EL_NET_INVALID;
    const el_net_dns_edns edns={1232,1};
    return index==E_LEGACY
        ?el_net_dns_query(e_host(index),0x1234+index,p,cap,size)
        :el_net_dns_query_edns(e_host(index),0x1234+index,&edns,p,cap,size);
}
el_net_result e_response(unsigned index,int tcp,unsigned char *p,
    el_u64 cap,el_u64 *size){
    if(index>=E_CASES||index==E_TIMEOUT||cap<1024)return EL_NET_INVALID;
    el_u64 at=0;
    el_net_result result=el_net_dns_query(e_host(index),0x1234+index,p,cap,&at);
    if(result!=EL_NET_OK)return result;
    int tc=index==2||index==3||index==4||index==5||(index==E_TCP&&!tcp);
    int legacy=index==1||index==E_LEGACY;
    int large=index==0||(index==E_TCP&&tcp);
    p[2]=(unsigned char)(tc?0x83:0x81);p[3]=0xa0;
    if(!tc){
        const unsigned char a[]={0xc0,12,0,1,0,1,0,0,0,1,0,4,203,0,113,7};
        p[7]=1;el_memcpy(p+at,a,sizeof(a));at+=sizeof(a);
    }
    if(large){
        const unsigned char txt[]={0xc0,12,0,16,0,1,0,0,0,1,2,88};
        el_memcpy(p+at,txt,sizeof(txt));at+=sizeof(txt);
        p[at++]=255;el_memset(p+at,'a',255);at+=255;
        p[at++]=255;el_memset(p+at,'b',255);at+=255;
        p[at++]=87;el_memset(p+at,'c',87);at+=87;p[11]=1;
    }
    if(!legacy){
        const unsigned char opt[]={0,0,41,4,208,0,0,0x80,0,0,0};
        unsigned count=index==6?2:1;
        for(unsigned i=0;i<count;i++){
            el_u64 start=at;el_memcpy(p+at,opt,sizeof(opt));at+=sizeof(opt);p[11]++;
            if(index==3)p[start+5]=1;
            if(index==4)p[start+6]=1;
            if(index==5){p[start+10]=3;p[at++]=0;p[at++]=1;p[at++]=0;}
        }
    }
    *size=at;return EL_NET_OK;
}
