#include "net.h"
/* Two-case guest prototype; no fixture codec, fake entropy, or host calls. */
static unsigned char bytes[1232];
static el_net_nss_edns_config config;
static char line[256];
static unsigned used,index;
static const char *case_fields;
static el_u64 output;
static __attribute__((noinline)) int prefix(const char *p,const char *key){while(*key)if(*p++!=*key++)return 0;return 1;}
static __attribute__((noinline)) el_u64 decimal(const char *p){
    el_u64 value=0;if(!*p)return 0;
    while(*p){unsigned digit=(unsigned)(*p++-'0');if(digit>9||value>(~(el_u64)0-digit)/10)return 0;value=value*10+digit;}return value;
}
static __attribute__((noinline)) int text(const char *p){
    while(*p){if(used==sizeof(line))return 0;line[used++]=*p++;}return 1;
}
static int number(el_u64 value,int negative){
    char reverse[24];unsigned count=0;
    if(negative){if(!text("-"))return 0;value=0-value;}
    do{reverse[count++]=(char)('0'+value%10);value/=10;}while(value);
    if(count>sizeof(line)-used)return 0;while(count)line[used++]=reverse[--count];return 1;
}
static int record(const char *stage,const el_u64 *values,unsigned count,unsigned signed_mask){
    used=0;if(!text("NSS_EDNS ")||!text(stage)||!text(case_fields))return 0;
    for(unsigned i=0;i<count;i++){
        if(i&&!text(","))return 0;
        if(!number(values[i],(signed_mask&(1u<<i))&&(el_i64)values[i]<0))return 0;
    }
    return text("\n")&&el_write_wait(output,line,used)==(el_i64)used;
}
int el_main(el_u64 argc,char **argv,char **env){
    if(argc!=3||!argv||!argv[1]||!argv[2])return 2;
    el_u64 entropy=0,deadline=0;unsigned seeds=0,deadlines=0,outputs=0;
    for(;env&&*env;env++){
        if(prefix(*env,"ELARA_STDOUT=")){if(outputs++)return 2;output=decimal(*env+13);}
        if(prefix(*env,"ELARA_ENTROPY=")){if(seeds++)return 2;entropy=decimal(*env+14);}
        if(prefix(*env,"ELARA_NET_DEADLINE=")){if(deadlines++)return 2;deadline=decimal(*env+19);if(!deadline)return 2;}
    }
    if(outputs!=1||!output)return 2;
    el_u64 now=el_ticks();if(!deadline)deadline=now+8000;
    if(deadline<=now||deadline-now>8000)return (int)EL_NET_TIMEOUT;
    int failed=0;
    for(index=0;index<2;index++){
        case_fields=index?" case=tc-tcp53-large index=1 values=":" case=edns-udp-large-do index=0 values=";
        el_u64 start=el_ticks(),begin[]={start,deadline};if(!record("BEGIN",begin,2,0))return 23;
        const el_net_dns_edns_config input={{0,53000,54000,deadline,0,EL_NET_DNS_TCP_ON_TC},{1232,1}};
        el_net_nss_edns_report report;el_u64 ip=0x99999999;
        el_net_result result=el_net_nss_edns_load(&input,&config,bytes,sizeof(bytes),&report);
        el_u64 loaded[]={config.sources.dns.server,config.sources.ready,report.transport.files_opened,deadline};
        if(!record("CONFIG",loaded,4,0))return 23;
        if(result==EL_NET_OK)result=el_net_nss_edns_resolve_seeded(argv[index+1],&config,bytes,sizeof(bytes),&ip,&report,entropy);
        el_u64 values[]={result,report.transport.source,ip,(el_u64)report.transport.system_error,
            report.transport.dns.transport,report.transport.dns.fallback_attempted,report.transport.dns.udp_attempts,
            report.transport.dns.tcp_write_bytes,report.transport.dns.tcp_read_bytes};
        if(!record("RESULT",values,9,8))return 23;
        el_u64 opt[]={report.edns.opt_present,report.edns.udp_payload,report.edns.flags,report.edns.rcode,report.edns.version};
        if(!record("OPT",opt,5,0))return 23;
        el_u64 end[]={result,start,el_ticks(),deadline};if(!record("END",end,4,0))return 23;
        failed|=result!=EL_NET_OK;
    }
    return failed;
}
