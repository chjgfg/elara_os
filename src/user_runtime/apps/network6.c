#include "../sdk/elara.h"
static el_u64 output;
static void trace(const char *s){el_write_all(output,s,el_strlen(s));}
static el_u64 number(const char *s){el_u64 n=0;while(*s>='0'&&*s<='9')n=n*10+(el_u64)(*s++-'0');return *s?0:n;}
static void decimal(char out[24],el_u64 n){char digits[24];unsigned len=0;do{digits[len++]=(char)('0'+n%10);n/=10;}while(n);unsigned i=0;while(len)out[i++]=digits[--len];out[i]=0;}
static el_i64 connected6(el_u64 port,el_u64 last,el_u64 peer,el_u64 rights,int cloexec){
    const unsigned char address[16]={0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,(unsigned char)last};
    return el_udp6_open(port,address,peer,rights,cloexec);
}
int el_main(el_u64 argc,char **argv,char **envp) {
    for(el_u64 i=0;envp[i];i++){
        const char *s=envp[i],*key="ELARA_STDOUT=";while(*key&&*s==*key){s++;key++;}
        if(!*key){while(*s)output=output*10+(el_u64)(*s++-'0');}
    }
    int after=argc==4&&el_equal(argv[1],"after");
    if(!after&&(argc!=2||argv[1][1]||argv[1][0]<'0'||argv[1][0]>'1'))return 101;
    el_u64 side=after?0:(el_u64)(argv[1][0]-'0'),port=22000+side,peer=22001-side,ip=2-side;
    el_i64 fd,copy;
#ifdef ELARA_UDP6_RX_OWNER_PROBE
    el_i64 foreign=-1;
#endif
    if(after){
        copy=(el_i64)number(argv[2]);fd=(el_i64)number(argv[3]);
        if(!copy||!fd||el_udp_send((el_u64)fd,"x",1,0)!=-9)return 121;
        trace("RING3_UDP6_EXEC_CLOEXEC_OK\n");
#ifdef ELARA_UDP6_RX_OWNER_PROBE
        foreign=connected6(22002,2,22001,2,0);
        if(foreign<0||el_udp_send((el_u64)foreign,"F",1,1)!=1)return 127;
        trace("RING3_UDP6_RX_FOREIGN_SENT\n");
#endif
    }else{
        if(el_udp_open(port,0x0a000002-side,peer,3,0)!=-13)return 126;
        if(connected6(port,ip^0x10,peer,3,0)!=-13)return 102;
        el_u64 denied_port=port+2;
#ifdef ELARA_UDP6_RX_OWNER_PROBE
        denied_port=port+3;
#endif
        if(connected6(denied_port,ip,peer,3,0)!=-13)return 103;
        fd=connected6(port,ip,peer,3,0);if(fd<0)return 104;
        copy=el_dup((el_u64)fd,0);if(copy<0||el_close((el_u64)fd))return 105;
    }
    unsigned char bytes[96],out[96];for(unsigned i=0;i<96;i++)bytes[i]=(unsigned char)(i^0x5a);
    if(el_udp_send((el_u64)fd,bytes,96,0)!=-9)return 106;
    if(el_write((el_u64)copy,bytes,96)!=-EL_INVALID)return 107;
    if(side==0&&!after){
        el_i64 closed=el_dup((el_u64)copy,1);if(closed<0)return 122;
        el_i64 child=el_fork();if(child<0)return 123;
        if(!child){
            char keep[24],drop[24];decimal(keep,(el_u64)copy);decimal(drop,(el_u64)closed);
            el_string args[4]={{"network",7},{"after",5},{keep,el_strlen(keep)},{drop,el_strlen(drop)}};
            el_string env[1]={{envp[0],el_strlen(envp[0])}};
            el_launch req={{"/bin/network",12},args,4,env,1,0,0};
            el_i64 result;do{result=el_exec(&req);if(result==-EL_AGAIN)el_sleep_until(el_ticks()+1);}while(result==-EL_AGAIN);
            return 124;
        }
        if(el_close((el_u64)copy)||el_close((el_u64)closed)||el_wait((el_u64)child)!=81)return 125;
        trace("RING3_UDP6_FORK_EXEC_OK\n");return 80;
    }
    if(side==0){
        if(el_udp_send((el_u64)copy,bytes,96,1)!=96)return 108;
        if(el_udp_receive((el_u64)copy,out,96,1)!=96||el_memcmp(bytes,out,96))return 109;
#ifdef ELARA_UDP6_RX_OWNER_PROBE
        if(foreign>=0&&el_close((el_u64)foreign))return 128;
#endif
        if(el_udp_send((el_u64)copy,bytes,0,1))return 110;
        if(el_udp_receive((el_u64)copy,out,0,1))return 111;
        if(el_udp_send((el_u64)copy,"!",1,1)!=1)return 112;
        if(el_sleep_until(el_ticks()+3))return 113;
        trace("RING3_UDP6_CLIENT_OK\n");
    }else{
        if(el_udp_receive((el_u64)copy,out,2,1)!=-7)return 114;
        if(el_udp_receive((el_u64)copy,out,96,1)!=96||el_memcmp(bytes,out,96))return 115;
        if(el_udp_send((el_u64)copy,out,96,1)!=96)return 116;
        if(el_udp_receive((el_u64)copy,out,0,1))return 117;
        if(el_udp_send((el_u64)copy,bytes,0,1))return 118;
        if(el_udp_receive((el_u64)copy,out,1,1)!=1||out[0]!='!')return 119;
        trace("RING3_UDP6_SERVER_OK\n");
    }
    if(el_close((el_u64)copy))return 120;
    return after?81:80;
}
