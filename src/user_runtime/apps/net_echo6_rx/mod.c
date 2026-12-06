/* Acceptance-only Ring3 actor. Every Echo byte still uses the original SDK,
 * syscall49, inherited capability provider, NIC and Runtime budgets. */
#include "../../sdk/net/echo6/echo6.h"
static el_u64 output,deadline;
static int failed;
static int prefix(const char *s,const char *key){while(*key)if(*s++!=*key++)return 0;return 1;}
static el_u64 decimal(const char *s){el_u64 n=0;if(!*s)return 0;while(*s){unsigned d=(unsigned)(*s++-'0');if(d>9||n>(~(el_u64)0-d)/10)return 0;n=n*10+d;}return n;}
static int emit(const char *s){el_u64 n=el_strlen(s);return el_write(output,s,n)==(el_i64)n;}
static int number(el_u64 n){char a[24],b[24];unsigned z=0,k=0;do{a[z++]=(char)('0'+n%10);n/=10;}while(n);while(z)b[k++]=a[--z];return el_write(output,b,k)==(el_i64)k;}
static int marker(const char *name,el_u64 creator){return emit("ECHO6_RX_APP name=")&&emit(name)&&emit(" pid=")&&number(el_getpid())&&emit(" creator=")&&number(creator)&&emit("\n");}
static int pause(void){return el_ticks()<deadline&&el_sleep_until(el_ticks()+1)==0;}
static int sleep_ticks(el_u64 ticks){el_u64 now=el_ticks();return now<deadline&&ticks<deadline-now&&el_sleep_until(now+ticks)==0;}
static int event(el_u64 fd,int send,unsigned char byte){
    for(;;){if(el_ticks()>=deadline)return 0;unsigned char got=byte;el_i64 n=send?el_write(fd,&got,1):el_read(fd,&got,1);
        if(n==1)return send||got==byte;if(n!=-EL_AGAIN||!pause())return 0;}
}
static void payload(unsigned char p[32],unsigned phase,el_u64 creator){
    for(unsigned i=0;i<32;i++)p[i]=(unsigned char)(0x80+i);
    p[0]='E';p[1]='6';p[2]='X';p[3]='1';p[4]=(unsigned char)phase;p[5]=p[6]=p[7]=0;
    el_u64 actor=el_getpid();for(unsigned i=0;i<8;i++){p[8+i]=(unsigned char)(actor>>(8*i));p[16+i]=(unsigned char)(creator>>(8*i));}
}
static int send_echo(el_u64 fd,unsigned phase,unsigned short sequence,el_u64 creator){
    unsigned char p[32];payload(p,phase,creator);
    for(;;){if(el_ticks()>=deadline)return 0;el_i64 n=el_icmp6_send(fd,sequence,p,sizeof(p),0);
        if(n==32)return 1;if(n!=-EL_AGAIN||!pause())return 0;}
}
static int exchange(el_u64 fd,unsigned phase,unsigned short sequence,el_u64 creator){
    unsigned char expected[32],got[32];unsigned short id=0,seq=0;payload(expected,phase,creator);
    if(!send_echo(fd,phase,sequence,creator))return 0;
    for(;;){if(el_ticks()>=deadline)return 0;el_i64 n=el_icmp6_receive(fd,&id,&seq,got,sizeof(got),0);
        if(n==32){if(!id||seq!=sequence)return 0;for(unsigned i=0;i<32;i++)if(got[i]!=expected[i])return 0;return 1;}
        if(n!=-EL_AGAIN||!pause())return 0;}
}
static const unsigned char peer6[16]={0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,2};
static el_i64 open_echo(el_u64 rights){
    for(;;){if(el_ticks()>=deadline)return -EL_AGAIN;el_i64 fd=el_icmp6_open(peer6,rights,0);
        if(fd!=-EL_AGAIN)return fd;if(!pause())return -EL_AGAIN;}
}
static int inherited(void){
    el_u64 parent=el_getpid(),pair[2];el_i64 fd=open_echo(EL_READ|EL_WRITE);if(fd<=0||el_socketpair(pair))return 211;
    el_i64 child=el_fork();if(child<0)return 212;
    if(!child){
        if(el_close(pair[0])||!event(pair[1],0,'G')||!marker("inherited",parent)||!exchange((el_u64)fd,3,201,parent)||el_close((el_u64)fd)||!event(pair[1],1,'D')||el_close(pair[1]))return 213;
        return 81;
    }
    if(el_close(pair[1])||el_close((el_u64)fd)||!event(pair[0],1,'G')||!event(pair[0],0,'D')||el_wait((el_u64)child)!=81||el_close(pair[0]))return 214;
    return 0;
}
static int exited_creator(void){
    el_u64 pair[2];if(el_socketpair(pair))return 215;el_i64 maker=el_fork();if(maker<0)return 216;
    if(!maker){
        if(el_close(pair[0]))return 217;el_u64 creator=el_getpid();el_i64 fd=open_echo(EL_READ|EL_WRITE);if(fd<=0)return 218;
        el_i64 child=el_fork();if(child<0)return 219;
        if(!child){
            if(!event(pair[1],0,'G')||!marker("creator-exited",creator)||!exchange((el_u64)fd,4,301,creator)||el_close((el_u64)fd)||!event(pair[1],1,'D')||el_close(pair[1]))return 220;
            return 83;
        }
        if(!marker("creator-exiting",creator))return 221;
        return 82; /* Runtime exit closes this creator's final Echo reference. */
    }
    if(el_close(pair[1])||el_wait((el_u64)maker)!=82||!event(pair[0],1,'G')||!event(pair[0],0,'D')||el_close(pair[0])||!sleep_ticks(5))return 222;
    return 0;
}
int el_main(el_u64 argc,char **argv,char **env){
    (void)argv;output=0;failed=0;if(argc!=1)return 200;
    for(;env&&*env;env++)if(prefix(*env,"ELARA_STDOUT="))output=decimal(*env+13);
    if(!output)return 201;el_u64 now=el_ticks();if(now>~(el_u64)0-2000)return 202;deadline=now+2000;
    el_u64 creator=el_getpid();if(!marker("creator",creator))return 23;
    el_i64 fd=open_echo(EL_READ|EL_WRITE);if(fd<=0)return 203;
    if(!exchange((el_u64)fd,1,101,creator))return 204;
    el_i64 copy=el_dup((el_u64)fd,0);if(copy<=0||el_close((el_u64)fd))return 205;
    if(!marker("dup",creator)||!exchange((el_u64)copy,2,102,creator)||!marker("dup-received",creator)||!sleep_ticks(40)||el_close((el_u64)copy))return 206;
    int result=inherited();
    if(result==81||result>=200)return result;
    result=exited_creator();if(result==82||result==83||result>=200)return result;
    fd=open_echo(EL_WRITE);if(fd<=0)return 223;
    unsigned char p[32];unsigned short id=0,seq=0;
    if(!marker("write-only",creator)||!send_echo((el_u64)fd,5,401,creator)||el_icmp6_receive((el_u64)fd,&id,&seq,p,sizeof(p),0)!=-13||!sleep_ticks(25)||el_close((el_u64)fd)||!marker("write-closed",creator)||!sleep_ticks(50))return 224;
    fd=open_echo(EL_READ|EL_WRITE);if(fd<=0)return 225;
    if(!marker("reopened",creator)||!exchange((el_u64)fd,6,501,creator)||el_close((el_u64)fd)||!marker("done",creator))return 226;
    return failed?23:0;
}
