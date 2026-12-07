#include "../../sdk/net/diagnostic/diagnostic.h"
/* /bin/ss -tun is a bounded numeric IPv4 diagnostic client, not a host command. */
static el_net_diagnostic snapshot;
static el_u64 ss_output,ss_error;
static char ss_line[256];static unsigned ss_used;static int ss_failed;
static int ss_append(const char *s,el_u64 size){
    if(ss_failed)return 0;for(el_u64 i=0;i<size;i++){if(ss_used==sizeof(ss_line)){ss_failed=1;return 0;}ss_line[ss_used++]=s[i];}return 1;
}
static int ss_text(const char *s){return ss_append(s,el_strlen(s));}
static int ss_number(el_u64 value){char reverse[24],digits[24];unsigned n=0,at=0;do{reverse[n++]=(char)('0'+value%10);value/=10;}while(value);while(n)digits[at++]=reverse[--n];return ss_append(digits,at);}
static int ss_flush(el_u64 fd){
    if(ss_failed||!ss_used||ss_line[ss_used-1]!='\n'){ss_failed=1;return 0;}
    if(el_write(fd,ss_line,ss_used)!=(el_i64)ss_used){ss_failed=1;return 0;}ss_used=0;return 1;
}
static int ss_prefix(const char *s,const char *key){while(*key)if(*s++!=*key++)return 0;return 1;}
static el_u64 ss_descriptor(const char *s){el_u64 n=0;if(!*s)return 0;while(*s){unsigned d=(unsigned)(*s++-'0');if(d>9||n>(~(el_u64)0-d)/10)return 0;n=n*10+d;}return n;}
static int ss_address(const unsigned char *p){for(unsigned i=0;i<4;i++){if(i&&!ss_text("."))return 0;if(!ss_number(p[i]))return 0;}return 1;}
static const char *ss_state(el_u64 protocol,el_u64 state){
    if(protocol==1)return "CONNECTED";
    static const char *const names[]={"SYN-SENT","SYN-RECV","ESTAB","FIN-WAIT-1","FIN-WAIT-2","CLOSE-WAIT","CLOSING","LAST-ACK","TIME-WAIT"};
    return names[state-3];
}
static int ss_main(el_u64 argc,char **argv,char **env){
    unsigned out_count=0,err_count=0;ss_output=ss_error=0;
    for(;env&&*env;env++){
        if(ss_prefix(*env,"ELARA_STDOUT=")){if(out_count++)return 1;ss_output=ss_descriptor(*env+13);}
        else if(ss_prefix(*env,"ELARA_STDERR=")){if(err_count++)return 1;ss_error=ss_descriptor(*env+13);}
    }
    if(out_count!=1||!ss_output||(err_count&&!ss_error))return 1;if(!ss_error)ss_error=ss_output;
    if(argc!=2||!argv||!argv[0]||!argv[1]||!el_equal(argv[1],"-tun")){
        ss_text("usage: ss -tun\n");ss_flush(ss_error);return 2;
    }
    el_i64 result=el_net_diagnostic_read(&snapshot);
    if(result<0){ss_text("ss: query error=");ss_number(0-(el_u64)result);ss_text("\n");ss_flush(ss_error);return 1;}
    if(!ss_text("Netid State LocalAddress:Port PeerAddress:Port Interface\n")||!ss_flush(ss_output))return 23;
    el_u64 count=el_net_diagnostic_word(snapshot.bytes,16);
    for(unsigned i=0;i<count;i++){
        const unsigned char *p=snapshot.bytes+EL_NET_DIAGNOSTIC_HEADER+i*EL_NET_DIAGNOSTIC_RECORD;
        el_u64 protocol=el_net_diagnostic_word(p,0),state=el_net_diagnostic_word(p,8);
        if(!ss_text(protocol==1?"udp ":"tcp ")||!ss_text(ss_state(protocol,state))||!ss_text(" ")
           ||!ss_address(p+24)||!ss_text(":")||!ss_number(el_net_diagnostic_port(p,32))||!ss_text(" ")
           ||!ss_address(p+28)||!ss_text(":")||!ss_number(el_net_diagnostic_port(p,34))||!ss_text(" net")
           ||!ss_number(el_net_diagnostic_word(p,16))||!ss_text("\n")||!ss_flush(ss_output))return 23;
    }
    return 0;
}
int el_main(el_u64 argc,char **argv,char **env){ss_used=0;ss_failed=0;int result=ss_main(argc,argv,env);return ss_failed||ss_used?23:result;}
