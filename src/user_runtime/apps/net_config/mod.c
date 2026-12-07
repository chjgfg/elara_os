#include "../../sdk/net/config/config.h"
/* /bin/ip reads the existing network provider through syscall49 op7.
 * No host sockets, configuration setters or fallback fixtures exist here. */
static el_net_config snapshot;
static el_u64 output,error_output;
/* One bounded line is one original write. A partial/failed write is terminal:
 * appending its tail could splice a NIC diagnostic into this record. */
static char record_bytes[256];
static el_u64 record_fd,record_size;
static int record_failed;
static int append(el_u64 fd,const char *s,el_u64 size){
    if(record_failed)return 0;
    if(record_size&&record_fd!=fd){record_failed=1;return 0;}
    record_fd=fd;
    for(el_u64 i=0;i<size;i++){
        if(record_size==sizeof(record_bytes)){record_failed=1;return 0;}
        record_bytes[record_size++]=s[i];
        if(s[i]=='\n'){
            if(el_write(fd,record_bytes,record_size)!=(el_i64)record_size){record_failed=1;return 0;}
            record_size=0;
        }
    }return 1;
}
static int emit(el_u64 fd,const char *s){return append(fd,s,el_strlen(s));}
static int number(el_u64 fd,el_u64 value){char digits[24],out[24];unsigned n=0,at=0;do{digits[n++]=(char)('0'+value%10);value/=10;}while(value);while(n)out[at++]=digits[--n];return append(fd,out,at);}
static int prefix(const char *s,const char *key){while(*key)if(*s++!=*key++)return 0;return 1;}
static el_u64 descriptor(const char *s){el_u64 v=0;if(!*s)return 0;while(*s){unsigned d=(unsigned)(*s++-'0');if(d>9||v>(~(el_u64)0-d)/10)return 0;v=v*10+d;}return v;}
static int name(el_u64 index){return emit(output,"net")&&number(output,index);}
static int ipv4(const unsigned char *p){for(unsigned i=0;i<4;i++){if(i&&!emit(output,"."))return 0;if(!number(output,p[i]))return 0;}return 1;}
static int ipv6(const unsigned char *p){
    static const char hex[]="0123456789abcdef";
    for(unsigned i=0;i<8;i++){char group[4];unsigned value=((unsigned)p[2*i]<<8)|p[2*i+1],n=0,started=0;if(i&&!emit(output,":"))return 0;
        for(int shift=12;shift>=0;shift-=4){unsigned digit=(value>>(unsigned)shift)&15;if(digit||started||!shift){group[n++]=hex[digit];started=1;}}
        if(!append(output,group,n))return 0;
    }return 1;
}
static int link(const unsigned char *p){
    el_u64 index=el_net_config_word(p,0);
    if(!number(output,index)||!emit(output,": ")||!name(index)||!emit(output,el_net_config_word(p,16)?": <UP> mtu ":": <DOWN> mtu ")||!number(output,el_net_config_word(p,24)))return 0;
    if(el_net_config_word(p,8)==1)return emit(output," link/loopback\n");
    if(!emit(output," link/ether "))return 0;
    static const char hex[]="0123456789abcdef";
    for(unsigned i=0;i<6;i++){char pair[2]={hex[p[32+i]>>4],hex[p[32+i]&15]};if(i&&!emit(output,":"))return 0;if(!append(output,pair,2))return 0;}return emit(output,"\n");
}
static int addresses(const unsigned char *p,int family){
    if(!link(p))return 0;
    if(family!=6&&p[45]&&(!emit(output,"    inet ")||!ipv4(p+40)||!emit(output,"/")||!number(output,p[44])||!emit(output,"\n")))return 0;
    if(family!=4&&p[65]){
        const char *state=p[65]==1?" tentative":p[65]==3?" duplicate":p[65]==4?" clock-exhausted":"";
        if(!emit(output,"    inet6 ")||!ipv6(p+48)||!emit(output,"/")||!number(output,p[64])||!emit(output,state)||!emit(output,"\n"))return 0;
    }return 1;
}
static void network4(unsigned char out[4],const unsigned char *address,unsigned bits){for(unsigned i=0;i<4;i++){unsigned keep=bits>=8?8:bits;out[i]=(unsigned char)(address[i]&(keep?(255U<<(8-keep)):0));bits-=keep;}}
static void network6(unsigned char out[16],const unsigned char *address,unsigned bits){for(unsigned i=0;i<16;i++){unsigned keep=bits>=8?8:bits;out[i]=(unsigned char)(address[i]&(keep?(255U<<(8-keep)):0));bits-=keep;}}
static int dev(el_u64 index){return emit(output," dev ")&&name(index);}
static int routes4(el_u64 count,el_u64 routes){
    for(el_u64 i=0;i<count;i++){const unsigned char *p=snapshot.bytes+32+i*96;if(!p[45])continue;unsigned char net[4];unsigned bits=el_net_config_word(p,8)==1?32:p[44];network4(net,p+40,bits);
        /* The existing loopback next_hop accepts only its exact local address. */
        if(!ipv4(net)||!emit(output,"/")||!number(output,bits)||!dev(el_net_config_word(p,0))||!emit(output," scope link src ")||!ipv4(p+40)||!emit(output,el_net_config_word(p,16)?"\n":" linkdown\n"))return 0;
    }
    for(el_u64 i=0;i<routes;i++){const unsigned char *p=snapshot.bytes+416+i*48;
        if(!p[12]){if(!emit(output,"default"))return 0;}else if(!ipv4(p+8)||!emit(output,"/")||!number(output,p[12]))return 0;
        if(p[13]&&(!emit(output," via ")||!ipv4(p+16)))return 0;
        if(!dev(el_net_config_word(p,0))||!emit(output," metric ")||!number(output,(el_u64)p[14]|((el_u64)p[15]<<8))||!emit(output,"\n"))return 0;
    }return 1;
}
static int routes6(el_u64 count){
    for(el_u64 i=0;i<count;i++){const unsigned char *p=snapshot.bytes+32+i*96;if(!p[65])continue;unsigned char net[16];network6(net,p+48,p[64]);
        if(!ipv6(net)||!emit(output,"/")||!number(output,p[64])||!dev(el_net_config_word(p,0))||!emit(output," scope link"))return 0;
        if(p[65]!=2&&!emit(output," inactive"))return 0;if(!emit(output,el_net_config_word(p,16)?"\n":" linkdown\n"))return 0;
        if(p[66]){if(!emit(output,"default via ")||!ipv6(p+72)||!dev(el_net_config_word(p,0)))return 0;if(p[65]!=2&&!emit(output," inactive"))return 0;if(!emit(output,"\n"))return 0;}
    }return 1;
}
static int command_main(el_u64 argc,char **argv,char **env){
    output=error_output=0;int got_out=0,got_err=0;
    for(;env&&*env;env++){if(prefix(*env,"ELARA_STDOUT=")){if(got_out++)return 1;output=descriptor(*env+13);}if(prefix(*env,"ELARA_STDERR=")){if(got_err++)return 1;error_output=descriptor(*env+13);}}
    if(!output||(got_err&&!error_output))return 1;if(!error_output)error_output=output;
    int at=1,family=0;if(argc>1&&el_equal(argv[1],"-4")){family=4;at++;}else if(argc>1&&el_equal(argv[1],"-6")){family=6;at++;}
    int command=at<(int)argc?(el_equal(argv[at],"link")?1:el_equal(argv[at],"addr")||el_equal(argv[at],"address")?2:el_equal(argv[at],"route")?3:0):0;
    if(!command||argc>(el_u64)(at+2)||(argc==(el_u64)(at+2)&&!el_equal(argv[at+1],"show"))||(command==1&&family)){emit(error_output,"usage: ip [-4|-6] link|addr|route [show]\n");return 2;}
    el_i64 result=el_net_config_read(&snapshot);if(result<0){emit(error_output,"ip: query error=");number(error_output,0-(el_u64)result);emit(error_output,"\n");return 1;}
    el_u64 count=el_net_config_word(snapshot.bytes,8),routes=el_net_config_word(snapshot.bytes,16);int ok=1;
    if(command==3)ok=family==6?routes6(count):routes4(count,routes);
    else for(el_u64 i=0;i<count&&ok;i++)ok=command==1?link(snapshot.bytes+32+i*96):addresses(snapshot.bytes+32+i*96,family);
    return ok?0:23;
}
int el_main(el_u64 argc,char **argv,char **env){
    record_fd=record_size=0;record_failed=0;
    int result=command_main(argc,argv,env);
    return record_failed||record_size?23:result;
}
