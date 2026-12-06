#include "../../sdk/net/echo6/echo6.h"
#include "address.h"
/* One outbound Echo6 through the inherited original capability and Runtime.
 * The kernel generates/checks ICMPv6 headers, checksum and live identifier. */
static el_u64 output,error_output;
static unsigned char scratch[18];
static const unsigned char payload[]="Elara ICMPv6 Echo!";
_Static_assert(sizeof(payload)-1==18,"ping6 payload ABI");

static int prefix(const char *text,const char *key){while(*key)if(*text++!=*key++)return 0;return 1;}
static el_u64 decimal(const char *text){
    el_u64 value=0;if(!*text)return 0;
    while(*text){unsigned digit=(unsigned)(*text++-'0');if(digit>9 || value>(~(el_u64)0-digit)/10)return 0;value=value*10+digit;}
    return value;
}
struct output_line {char bytes[128];unsigned used;};
static int line_text(struct output_line *line,const char *text){
    while(*text){
        if(line->used>=sizeof(line->bytes)-1)return 0;
        line->bytes[line->used++]=*text++;
    }
    return 1;
}
static int line_number(struct output_line *line,el_u64 n){
    char reverse[20];unsigned size=0;
    do{reverse[size++]=(char)('0'+n%10);n/=10;}while(n);
    while(size){
        if(line->used>=sizeof(line->bytes)-1)return 0;
        line->bytes[line->used++]=reverse[--size];
    }
    return 1;
}
static int line_write(el_u64 handle,struct output_line *line){
    if(line->used>=sizeof(line->bytes))return 0;
    line->bytes[line->used++]='\n';
    return el_write_all(handle,line->bytes,line->used)==(el_i64)line->used;
}
static int failed(const char *text,int status){
    struct output_line line;line.used=0;
    if(line_text(&line,"ping6: ") && line_text(&line,text))(void)line_write(error_output,&line);
    return status;
}
static int timed_out(el_i64 descriptor){
    if(descriptor>=0)el_close((el_u64)descriptor);
    return failed("timeout",28);
}
int el_main(el_u64 argc,char **argv,char **env){
    output=error_output=0;
    for(;env && *env;env++){
        if(prefix(*env,"ELARA_STDOUT="))output=decimal(*env+13);
        if(prefix(*env,"ELARA_STDERR="))error_output=decimal(*env+13);
    }
    if(!output)return 1;
    if(!error_output)error_output=output;
    unsigned char peer[16];char shown[40];
    if(argc!=4 || !argv || !argv[0] || !(el_equal(argv[0],"/bin/ping6") || el_equal(argv[0],"ping6"))
       || !argv[1] || !argv[2] || !el_equal(argv[1],"-c") || !el_equal(argv[2],"1")
       || !el_ping6_address(argv[3],peer))return failed("usage: /bin/ping6 -c 1 IPv6_LITERAL",2);
    el_ping6_format(peer,shown);
    el_u64 begin=el_ticks(),deadline=begin+8000;
    if(deadline<begin)return failed("deadline overflow",1);
    el_i64 descriptor;
    do{
        if(el_ticks()>=deadline)return timed_out(-1);
        descriptor=el_icmp6_open(peer,EL_READ|EL_WRITE,1);
        if(descriptor==-EL_AGAIN)el_yield();
    }while(descriptor==-EL_AGAIN);
    if(descriptor<0)return failed("ICMPv6 capability denied or unavailable",1);
    el_i64 result;
    do{
        if(el_ticks()>=deadline)return timed_out(descriptor);
        result=el_icmp6_send((el_u64)descriptor,1,payload,sizeof(payload)-1,0);
        if(result==-EL_AGAIN)el_yield();
    }while(result==-EL_AGAIN);
    if(el_ticks()>=deadline)return timed_out(descriptor);
    if(result!=(el_i64)(sizeof(payload)-1)){
        el_close((el_u64)descriptor);return failed("Echo send failed",1);
    }
    unsigned short identifier=0,sequence=0;
    do{
        if(el_ticks()>=deadline)return timed_out(descriptor);
        result=el_icmp6_receive((el_u64)descriptor,&identifier,&sequence,scratch,sizeof(scratch),0);
        if(result==-EL_AGAIN)el_yield();
    }while(result==-EL_AGAIN);
    el_i64 closed=el_close((el_u64)descriptor);
    if(el_ticks()>=deadline)return failed("timeout",28);
    if(result!=(el_i64)(sizeof(payload)-1) || !identifier || sequence!=1)return failed("Echo receive failed",1);
    for(el_u64 i=0;i<sizeof(payload)-1;i++)if(scratch[i]!=payload[i])return failed("Echo payload mismatch",1);
    if(closed<0)return failed("close failed",1);
    struct output_line line;line.used=0;
    if(!line_text(&line,"PING6 ") || !line_text(&line,argv[3]) || !line_text(&line," (")
       || !line_text(&line,shown) || !line_text(&line,")") || !line_write(output,&line))return 23;
    line.used=0;
    if(!line_number(&line,sizeof(payload)-1) || !line_text(&line," bytes from ")
       || !line_text(&line,shown) || !line_text(&line,": icmp_seq=1 elapsed_ticks=")
       || !line_number(&line,el_ticks()-begin) || !line_write(output,&line))return 23;
    line.used=0;
    if(!line_text(&line,"1 packets transmitted, 1 received") || !line_write(output,&line))return 23;
    return 0;
}
