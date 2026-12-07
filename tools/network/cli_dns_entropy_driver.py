"""Acceptance-only coordinator; children execute the actual public dispatcher.

No DNS encoder, resolver, seed read, nonce generator, or HTTP client lives here.
The two fixed datagrams are independent, explicitly authorized UDP progress.
"""
SOURCE = r'''
#include "elara.h"
#include "net/dns_config/dns_config.h"
#include "net/dhcp/dhcp.h"
static el_u64 output,entropy,deadline,daemon;
static char line[384];static unsigned used;
static void trace(const char *s){while(*s){if(used==sizeof(line))el_exit(230);line[used++]=*s;if(*s++=='\n'){if(el_write_all(output,line,used)!=(el_i64)used)el_exit(230);used=0;}}}
static void number(el_u64 v){char b[24];unsigned n=sizeof(b)-1;b[n]=0;do{b[--n]=(char)('0'+v%10);v/=10;}while(v);trace(b+n);}
static void signed_number(el_i64 v){if(v<0){trace("-");number((el_u64)(-(v+1))+1);}else number((el_u64)v);}
static void setting(char *p,const char *key,el_u64 v){while(*key)*p++=*key++;char b[24];unsigned n=0;do{b[n++]=(char)('0'+v%10);v/=10;}while(v);while(n)*p++=b[--n];*p=0;}
static int pause_once(void){return el_ticks()<deadline&&!el_sleep_until(el_ticks()+1);}
static el_i64 spawn(const el_launch *r){for(;;){if(el_ticks()>=deadline)return -EL_AGAIN;el_i64 v=el_spawn(r);if(v!=-EL_AGAIN)return v;if(!pause_once())return -EL_AGAIN;}}
static el_i64 wait(el_u64 child){for(;;){if(el_ticks()>=deadline)return -EL_AGAIN;el_i64 v=el_waitpid(child,1);if(v!=-EL_AGAIN)return v;if(!pause_once())return -EL_AGAIN;}}
static int decimal(const char *s,el_u64 *v){if(!*s)return 0;while(*s){el_u64 d=(el_u64)(*s++-'0');if(d>9||*v>(~(el_u64)0-d)/10)return 0;*v=*v*10+d;}return *v!=0;}
static int prefix(const char *s,const char *p){while(*p)if(*s++!=*p++)return 0;return 1;}
static int configured(el_dns_config *s){return !el_dns_config_query(1,0,s)&&el_dns_config_word(s->bytes,56)==EL_DNS_READY;}
static int start_netd(void){
 char out[48];setting(out,"ELARA_STDOUT=",output);el_string args[3]={{"netd",4},{"--for-ticks",11},{"22000",5}},env[1]={{out,el_strlen(out)}};el_u64 handles[1]={output};
 el_launch request={{"/bin/netd",9},args,3,env,1,handles,1};el_i64 child=spawn(&request);if(child<=0)return 0;daemon=(el_u64)child;
 el_dns_config s;while(!configured(&s))if(!pause_once())return 0;
 trace("CLI_ENTROPY_DHCP_READY child=");number(daemon);trace(" obtained=");number(el_dns_config_word(s.bytes,96));trace(" renew=");number(el_dns_config_word(s.bytes,104));trace(" rebind=");number(el_dns_config_word(s.bytes,112));trace(" expires=");number(el_dns_config_word(s.bytes,120));trace("\n");return 1;
}
static el_i64 command(const char *name,const char *host,int http,int inherit,int dhcp){
 el_dns_config before,after;if(dhcp&&!configured(&before))return -201;
 trace("CLI_ENTROPY_BEGIN name=");trace(name);trace(" tick=");number(el_ticks());trace("\n");
 char out[48],err[48],seed[48];setting(out,"ELARA_STDOUT=",output);setting(err,"ELARA_STDERR=",output);setting(seed,"ELARA_ENTROPY=",entropy);
 const char *url="http://www.youtube.com/chunked";el_string args[4]={{http?"/bin/curl":"/bin/getent",http?9:11},{http?"--http1.1":"hosts",http?9:5},{http?"-i":host,http?2:el_strlen(host)},{url,el_strlen(url)}};
 el_string env[3]={{out,el_strlen(out)},{err,el_strlen(err)},{seed,el_strlen(seed)}};el_u64 handles[2]={output,entropy};
 el_launch request={{http?"/bin/curl":"/bin/getent",http?9:11},args,http?4:3,env,3,handles,inherit?2:1};
 el_i64 child=spawn(&request),status=child>0?wait((el_u64)child):child;
 trace("CLI_ENTROPY_END name=");trace(name);trace(" status=");signed_number(status);trace(" child=");signed_number(child);trace(" tick=");number(el_ticks());trace("\n");
 if(dhcp){if(!configured(&after))return -202;for(unsigned i=0;i<4;i++)if(el_dns_config_word(before.bytes,24+8*i)!=el_dns_config_word(after.bytes,24+8*i))return -203;
 trace("CLI_ENTROPY_DHCP_WINDOW name=");trace(name);trace(" state_before=1 state_after=1 service_before=");number(el_dns_config_word(before.bytes,72));trace(" service_after=");number(el_dns_config_word(after.bytes,72));trace("\n");}return status;
}
static int echo(void){
 static unsigned char sent[160],received[160];trace("CLI_ENTROPY_ECHO_BEGIN\n");el_i64 fd=el_udp_open(53000,0x0a000203,53,EL_READ|EL_WRITE,1);if(fd<0)return 211;
 for(unsigned round=0;round<2;round++){el_memset(sent,'P',sizeof(sent));el_memset(received,0,sizeof(received));el_i64 count;
 do{if(el_ticks()>=deadline)return 212;count=el_udp_send((el_u64)fd,sent,sizeof(sent),0);if(count==-EL_AGAIN&&!pause_once())return 213;}while(count==-EL_AGAIN);if(count!=160)return 214;
 do{if(el_ticks()>=deadline)return 215;count=el_udp_receive((el_u64)fd,received,sizeof(received),0);if(count==-EL_AGAIN&&!pause_once())return 216;}while(count==-EL_AGAIN);if(count!=160||el_memcmp(sent,received,160))return 217;
 trace("CLI_ENTROPY_ECHO_ROUND round=");number(round+1);trace(" sent=160 received=160\n");}
 if(el_close((el_u64)fd))return 218;trace("CLI_ENTROPY_ECHO_END close=0\n");return 0;
}
static int cleanup(int dhcp){if(!dhcp)return 1;el_i64 killed=el_kill(daemon,EL_SIGKILL),status=wait(daemon);trace("CLI_ENTROPY_DHCP_REAP kill=");signed_number(killed);trace(" status=");signed_number(status);trace("\n");if(killed||status<0)return 0;el_dhcp_status s;if(el_dhcp_control(EL_DHCP_STOP,&s)||el_dhcp_word(s.bytes,32))return 0;el_dns_config config;if(el_dns_config_query(1,0,&config)||el_dns_config_word(config.bytes,56)!=EL_DNS_UNAVAILABLE||el_dns_config_word(config.bytes,64)!=1)return 0;trace("CLI_ENTROPY_DHCP_STOP enabled=0 state=2 detail=1\n");return 1;}
int el_main(el_u64 argc,char **argv,char **env){
 if(argc!=3)return 200;int dhcp=el_equal(argv[1],"dhcp"),denied=el_equal(argv[2],"denied"),partial=el_equal(argv[2],"partial"),vfs=el_equal(argv[2],"vfs"),approved=el_equal(argv[2],"approved");
 if(!dhcp&&!el_equal(argv[1],"fixed"))return 201;
 for(unsigned i=0;env&&env[i];i++){if(prefix(env[i],"ELARA_STDOUT=")&&!decimal(env[i]+13,&output))return 202;if(prefix(env[i],"ELARA_ENTROPY=")&&!decimal(env[i]+14,&entropy))return 203;}if(!output||!entropy)return 204;
 el_u64 now=el_ticks();if(now>~(el_u64)0-21000)return 205;deadline=now+21000;trace("CLI_ENTROPY_START selector=");trace(argv[1]);trace(" state=");trace(argv[2]);trace(" anchor=");number(now);trace(" deadline=");number(deadline);trace("\n");
 if(dhcp&&!start_netd())return 206;
 el_i64 a=command("LITERAL","10.0.2.80",0,!denied,dhcp);el_i64 b=command("LOCAL","local.elara",0,!denied,dhcp);el_i64 c=command("DNS","www.baidu.com",0,!denied,dhcp);el_i64 d=command("HTTP","www.youtube.com",1,!denied,dhcp);
 int progress=echo(),stopped=cleanup(dhcp);int expected=approved?0:partial?28:1;
 if(a!=(vfs?1:0)||b!=(vfs?1:0)||c!=expected||d!=expected||progress||!stopped)return 220;
 trace("CLI_ENTROPY_OK selector=");trace(argv[1]);trace(" state=");trace(argv[2]);trace("\n");return 0;
}
'''
