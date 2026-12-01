#include "../net.h"
static unsigned lower(unsigned c){return c>='A'&&c<='Z'?c+32:c;}
static int token(unsigned c){
    if((c>='0'&&c<='9')||(lower(c)>='a'&&lower(c)<='z'))return 1;
    const char *p="!#$%&'*+-.^_`|~";while(*p)if(c==(unsigned)*p++)return 1;return 0;
}
static int header(const unsigned char *p,el_u64 n,const char *s){
    el_u64 i=0;while(s[i]){if(i>=n||lower(p[i])!=(unsigned)s[i])return 0;i++;}return i==n;
}
el_net_result el_net_http_request(const char *host,const char *path,unsigned char *p,el_u64 cap,el_u64 *used){
    if(!host||!*host||!path||*path!='/'||!p||!used)return EL_NET_INVALID;
    el_u64 hn=0,pn=0;
    for(;host[hn];hn++){
        unsigned c=(unsigned char)host[hn];
        if(hn>=253||!((lower(c)>='a'&&lower(c)<='z')||(c>='0'&&c<='9')||c=='.'||c=='-'))return EL_NET_INVALID;
    }
    for(;path[pn];pn++)if(pn>=1024||(unsigned char)path[pn]<=32||(unsigned char)path[pn]>=127)return EL_NET_INVALID;
    const char *a="GET ",*b=" HTTP/1.0\r\nHost: ",*c="\r\nConnection: close\r\nAccept: */*\r\n\r\n";
    el_u64 need=4+pn+el_strlen(b)+hn+el_strlen(c);
    if(need>cap)return EL_NET_TOO_BIG;
    el_u64 at=0;const char *parts[]={a,path,b,host,c};
    for(unsigned i=0;i<5;i++)for(const char *s=parts[i];*s;s++)p[at++]=(unsigned char)*s;
    *used=at;return EL_NET_OK;
}
el_net_result el_net_http_head(const unsigned char *p,el_u64 n,el_net_http_info *out){
    if(!p||!out)return EL_NET_INVALID;
    el_u64 end=0;
    for(el_u64 i=0;i<n&&i<8192;i++){
        unsigned c=p[i];
        if(c==0||(c<32&&c!='\r'&&c!='\n'&&c!='\t')||c==127)return EL_NET_INVALID;
        if(i>=3&&p[i-3]=='\r'&&p[i-2]=='\n'&&p[i-1]=='\r'&&c=='\n'){end=i+1;break;}
    }
    if(!end)return n>=8192?EL_NET_TOO_BIG:EL_NET_MORE;
    if(end<16||p[0]!='H'||p[1]!='T'||p[2]!='T'||p[3]!='P'||p[4]!='/'||p[5]!='1'||p[6]!='.'||
       (p[7]!='0'&&p[7]!='1')||p[8]!=' '||p[9]<'1'||p[9]>'5'||p[10]<'0'||p[10]>'9'||p[11]<'0'||p[11]>'9'||p[12]!=' ')return EL_NET_INVALID;
    el_net_http_info info={0,0,0,0};
    info.status=(p[9]-'0')*100+(p[10]-'0')*10+p[11]-'0';
    if(info.status<200)return EL_NET_UNSUPPORTED;
    el_u64 at=13;while(at+1<end&&!(p[at]=='\r'&&p[at+1]=='\n')){if(p[at]=='\r'||p[at]=='\n')return EL_NET_INVALID;at++;}
    at+=2;
    while(at+2<end){
        el_u64 start=at,colon=at;
        while(at+1<end&&!(p[at]=='\r'&&p[at+1]=='\n')){if(p[at]=='\r'||p[at]=='\n')return EL_NET_INVALID;at++;}
        if(at+1>=end)return EL_NET_INVALID;
        while(colon<at&&p[colon]!=':'){if(!token(p[colon]))return EL_NET_INVALID;colon++;}
        if(colon==start||colon==at)return EL_NET_INVALID;
        el_u64 value=colon+1,last=at;while(value<last&&(p[value]==' '||p[value]=='\t'))value++;
        while(last>value&&(p[last-1]==' '||p[last-1]=='\t'))last--;
        if(header(p+start,colon-start,"transfer-encoding"))return EL_NET_UNSUPPORTED;
        if(header(p+start,colon-start,"content-length")){
            if(info.has_length||value==last)return EL_NET_INVALID;
            info.has_length=1;
            for(;value<last;value++){
                if(p[value]<'0'||p[value]>'9')return EL_NET_INVALID;
                unsigned digit=p[value]-'0';
                if(info.content_bytes>(32768-digit)/10)return EL_NET_TOO_BIG;
                info.content_bytes=info.content_bytes*10+digit;
            }
        }
        at+=2;
    }
    if(at+2!=end||p[at]!='\r'||p[at+1]!='\n')return EL_NET_INVALID;
    if((info.status==204||info.status==304)&&info.has_length&&info.content_bytes)return EL_NET_UNSUPPORTED;
    if(info.status==204||info.status==304){info.has_length=1;info.content_bytes=0;}
    info.header_bytes=end;el_memcpy(out,&info,sizeof(info));return EL_NET_OK;
}
