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
    el_u64 hn=0,pn=0,label=0;
    for(;host[hn];hn++){
        unsigned c=(unsigned char)host[hn];if(hn>=254)return EL_NET_INVALID;
        if(c=='.'){if(!label||label>63||host[hn-1]=='-')return EL_NET_INVALID;if(!host[hn+1])break;label=0;}
        else{if(!((lower(c)>='a'&&lower(c)<='z')||(c>='0'&&c<='9')||(c=='-'&&label)))return EL_NET_INVALID;label++;}
    }
    if(hn>253||!label||label>63||host[hn-1]=='-')return EL_NET_INVALID;
    if(host[hn]=='.')hn++;
    for(;path[pn];pn++)if(pn>=1024||(unsigned char)path[pn]<=32||(unsigned char)path[pn]>=127)return EL_NET_INVALID;
    const char *a="GET ",*b=" HTTP/1.0\r\nHost: ",
        *ua="\r\nUser-Agent: ElaraOS",
        *c="\r\nConnection: close\r\nAccept: */*\r\n\r\n";
    el_u64 need=4+pn+el_strlen(b)+hn+el_strlen(ua)+el_strlen(c);
    if(need>cap)return EL_NET_TOO_BIG;
    el_u64 at=0;const char *parts[]={a,path,b,host,ua,c};
    for(unsigned i=0;i<6;i++)for(const char *s=parts[i];*s;s++)p[at++]=(unsigned char)*s;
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

/* Separate explicit framing worker; legacy parser policy stays byte-for-byte. */
enum { H11_HEADER,H11_LENGTH,H11_EOF,H11_SIZE,H11_SIZE_LF,H11_DATA,
    H11_DATA_CR,H11_DATA_LF,H11_FINAL_CR,H11_FINAL_LF,H11_DONE,H11_FAILED };
static el_net_result h11_result(el_net_http11_decoder *d,el_net_result r){
    d->result=r;d->state=r==EL_NET_OK?H11_DONE:H11_FAILED;return r;
}
el_net_result el_net_http11_request(const char *host,const char *path,unsigned char *p,el_u64 cap,el_u64 *used){
    el_net_result r=el_net_http_request(host,path,p,cap,used);
    if(r==EL_NET_OK)p[4+el_strlen(path)+8]='1';return r;
}
el_net_result el_net_http11_init(el_net_http11_decoder *d,unsigned char *p,el_u64 cap,const el_net_http11_limits *limits){
    if(!d)return EL_NET_INVALID;*d=(el_net_http11_decoder){0};
    d->state=H11_FAILED;d->result=EL_NET_INVALID;
    if(!p||!limits||cap<16||cap>40960||!limits->body_bytes||limits->body_bytes>32768
       ||!limits->chunk_bytes||limits->chunk_bytes>limits->body_bytes
       ||!limits->chunks||limits->chunks>1024||!limits->metadata_bytes||limits->metadata_bytes>16384)return EL_NET_INVALID;
    d->limits=*limits;d->bytes=p;d->capacity=cap;d->state=H11_HEADER;d->result=EL_NET_MORE;return EL_NET_MORE;
}
static el_net_result h11_head(el_net_http11_decoder *d){
    const unsigned char *p=d->bytes;el_u64 end=d->used,at=13;
    el_net_http_info *info=&d->info.response;unsigned transfer=0;
    if(end<16||p[0]!='H'||p[1]!='T'||p[2]!='T'||p[3]!='P'||p[4]!='/'||p[5]!='1'||p[6]!='.'
       ||(p[7]!='0'&&p[7]!='1')||p[8]!=' '||p[9]<'1'||p[9]>'5'||p[10]<'0'||p[10]>'9'||p[11]<'0'||p[11]>'9'||p[12]!=' ')return EL_NET_INVALID;
    info->status=(p[9]-'0')*100+(p[10]-'0')*10+p[11]-'0';
    if(info->status<200)return EL_NET_UNSUPPORTED;
    while(at+1<end&&!(p[at]=='\r'&&p[at+1]=='\n')){if(p[at]=='\r'||p[at]=='\n')return EL_NET_INVALID;at++;}at+=2;
    while(at+2<end){
        el_u64 start=at,colon=at;
        while(at+1<end&&!(p[at]=='\r'&&p[at+1]=='\n')){if(p[at]=='\r'||p[at]=='\n')return EL_NET_INVALID;at++;}
        if(at+1>=end)return EL_NET_INVALID;
        while(colon<at&&p[colon]!=':'){if(!token(p[colon]))return EL_NET_INVALID;colon++;}
        if(colon==start||colon==at)return EL_NET_INVALID;
        el_u64 value=colon+1,last=at;while(value<last&&(p[value]==' '||p[value]=='\t'))value++;
        while(last>value&&(p[last-1]==' '||p[last-1]=='\t'))last--;
        if(header(p+start,colon-start,"transfer-encoding")){
            if(transfer||info->has_length)return EL_NET_INVALID;transfer=1;
            if(p[7]!='1'||!header(p+value,last-value,"chunked"))return EL_NET_UNSUPPORTED;
        }
        if(header(p+start,colon-start,"content-length")){
            if(info->has_length||transfer||value==last)return EL_NET_INVALID;info->has_length=1;
            for(;value<last;value++){
                if(p[value]<'0'||p[value]>'9')return EL_NET_INVALID;unsigned digit=p[value]-'0';
                if(info->content_bytes>(32768-digit)/10)return EL_NET_TOO_BIG;
                info->content_bytes=info->content_bytes*10+digit;
            }
        }
        if(header(p+start,colon-start,"trailer"))return EL_NET_UNSUPPORTED;
        at+=2;
    }
    if(at+2!=end||p[at]!='\r'||p[at+1]!='\n')return EL_NET_INVALID;
    if(info->status==204||info->status==304){
        if(transfer||(info->has_length&&info->content_bytes))return EL_NET_UNSUPPORTED;info->has_length=1;
    }
    info->header_bytes=end;
    if(info->content_bytes>d->limits.body_bytes||info->content_bytes>d->capacity-end)return EL_NET_TOO_BIG;
    d->info.framing=transfer?EL_NET_HTTP_CHUNKED:info->has_length?EL_NET_HTTP_CONTENT_LENGTH:EL_NET_HTTP_UNTIL_EOF;
    d->state=transfer?H11_SIZE:info->has_length?H11_LENGTH:H11_EOF;d->remaining=info->content_bytes;
    if(d->state==H11_LENGTH&&!d->remaining)d->state=H11_DONE;return EL_NET_MORE;
}
el_net_result el_net_http11_feed(el_net_http11_decoder *d,const unsigned char *p,el_u64 n,int eof){
    if(!d)return EL_NET_INVALID;
    if(d->state==H11_FAILED)return d->result;
    if((n&&!p)||(eof!=0&&eof!=1))return h11_result(d,EL_NET_INVALID);
    if(d->state==H11_DONE)return n?h11_result(d,EL_NET_INVALID):EL_NET_OK;
    if(n>~(el_u64)0-d->info.wire_bytes)return h11_result(d,EL_NET_TOO_BIG);
    for(el_u64 i=0;i<n;i++){
        unsigned c=p[i];d->info.wire_bytes++;
        if(d->state==H11_DONE)return h11_result(d,EL_NET_INVALID);
        if(d->state==H11_HEADER){
            if(c==0||(c<32&&c!='\r'&&c!='\n'&&c!='\t')||c==127)return h11_result(d,EL_NET_INVALID);
            if(d->used==8192||d->used==d->capacity)return h11_result(d,EL_NET_TOO_BIG);
            d->bytes[d->used++]=(unsigned char)c;el_u64 k=d->used;
            if(k>=4&&d->bytes[k-4]=='\r'&&d->bytes[k-3]=='\n'&&d->bytes[k-2]=='\r'&&c=='\n'){
                el_net_result r=h11_head(d);if(r!=EL_NET_MORE)return h11_result(d,r);
            }else if(k==8192||k==d->capacity)return h11_result(d,EL_NET_TOO_BIG);
            continue;
        }
        if(d->state==H11_LENGTH||d->state==H11_EOF||d->state==H11_DATA){
            el_u64 body=d->used-d->info.response.header_bytes;
            if(body==d->limits.body_bytes||d->used==d->capacity)return h11_result(d,EL_NET_TOO_BIG);
            d->bytes[d->used++]=(unsigned char)c;
            if(d->state!=H11_EOF&&!--d->remaining)d->state=d->state==H11_DATA?H11_DATA_CR:H11_DONE;
            continue;
        }
        if(d->info.metadata_bytes==d->limits.metadata_bytes)return h11_result(d,EL_NET_TOO_BIG);
        d->info.metadata_bytes++;
        if(d->state==H11_SIZE){
            if(c=='\r'){if(!d->digits)return h11_result(d,EL_NET_INVALID);d->state=H11_SIZE_LF;continue;}
            if(c==';')return h11_result(d,EL_NET_UNSUPPORTED);
            unsigned digit=c>='0'&&c<='9'?c-'0':lower(c)>='a'&&lower(c)<='f'?lower(c)-'a'+10:16;
            if(digit==16)return h11_result(d,EL_NET_INVALID);
            if(d->line_bytes==64||d->value>(~(el_u64)0-digit)/16)return h11_result(d,EL_NET_TOO_BIG);
            d->value=d->value*16+digit;d->line_bytes++;d->digits=1;continue;
        }
        if(d->state==H11_SIZE_LF){
            if(c!='\n')return h11_result(d,EL_NET_INVALID);
            if(!d->value){d->state=H11_FINAL_CR;continue;}
            el_u64 body=d->used-d->info.response.header_bytes;
            if(d->value>d->limits.chunk_bytes||d->value>d->limits.body_bytes-body||d->value>d->capacity-d->used
               ||d->info.chunks==d->limits.chunks)return h11_result(d,EL_NET_TOO_BIG);
            d->info.chunks++;d->remaining=d->value;d->state=H11_DATA;continue;
        }
        if(d->state==H11_DATA_CR){if(c!='\r')return h11_result(d,EL_NET_INVALID);d->state=H11_DATA_LF;continue;}
        if(d->state==H11_DATA_LF){
            if(c!='\n')return h11_result(d,EL_NET_INVALID);
            d->value=d->line_bytes=d->digits=0;d->state=H11_SIZE;continue;
        }
        if(d->state==H11_FINAL_CR){if(c!='\r')return h11_result(d,c=='\n'?EL_NET_INVALID:EL_NET_UNSUPPORTED);d->state=H11_FINAL_LF;continue;}
        if(d->state==H11_FINAL_LF){if(c!='\n')return h11_result(d,EL_NET_INVALID);d->state=H11_DONE;}
    }
    if(eof&&d->state==H11_EOF)d->state=H11_DONE;
    if(d->state==H11_DONE){d->info.response.content_bytes=d->used-d->info.response.header_bytes;d->result=EL_NET_OK;return EL_NET_OK;}
    if(eof)return h11_result(d,EL_NET_TRUNCATED);return EL_NET_MORE;
}
