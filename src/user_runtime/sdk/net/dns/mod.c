#include "../net.h"
typedef struct { unsigned char bytes[255]; unsigned size; } name;
static unsigned lower(unsigned c){return c>='A'&&c<='Z'?c+32:c;}
static unsigned word(const unsigned char *p){return ((unsigned)p[0]<<8)|p[1];}
static int equal(const name *a,const name *b){
    if(a->size!=b->size)return 0;
    for(unsigned i=0;i<a->size;i++)if(a->bytes[i]!=b->bytes[i])return 0;
    return 1;
}
static int hostname(const char *s,name *out){
    unsigned at=0;
    if(!s||!*s)return 0;
    while(*s){
        if(at>=254)return 0;
        unsigned start=at++,count=0;
        while(*s&&*s!='.'){
            unsigned char c=(unsigned char)*s++;
            if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='-'))return 0;
            if(++count>63||at>=254||(count==1&&c=='-'))return 0;
            out->bytes[at++]=(unsigned char)lower(c);
        }
        if(!count||out->bytes[at-1]=='-')return 0;
        out->bytes[start]=(unsigned char)count;
        if(*s=='.')s++;
    }
    out->bytes[at++]=0;out->size=at;return 1;
}
static int decode(const unsigned char *p,el_u64 n,el_u64 *cursor,name *out){
    el_u64 at=*cursor,end=0;unsigned length=0;
    for(unsigned steps=0;steps<128;steps++){
        if(at>=n)return 0;
        unsigned count=p[at];
        if((count&0xc0)==0xc0){
            if(at+1>=n)return 0;
            unsigned next=word(p+at)&0x3fff;
            if(next<12||next>=at)return 0;
            if(!end)end=at+2;
            at=next;continue;
        }
        if(count&0xc0||at+1+count>n||length+1+count>255)return 0;
        out->bytes[length++]=(unsigned char)count;
        for(unsigned j=0;j<count;j++)out->bytes[length++]=(unsigned char)lower(p[at+1+j]);
        at+=1+count;
        if(!count){out->size=length;*cursor=end?end:at;return 1;}
    }
    return 0;
}
el_net_result el_net_dns_query(const char *host,unsigned id,unsigned char *p,el_u64 n,el_u64 *used){
    name wanted;
    if(!p||!used||id>65535||!hostname(host,&wanted))return EL_NET_INVALID;
    if(n<16+wanted.size)return EL_NET_TOO_BIG;
    for(unsigned i=0;i<12;i++)p[i]=0;
    p[0]=(unsigned char)(id>>8);p[1]=(unsigned char)id;p[2]=1;p[5]=1;
    for(unsigned i=0;i<wanted.size;i++)p[12+i]=wanted.bytes[i];
    unsigned at=12+wanted.size;p[at]=0;p[at+1]=1;p[at+2]=0;p[at+3]=1;
    *used=at+4;return EL_NET_OK;
}
el_net_result el_net_dns_truncated(const char *host,unsigned id,const unsigned char *p,el_u64 n){
    name wanted,owner;el_u64 at=12;
    if(!p||id>65535||!hostname(host,&wanted))return EL_NET_INVALID;
    if(n<12||n>512)return EL_NET_TRUNCATED;
    if(word(p)!=id||!(p[2]&0x80)||(p[2]&0x78)||word(p+4)!=1)return EL_NET_MISMATCH;
    if(!decode(p,n,&at,&owner)||at+4>n)return EL_NET_INVALID;
    if(!equal(&owner,&wanted)||word(p+at)!=1||word(p+at+2)!=1)return EL_NET_MISMATCH;
    return p[2]&2?EL_NET_OK:EL_NET_MISMATCH;
}
static el_net_result answer_max(const char *host,unsigned id,const unsigned char *p,el_u64 n,el_u64 *address,el_u64 maximum){
    name wanted,owner,target;
    if(!p||!address||id>65535||!hostname(host,&wanted))return EL_NET_INVALID;
    if(n<12||n>maximum)return EL_NET_TRUNCATED;
    if(word(p)!=id||!(p[2]&0x80)||(p[2]&0x78)||word(p+4)!=1)return EL_NET_MISMATCH;
    if(p[2]&2)return EL_NET_TRUNCATED;
    unsigned rcode=p[3]&15;
    if(rcode&&rcode!=3)return EL_NET_IO;
    el_u64 at=12;
    if(!decode(p,n,&at,&owner)||at+4>n)return EL_NET_INVALID;
    if(!equal(&owner,&wanted)||word(p+at)!=1||word(p+at+2)!=1)return EL_NET_MISMATCH;
    at+=4;el_u64 answers=at;
    unsigned an=word(p+6),total=an+word(p+8)+word(p+10);
    if(total>64)return EL_NET_TOO_BIG;
    for(unsigned j=0;j<total;j++){
        if(!decode(p,n,&at,&owner)||at+10>n)return EL_NET_INVALID;
        unsigned type=word(p+at),klass=word(p+at+2),size=word(p+at+8);at+=10;
        if(at+size>n)return EL_NET_INVALID;
        if(klass==1&&((type==1&&size!=4)||(type==28&&size!=16)))return EL_NET_INVALID;
        if(klass==1&&(type==2||type==5||type==12)){
            el_u64 end=at;
            if(!decode(p,n,&end,&target)||end!=at+size)return EL_NET_INVALID;
        }
        at+=size;
    }
    if(at!=n)return EL_NET_INVALID;
    if(rcode==3)return EL_NET_NO_ADDRESS;
    for(unsigned hop=0;hop<8;hop++){
        at=answers;int alias=0;el_u64 selected=0;
        for(unsigned j=0;j<an;j++){
            if(!decode(p,n,&at,&owner))return EL_NET_INVALID;
            unsigned type=word(p+at),klass=word(p+at+2),size=word(p+at+8);at+=10;
            if(klass==1&&equal(&owner,&wanted)){
                if(type==1&&p[at]>0&&p[at]<224){
                    el_u64 ip=((el_u64)p[at]<<24)|((el_u64)p[at+1]<<16)|((el_u64)p[at+2]<<8)|p[at+3];
                    if(!selected)selected=ip;
                }else if(type==5){
                    el_u64 end=at;name next;
                    if(!decode(p,n,&end,&next)||end!=at+size)return EL_NET_INVALID;
                    if(alias&&!equal(&target,&next))return EL_NET_INVALID;
                    el_memcpy(&target,&next,sizeof(target));alias=1;
                }
            }
            at+=size;
        }
        if(selected&&alias)return EL_NET_INVALID;
        if(selected){*address=selected;return EL_NET_OK;}
        if(!alias)return EL_NET_NO_ADDRESS;
        if(equal(&wanted,&target))return EL_NET_INVALID;
        el_memcpy(&wanted,&target,sizeof(wanted));
    }
    return EL_NET_INVALID;
}
el_net_result el_net_dns_answer(const char *host,unsigned id,const unsigned char *p,el_u64 n,el_u64 *address){
    return answer_max(host,id,p,n,address,512);
}
el_net_result el_net_dns_answer_tcp(const char *host,unsigned id,const unsigned char *p,el_u64 n,el_u64 *address){
    return answer_max(host,id,p,n,address,65535);
}
