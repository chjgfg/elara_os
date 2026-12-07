#include "address.h"

static int hex_digit(unsigned char c){
    if(c>='0' && c<='9')return c-'0';
    if(c>='a' && c<='f')return c-'a'+10;
    if(c>='A' && c<='F')return c-'A'+10;
    return -1;
}

int el_ping6_address(const char *text,unsigned char address[16]){
    unsigned length=0,used=0;int compressed=-1;
    unsigned short words[8]={0};unsigned char parsed[16];
    if(!text || !address)return 0;
    while(text[length])if(++length>39)return 0;
    if(!length)return 0;
    const char *at=text;
    if(*at==':'){
        if(at[1]!=':')return 0;
        compressed=0;at+=2;
    }
    while(*at){
        unsigned digits=0,value=0;int digit;
        while((digit=hex_digit((unsigned char)*at))>=0){
            if(++digits>4)return 0;
            value=(value<<4)|(unsigned)digit;++at;
        }
        if(!digits || used==8)return 0;
        words[used++]=(unsigned short)value;
        if(!*at)break;
        if(*at++!=':')return 0;
        if(*at==':'){
            if(compressed>=0)return 0;
            compressed=(int)used;++at;
            if(!*at)break;
        }else if(!*at)return 0;
    }
    if(compressed<0){if(used!=8)return 0;}
    else{
        if(used>=8)return 0;
        unsigned missing=8-used;
        for(unsigned i=used;i>(unsigned)compressed;i--)words[i+missing-1]=words[i-1];
        for(unsigned i=(unsigned)compressed;i<(unsigned)compressed+missing;i++)words[i]=0;
    }
    unsigned any=0,mapped=1;
    for(unsigned i=0;i<8;i++){
        parsed[2*i]=(unsigned char)(words[i]>>8);parsed[2*i+1]=(unsigned char)words[i];
        any|=words[i];
    }
    for(unsigned i=0;i<10;i++)if(parsed[i])mapped=0;
    mapped=mapped && parsed[10]==255 && parsed[11]==255;
    if(!any || parsed[0]==255 || mapped || (parsed[0]==254 && (parsed[1]&192)==128))return 0;
    for(unsigned i=0;i<16;i++)address[i]=parsed[i];
    return 1;
}

void el_ping6_format(const unsigned char address[16],char text[40]){
    static const char hex[]="0123456789abcdef";unsigned at=0;
    for(unsigned i=0;i<16;i++){
        if(i && !(i&1))text[at++]=':';
        text[at++]=hex[address[i]>>4];text[at++]=hex[address[i]&15];
    }
    text[at]=0;
}
