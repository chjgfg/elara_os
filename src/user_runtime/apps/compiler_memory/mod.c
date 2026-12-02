#include "../../sdk/elara.h"
/* Calls stay indirect so all four compiler ABI entries execute in Ring3. */
extern void *memcpy(void *,const void *,el_u64);
extern void *memmove(void *,const void *,el_u64);
extern void *memset(void *,int,el_u64);
extern int memcmp(const void *,const void *,el_u64);
static void *(*volatile copy_bytes)(void *,const void *,el_u64)=memcpy;
static void *(*volatile move_bytes)(void *,const void *,el_u64)=memmove;
static void *(*volatile set_bytes)(void *,int,el_u64)=memset;
static int (*volatile compare_bytes)(const void *,const void *,el_u64)=memcmp;
static unsigned char left[4096],right[4096];
static volatile el_u64 capacity=sizeof(left);
struct block {unsigned char bytes[4096];};
__attribute__((noinline)) static int aggregate_zero(void){
    struct block block={0};
    volatile unsigned char *bytes=block.bytes;
    for(el_u64 i=0;i<sizeof(block.bytes);i++)if(bytes[i])return 0;
    return 1;
}
int el_main(el_u64 argc,char **argv,char **env){
    (void)argc;(void)argv;el_u64 n=capacity;
    if(!aggregate_zero())return 1;
    if(set_bytes(left,0x15a,n)!=left)return 2;
    for(el_u64 i=0;i<n;i++)if(left[i]!=0x5a)return 2;
    if(set_bytes(left,0,0)!=left||left[0]!=0x5a)return 3;
    for(el_u64 i=0;i<n;i++)left[i]=(unsigned char)(i*17+3);
    if(copy_bytes(right,left,n)!=right)return 4;
    for(el_u64 i=0;i<n;i++)if(right[i]!=left[i])return 4;
    if(move_bytes(right+7,right,n-7)!=right+7)return 5;
    for(el_u64 i=7;i<n;i++)if(right[i]!=left[i-7])return 5;
    if(move_bytes(right,right+7,n-7)!=right)return 6;
    for(el_u64 i=0;i<n-7;i++)if(right[i]!=left[i])return 6;
    if(copy_bytes(right,left,n)!=right||compare_bytes(left,right,n))return 7;
    left[0]=0;right[0]=255;
    if(compare_bytes(left,right,n)>=0||compare_bytes(right,left,n)<=0)return 8;
    if(compare_bytes(0,0,0)||move_bytes(right,right,n)!=right)return 9;
    el_u64 output=0;
    for(;env&&*env;env++){
        const char *p=*env,*key="ELARA_STDOUT=";
        while(*key&&*p==*key){p++;key++;}
        if(!*key)for(;*p;p++){if(*p<'0'||*p>'9')return 10;output=output*10+(unsigned)(*p-'0');}
    }
    const char result[]="COMPILER_MEMORY_OK cases=9 bytes=4096\n";
    return !output||el_write_all(output,result,sizeof(result)-1)!=(el_i64)(sizeof(result)-1)?11:0;
}
