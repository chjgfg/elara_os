#include "../../sdk/entropy/entropy.h"
static el_i64 number(const char *s){el_i64 n=0;int sign=1;if(*s=='-'){sign=-1;s++;}while(*s)n=n*10+(*s++-'0');return sign*n;}
static el_i64 setting(char **env,const char *key){
    for(el_u64 i=0;env[i];i++){const char *s=env[i],*k=key;while(*k&&*s==*k){s++;k++;}if(!*k)return number(s);}return 0;
}
int el_main(el_u64 argc,char **argv,char **env){
    (void)argc;(void)argv;
    el_u64 fd=(el_u64)setting(env,"ELARA_ENTROPY=");
    el_u64 output=(el_u64)setting(env,"ELARA_STDOUT=");
    el_i64 expected=setting(env,"ELARA_EXPECT=");
    unsigned char seed[32];for(unsigned i=0;i<32;i++)seed[i]=0xa5;
    el_entropy_info info={0,0,0,0,0,0};
    el_i64 result=el_entropy_seed(fd,seed,sizeof(seed),&info);
    if(result!=expected)return 131;
    if(result<0){
        for(unsigned i=0;i<32;i++)if(seed[i]!=0xa5)return 132;
        if(info.instance||info.generation||info.object||info.source||info.quality||info.flags)return 133;
    }else if(info.source!=1||info.quality!=1||!info.instance||!info.generation||!info.object||info.flags>1)return 134;
    /* No byte-content or non-repetition check pretends to prove entropy quality. */
    const char *message=result<0?"ENTROPY_USER_ERROR_ATOMIC\n":"ENTROPY_USER_SEED_PROVENANCE\n";
    if(el_write_all(output,message,el_strlen(message))<0)return 135;
    return 83;
}
