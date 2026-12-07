#include "../../sdk/elara.h"
static el_u64 output;
static void trace(const char *text){el_write_all(output,text,el_strlen(text));}
static void decimal(char out[24],el_u64 n){
    char digits[24];unsigned len=0;do{digits[len++]=(char)('0'+n%10);n/=10;}while(n);
    unsigned i=0;while(len)out[i++]=digits[--len];out[i]=0;
}
#include "fair.h"
#include "fair_process.h"
int el_main(el_u64 argc,char **argv,char **envp){
    for(el_u64 i=0;envp[i];i++){
        const char *s=envp[i],*key="ELARA_STDOUT=";while(*key&&*s==*key){s++;key++;}
        if(!*key){while(*s)output=output*10+(el_u64)(*s++-'0');}
    }
    if(argc!=4||!el_equal(argv[1],"fair-process")||argv[2][1]||
       (argv[2][0]!='0'&&argv[2][0]!='1')||argv[3][1]||
       (argv[3][0]!='0'&&argv[3][0]!='1'))return 187;
    return fair_process_probe((unsigned)(argv[2][0]-'0'),argv[3][0]=='1');
}
