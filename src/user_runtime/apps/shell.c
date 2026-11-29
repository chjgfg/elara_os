#include "../sdk/elara.h"
/* A bounded command interpreter in Ring3. No host process execution path. */
static el_u64 input_handle,output_handle;
static char **environment;
static el_u64 environment_count;
static void say(const char *s) {el_write_all(output_handle,s,el_strlen(s));}
static void number(const char *prefix,el_i64 value) {
    char digits[24];el_u64 n=0;el_u64 v=value<0?(el_u64)(-(value+1))+1:(el_u64)value;
    say(prefix);if(value<0)say("-");do{digits[n++]=(char)('0'+v%10);v/=10;}while(v);
    while(n)el_write_all(output_handle,&digits[--n],1);say("\n");
}
static int descriptor(const char *s,const char *key,el_u64 *out) {
    while(*key)if(*s++!=*key++)return 0;
    el_u64 n=0;if(!*s)return -1;
    while(*s){unsigned d=(unsigned)(*s++-'0');if(d>9||n>(0x7fffffffffffffffUL-d)/10)return -1;n=n*10+d;}
    if(!n)return -1;*out=n;return 1;
}
/* In-place lexer: bounded words, single/double quotes and backslash escapes. */
static int words(char *line,char **argv) {
    char *read=line,*write=line;int count=0;
    while(*read) {
        while(*read==' '||*read=='\t')read++;
        if(!*read||*read=='#')break;
        if(count==16)return -1;argv[count++]=write;char quote=0;
        while(*read) {
            char c=*read++;
            if(c=='\\'&&quote!='\''){if(!*read)return -1;*write++=*read++;continue;}
            if(quote){if(c==quote)quote=0;else *write++=c;}
            else if(c=='\''||c=='"')quote=c;
            else if(c==' '||c=='\t')break;
            else *write++=c;
        }
        if(quote)return -1;*write++=0;
    }
    return count;
}
static el_i64 launch(int exec,int count,char **argv) {
    el_string args[16],env[32];el_u64 handles[2]={input_handle,output_handle};
    for(int i=0;i<count;i++)args[i]=(el_string){argv[i],el_strlen(argv[i])};
    for(el_u64 i=0;i<environment_count;i++)env[i]=(el_string){environment[i],el_strlen(environment[i])};
    el_launch r={args[0],args,(el_u64)count,env,environment_count,exec?0:handles,exec?0:2};
    el_i64 result;
    do {result=exec?el_exec(&r):el_spawn(&r);if(result==-EL_AGAIN)el_yield();}while(result==-EL_AGAIN);
    if(result<0)return result;
    return exec?-5:el_wait((el_u64)result);
}
static el_i64 cat(const char *path) {
    el_i64 fd=el_open(path,el_strlen(path),EL_READ);if(fd<0)return fd;
    char bytes[256];el_i64 result=0;
    for(;;) {
        el_i64 n=el_read_wait((el_u64)fd,bytes,sizeof(bytes));
        if(n==-EL_AGAIN){el_yield();continue;}
        if(n<=0){result=n;break;}
        el_i64 out=el_write_all(output_handle,bytes,(el_u64)n);if(out!=n){result=out<0?out:-5;break;}
    }
    el_close((el_u64)fd);return result;
}
static el_i64 put(const char *path,const char *value,int append) {
    el_i64 fd;
    do {fd=el_open(path,el_strlen(path),EL_WRITE|EL_CREATE|(append?EL_APPEND:EL_TRUNCATE));
        if(fd==-EL_AGAIN)el_sleep_until(el_ticks()+1);
    }while(fd==-EL_AGAIN);
    if(fd<0)return fd;
    el_u64 size=el_strlen(value);el_i64 n=el_write_all((el_u64)fd,value,size),status=0;
    if(n!=(el_i64)size)status=n<0?n:-5;
    if(!status&&el_write_all((el_u64)fd,"\n",1)!=1)status=-5;
    el_close((el_u64)fd);return status;
}
int el_main(el_u64 argc,char **argv,char **envp) {
    (void)argc;(void)argv;int got_in=0,got_out=0;environment=envp;
    while(envp[environment_count]) {
        if(environment_count==32)return 80;
        int a=descriptor(envp[environment_count],"ELARA_STDIN=",&input_handle);
        int b=descriptor(envp[environment_count],"ELARA_STDOUT=",&output_handle);
        if(a<0||b<0||(a&&got_in++)||(b&&got_out++))return 81;
        environment_count++;
    }
    if(!got_in||!got_out)return 82;
    say("ELARA_SHELL_READY\n");
    for(;;) {
        say("shell>\n");char line[512];el_u64 n=0;int overflow=0;
        for(;;) {
            char c;el_i64 r=el_read_wait(input_handle,&c,1);
            if(r==-EL_AGAIN){el_yield();continue;}
            if(r<=0)return r<0?83:0;
            if(c=='\r')continue;if(c=='\n')break;
            if(c==8||c==127){if(n)n--;continue;}
            if((unsigned char)c<32)continue;
            if(n+1==sizeof(line))overflow=1;else line[n++]=c;
        }
        line[n]=0;char *words_argv[16];int count=overflow?-1:words(line,words_argv);
        if(count<0){say("syntax error\n");continue;}if(!count)continue;
        el_i64 result=0;
        if(el_equal(words_argv[0],"exit"))return 0;
        if(el_equal(words_argv[0],"help"))say("help echo cat put append run exec exit\n");
        else if(el_equal(words_argv[0],"echo")){
            for(int i=1;i<count;i++){if(i>1)say(" ");say(words_argv[i]);}say("\n");
        }else if(el_equal(words_argv[0],"cat")&&count==2)result=cat(words_argv[1]);
        else if((el_equal(words_argv[0],"put")||el_equal(words_argv[0],"append"))&&count==3)
            result=put(words_argv[1],words_argv[2],el_equal(words_argv[0],"append"));
        else if((el_equal(words_argv[0],"run")||el_equal(words_argv[0],"exec"))&&count>1){
            result=launch(el_equal(words_argv[0],"exec"),count-1,words_argv+1);
            if(result>=0)number("status=",result);
        }else{say("unknown command\n");continue;}
        if(result<0)number("error=",-result);
    }
}
