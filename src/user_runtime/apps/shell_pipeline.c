#include "../sdk/elara.h"
#include "../../script/contract/contract.h"
/* Ring3 shell: concurrent pipelines, capability redirection and process groups. */
static el_u64 input_handle,output_handle,error_handle,shell_group;
static unsigned char last_status;
static char **environment;static el_u64 environment_count;
static void say(const char *s){el_write_all(output_handle,s,el_strlen(s));}
/* One bounded write keeps control lines separate from concurrently running data. */
static el_u64 decimal(char out[64],const char *key,el_u64 value){el_u64 at=0;while(*key)out[at++]=*key++;char d[24];el_u64 n=0;do{d[n++]=(char)('0'+value%10);value/=10;}while(value);while(n)out[at++]=d[--n];out[at]=0;return at;}
static void number_to(el_u64 handle,const char *prefix,el_i64 value){char out[64];el_u64 at=0,v=(el_u64)value;while(*prefix)out[at++]=*prefix++;if(value<0){out[at++]='-';v=0-v;}at+=decimal(out+at,"",v);out[at++]='\n';el_write_all(handle,out,at);}
static void number(const char *prefix,el_i64 value){number_to(output_handle,prefix,value);}
static void diagnostic(const char *s){el_write_all(error_handle,s,el_strlen(s));}
static int prefix(const char *s,const char *key){while(*key)if(*s++!=*key++)return 0;return 1;}
static el_i64 integer(const char *s){el_u64 n=0;if(!*s)return -1;while(*s){unsigned d=(unsigned)(*s++-'0');if(d>9||n>(0x7fffffffffffffffUL-d)/10)return -1;n=n*10+d;}return (el_i64)n;}
static int descriptor(const char *s,const char *key,el_u64 *out){if(!prefix(s,key))return 0;el_i64 n=integer(s+el_strlen(key));if(n<=0)return -1;*out=(el_u64)n;return 1;}
#include "shell_editor.h"
typedef struct {char *argv[16];int argc;char *input,*output;int append;} command;
typedef struct {el_u64 group,pids[3];unsigned char done[3],paused[3];int count,stopped;el_i64 status;} job;
static job jobs[8];
static el_i64 cat(const char *path){
    el_i64 fd=path?el_open(path,el_strlen(path),EL_READ):(el_i64)input_handle;if(fd<0)return fd;char bytes[256];el_i64 result=0;
    for(;;){el_i64 n=el_read_wait((el_u64)fd,bytes,sizeof(bytes));if(n<=0){result=n;break;}el_i64 out=el_write_all(output_handle,bytes,(el_u64)n);if(out!=n){result=out<0?out:-5;break;}}if(path)el_close((el_u64)fd);return result;
}
static el_i64 open_write(const char *path,int append){el_i64 fd;do{fd=el_open(path,el_strlen(path),EL_WRITE|EL_CREATE|(append?EL_APPEND:EL_TRUNCATE));if(fd==-EL_AGAIN)el_sleep_until(el_ticks()+1);}while(fd==-EL_AGAIN);return fd;}
static el_i64 put(const char *path,const char *value,int append){el_i64 fd=open_write(path,append);if(fd<0)return fd;el_u64 size=el_strlen(value);el_i64 n=el_write_all((el_u64)fd,value,size),status=0;if(n!=(el_i64)size)status=n<0?n:-5;if(!status&&el_write_all((el_u64)fd,"\n",1)!=1)status=-5;el_close((el_u64)fd);return status;}
static el_i64 list(const char *path){for(el_u64 i=0;;i++){el_directory_item item;el_i64 r=el_readdir(path,i,&item);if(r<=0)return r;say(item.name);if(item.kind==2)say("/");say("\n");}}
static el_i64 builtin(command *c){char **a=c->argv;int n=c->argc;
    if(el_equal(a[0],"status")&&n==1){number("",last_status);return 0;}
    if(el_equal(a[0],"true")&&n==1)return 0;
    if(el_equal(a[0],"false")&&n==1)return 1;
    if(el_equal(a[0],"exit")){el_i64 status=n==1?last_status:n==2?integer(a[1]):-1;if(status<0||status>255)return -EL_INVALID;el_exit((int)status);}
    if(el_equal(a[0],"sleep")&&n==2){el_i64 ticks=integer(a[1]);if(ticks<0)return -EL_INVALID;say("JOB_WAIT_READY\n");return el_sleep_until(el_ticks()+(el_u64)ticks);}
    if(el_equal(a[0],"help")){say("help echo cat put append run exec exit pwd cd ls mkdir rm rmdir mv jobs fg bg wait kill\n");return 0;}
    if(el_equal(a[0],"echo")){for(int i=1;i<n;i++){if(i>1)say(" ");say(a[i]);}say("\n");return 0;}
    if(el_equal(a[0],"cat")&&n<=2)return cat(n==2?a[1]:0);
    if((el_equal(a[0],"put")||el_equal(a[0],"append"))&&n==3)return put(a[1],a[2],el_equal(a[0],"append"));
    if(el_equal(a[0],"pwd")&&n==1){char path[256];el_i64 r=el_getcwd(path,sizeof(path));if(r<0)return r;say(path);say("\n");return 0;}
    if(el_equal(a[0],"cd")&&n==2)return el_chdir(a[1]);if(el_equal(a[0],"ls")&&n<=2)return list(n==2?a[1]:".");
    if(el_equal(a[0],"mkdir")&&n==2)return el_mkdir(a[1]);if(el_equal(a[0],"rm")&&n==2)return el_unlink(a[1]);if(el_equal(a[0],"rmdir")&&n==2)return el_rmdir(a[1]);if(el_equal(a[0],"mv")&&n==3)return el_rename(a[1],a[2]);return -38;
}

static el_i64 execute(command *c){
    int skip=el_equal(c->argv[0],"run")||el_equal(c->argv[0],"exec");if(c->argc<=skip)return -EL_INVALID;
    el_string args[16],env[32];char in[64],out[64],err[64];decimal(in,"ELARA_STDIN=",input_handle);decimal(out,"ELARA_STDOUT=",output_handle);decimal(err,"ELARA_STDERR=",error_handle);el_u64 count=0;
    for(el_u64 i=0;i<environment_count;i++)if(!prefix(environment[i],"ELARA_STDIN=")&&!prefix(environment[i],"ELARA_STDOUT=")&&!prefix(environment[i],"ELARA_STDERR=")){if(count==29)return -7;env[count++]=(el_string){environment[i],el_strlen(environment[i])};}
    env[count++]=(el_string){in,el_strlen(in)};env[count++]=(el_string){out,el_strlen(out)};env[count++]=(el_string){err,el_strlen(err)};for(int i=skip;i<c->argc;i++)args[i-skip]=(el_string){c->argv[i],el_strlen(c->argv[i])};
    el_launch request={args[0],args,(el_u64)(c->argc-skip),env,count,0,0};el_i64 r;do{r=el_exec(&request);if(r==-EL_AGAIN)el_sleep_until(el_ticks()+1);}while(r==-EL_AGAIN);return r;
}
static int poll_job(job *j){int pending=0;j->stopped=0;for(int i=0;i<j->count;i++)if(!j->done[i]){el_i64 status=el_waitpid(j->pids[i],7);if(status==-EL_AGAIN){pending=1;j->stopped|=j->paused[i];continue;}if(status<0){j->done[i]=1;j->status=status;continue;}if(((el_u64)status>>32)==4){j->paused[i]=1;j->stopped=1;pending=1;continue;}if(((el_u64)status>>32)==5){j->paused[i]=0;pending=1;continue;}j->done[i]=1;if(i+1==j->count)j->status=status;}return pending;}
static el_i64 wait_job(job *j,int foreground){
    /* The whole group may exit before handoff. Still reap it; only restore a
       foreground handoff that actually succeeded. Other errors remain errors. */
    int handed=0;if(foreground){el_i64 r=el_tcsetpgrp(j->group);if(r<0&&r!=-2)return r;handed=r>=0;if(handed){el_killpg(j->group,EL_SIGCONT);el_memset(j->paused,0,sizeof(j->paused));j->stopped=0;number("foreground=",(el_i64)j->group);}}int pending;
    do{pending=poll_job(j);if(j->stopped){el_killpg(j->group,EL_SIGSTOP);break;}if(pending)el_sleep_until(el_ticks()+1);}while(pending);
    if(handed){el_i64 r=el_tcsetpgrp(shell_group);if(r<0)return r;}if(!pending){el_i64 result=j->status;j->group=0;return result;}say("stopped\n");return 0;
}
static void reap_jobs(void){for(int i=0;i<8;i++)if(jobs[i].group&&!poll_job(&jobs[i])){number("done=",(el_i64)jobs[i].group);jobs[i].group=0;}}
static void shutdown_jobs(void){for(int i=0;i<8;i++)if(jobs[i].group)el_killpg(jobs[i].group,EL_SIGKILL);for(int i=0;i<8;i++)if(jobs[i].group)wait_job(&jobs[i],0);}
static el_i64 pipeline(command *commands,int count,int background){
    int slot=0;while(slot<8&&jobs[slot].group)slot++;if(slot==8)return -EL_AGAIN;el_u64 pipes[2][2]={{0,0},{0,0}},redirects[3][2]={{0,0},{0,0},{0,0}};el_i64 error=0;
    for(int i=0;i+1<count;i++){error=el_pipe(pipes[i]);if(error<0)goto close_all;}
    for(int i=0;i<count;i++){if(commands[i].input){error=el_open(commands[i].input,el_strlen(commands[i].input),EL_READ);if(error<0)goto close_all;redirects[i][0]=(el_u64)error;}if(commands[i].output){error=open_write(commands[i].output,commands[i].append);if(error<0)goto close_all;redirects[i][1]=(el_u64)error;}}
    job *j=&jobs[slot];el_memset(j,0,sizeof(*j));
    for(int i=0;i<count;i++){
        el_u64 input=redirects[i][0]?redirects[i][0]:(i?pipes[i-1][0]:input_handle),output=redirects[i][1]?redirects[i][1]:(i+1<count?pipes[i][1]:output_handle);
        el_i64 child=el_fork();if(child<0){error=child;if(j->group)el_killpg(j->group,EL_SIGKILL);goto close_all;}
        if(child==0){el_setpgid(0,j->group);el_sigaction(EL_SIGINT,0);el_sigaction(EL_SIGTSTP,0);el_sigaction(EL_SIGTTIN,0);el_sigaction(EL_SIGPIPE,0);
            for(int k=0;k+1<count;k++)for(int n=0;n<2;n++)if(pipes[k][n]!=input&&pipes[k][n]!=output)el_close(pipes[k][n]);
            for(int k=0;k<count;k++)for(int n=0;n<2;n++)if(redirects[k][n]&&redirects[k][n]!=input&&redirects[k][n]!=output)el_close(redirects[k][n]);
            if(input_handle!=input&&input_handle!=output&&input_handle!=error_handle)el_close(input_handle);if(output_handle!=input&&output_handle!=output&&output_handle!=error_handle)el_close(output_handle);input_handle=input;output_handle=output;
            el_i64 r=builtin(&commands[i]);int external=r==-38;if(external)r=execute(&commands[i]);if(r<0)number_to(error_handle,"error=",-r);el_exit(r<0?(external&&r==-2?127:r==-EL_INVALID?2:1):(int)r);
        }if(!j->group)j->group=(el_u64)child;j->pids[j->count++]=(el_u64)child;el_setpgid((el_u64)child,j->group);
    }error=0;
close_all:
    for(int i=0;i+1<count;i++)for(int n=0;n<2;n++)if(pipes[i][n])el_close(pipes[i][n]);for(int i=0;i<count;i++)for(int n=0;n<2;n++)if(redirects[i][n])el_close(redirects[i][n]);
    if(error<0){if(jobs[slot].group)wait_job(&jobs[slot],0);return error;}if(background){number("job=",(el_i64)jobs[slot].group);return 0;}
    el_i64 result=wait_job(&jobs[slot],1);if(count==1&&el_equal(commands[0].argv[0],"run")&&result>=0)number("status=",result);return result;
}
static el_i64 job_command(command *c){
    if(el_equal(c->argv[0],"jobs")){reap_jobs();for(int i=0;i<8;i++)if(jobs[i].group)number(jobs[i].stopped?"stopped=":"running=",(el_i64)jobs[i].group);return 0;}
    if(el_equal(c->argv[0],"kill")&&c->argc==3){el_i64 group=integer(c->argv[1]),signal=integer(c->argv[2]);if(group<=0||signal<=0)return -EL_INVALID;return el_killpg((el_u64)group,(el_u64)signal);}
    int type=el_equal(c->argv[0],"fg")?1:el_equal(c->argv[0],"bg")?2:el_equal(c->argv[0],"wait")?3:0;if(!type)return -38;el_i64 wanted=c->argc==2?integer(c->argv[1]):0;if(c->argc>2||wanted<0)return -EL_INVALID;
    for(int i=7;i>=0;i--)if(jobs[i].group&&(!wanted||jobs[i].group==(el_u64)wanted)){if(type==2){jobs[i].stopped=0;el_memset(jobs[i].paused,0,sizeof(jobs[i].paused));return el_killpg(jobs[i].group,EL_SIGCONT);}return wait_job(&jobs[i],type==1);}return -10;
}
int el_main(el_u64 argc,char **argv,char **envp){
    int common=argc==2&&el_equal(argv[1],"--common");if(argc>2||(argc==2&&!common))return 2;int got_in=0,got_out=0,got_err=0;environment=envp;
    while(envp[environment_count]){if(environment_count==32)return 80;int a=descriptor(envp[environment_count],"ELARA_STDIN=",&input_handle),b=descriptor(envp[environment_count],"ELARA_STDOUT=",&output_handle);int e=descriptor(envp[environment_count],"ELARA_STDERR=",&error_handle);if(a<0||b<0||e<0||(a&&got_in++)||(b&&got_out++)||(e&&got_err++))return 81;environment_count++;}
    if(!got_in||!got_out)return 82;if(!got_err)error_handle=output_handle;shell_group=el_getpid();el_setpgid(0,0);el_tcsetpgrp(shell_group);el_sigaction(EL_SIGINT,(void(*)(int))1);el_sigaction(EL_SIGTSTP,(void(*)(int))1);say("ELARA_SHELL_READY\n");
    for(;;){reap_jobs();say("shell>\n");char line[512]={0};el_u64 n=0;el_shell_program parsed;int parsed_status;
        for(;;){el_i64 r=read_line(line,&n);if(r==0){shutdown_jobs();return 0;}if(r<0){parsed_status=4;break;}parsed_status=elara_shell_parse((const unsigned char *)line,n,&parsed,(unsigned)common);if(common||parsed_status!=2||n==511)break;line[n++]='\n';say(">\n");}
        if(!parsed_status)remember(line);
        if(parsed_status){diagnostic("syntax error\n");last_status=2;continue;}int count=parsed.count,background=parsed.background;if(!count)continue;
        command commands[3];el_memset(commands,0,sizeof(commands));
        for(int i=0;i<count;i++){el_shell_command *source=&parsed.commands[i];commands[i].argc=source->argc;commands[i].append=source->append;
            for(int j=0;j<source->argc;j++)commands[i].argv[j]=(char *)parsed.arena+source->args[j].start;
            if(source->input.start!=65535)commands[i].input=(char *)parsed.arena+source->input.start;
            if(source->output.start!=65535)commands[i].output=(char *)parsed.arena+source->output.start;}
        command *c=&commands[0];el_i64 result;
        if(count==1&&!background&&!c->input&&!c->output){if(el_equal(c->argv[0],"exit")){el_i64 status=c->argc==1?last_status:c->argc==2?integer(c->argv[1]):-1;if(status<0||status>255){diagnostic("syntax error\n");last_status=2;continue;}shutdown_jobs();return (int)status;}
            result=job_command(c);if(result==-38&&!el_equal(c->argv[0],"sleep")&&!el_equal(c->argv[0],"cat")&&!el_equal(c->argv[0],"put")&&!el_equal(c->argv[0],"append"))result=builtin(c);if(result==-38&&el_equal(c->argv[0],"exec"))result=execute(c);else if(result==-38)result=pipeline(commands,count,0);
        }else result=pipeline(commands,count,background);if(result<0)number_to(error_handle,"error=",-result);last_status=(unsigned char)(result<0?(result==-EL_INVALID?2:1):result);
    }
}
