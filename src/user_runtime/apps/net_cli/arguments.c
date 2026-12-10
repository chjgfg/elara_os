#include "arguments.h"
static int equal(const char *a,const char *b){while(*a&&*a==*b){a++;b++;}return *a==*b;}
static const char *base(const char *name){const char *last=name;for(;*name;name++)if(*name=='/')last=name+1;return last;}
static int hostname(const char *s,unsigned long n,char out[255]){
    if(!n||n>254)return 0;
    unsigned long length=n;if(s[n-1]=='.')n--;if(!n||n>253)return 0;
    unsigned long label=0;
    for(unsigned long i=0;i<n;i++){
        unsigned char c=(unsigned char)s[i];
        if(c=='.'){if(!label||label>63||s[i-1]=='-')return 0;label=0;}
        else{if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||(c=='-'&&label)))return 0;label++;}
        out[i]=(char)c;
    }
    if(!label||label>63||s[n-1]=='-')return 0;if(length>n)out[n]='.';out[length]=0;return 1;
}
int el_net_cli_arguments(unsigned long argc,char **argv,el_net_arguments *out){
    if(!out)return 0;*out=(el_net_arguments){EL_NET_COMMAND_INVALID,0,0,{0},0};
    if(!argv||!argc||!argv[0])return 0;
    const char *name=base(argv[0]);
    if(equal(name,"getent")){
        if(argc!=3||!argv[1]||!argv[2]||!equal(argv[1],"hosts"))return 0;
        unsigned long n=0;while(n<255&&argv[2][n])n++;
        if(!hostname(argv[2],n,out->host))return 0;
        out->command=EL_NET_COMMAND_HOSTS;return 1;
    }
    if(!equal(name,"curl")||argc<2||argc>4)return 0;
    unsigned at=1;
    for(;at<argc-1;at++){
        if(!argv[at])return 0;
        if(equal(argv[at],"-i")&&!out->include_headers)out->include_headers=1;
        else if(equal(argv[at],"--http1.1")&&!out->http11)out->http11=1;
        else return 0;
    }
    const char *url=argv[at];if(!url)return 0;
    const char *scheme="http";for(unsigned i=0;i<4;i++)if(url[i]!=scheme[i])return 0;
    unsigned start=4;enum el_net_command command=EL_NET_COMMAND_HTTP;
    if(url[start]=='s'){start++;command=EL_NET_COMMAND_HTTPS;}
    if(url[start++]!=':'||url[start++]!='/'||url[start++]!='/')return 0;
    const char *host=url+start;unsigned long n=0;
    while(n<255&&host[n]&&host[n]!='/'&&host[n]!='?'&&host[n]!='#')n++;
    if(!hostname(host,n,out->host)||host[n]=='?'||host[n]=='#')return 0;
    const char *path=host[n]?host+n:"/";unsigned long size=0;
    while(path[size]){unsigned char c=(unsigned char)path[size];if(c<=32||c>=127||c=='#'||size>=1024)return 0;size++;}
    out->command=command;out->path=path;return 1;
}
