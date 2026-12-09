#ifndef ELARA_USER_ABI_H
#define ELARA_USER_ABI_H
/* Freestanding x86-64 Elara ABI v3; v1/v2 numbers and layouts are unchanged. */
typedef unsigned long el_u64;
typedef long el_i64;
static inline el_u64 el_strlen(const char *p);
/* Main + four authorized libraries + the isolated interpreter. */
enum { EL_TLS_MODULES=11 };
enum { EL_READ=1, EL_WRITE=2, EL_CREATE=4, EL_EXCLUSIVE=8,
       EL_TRUNCATE=16, EL_APPEND=32, EL_CLOEXEC=64 };
enum { EL_INTR=4, EL_AGAIN=11, EL_NOMEM=12, EL_FAULT=14, EL_BUSY=16, EL_INVALID=22, EL_STALE=116 };
typedef struct { const void *data; el_u64 size; } el_string;
typedef struct {
    el_string path;
    const el_string *argv; el_u64 argc;
    const el_string *env; el_u64 envc;
    const el_u64 *handles; el_u64 handle_count;
} el_launch;
_Static_assert(sizeof(el_launch)==64,"launch ABI");
static inline el_i64 el_call(el_u64 n, el_u64 a, el_u64 b, el_u64 c) {
    register el_u64 rax __asm__("rax")=n;
    __asm__ volatile("int $0x80" : "+a"(rax) : "D"(a),"S"(b),"d"(c) : "memory","cc");
    return (el_i64)rax;
}
static inline el_i64 el_read(el_u64 h, void *p, el_u64 n) { return el_call(0,h,(el_u64)p,n); }
static inline el_i64 el_write(el_u64 h,const void *p,el_u64 n) { return el_call(1,h,(el_u64)p,n); }
__attribute__((noreturn)) void el_exit(int status);
void el_loader_init(void);
el_i64 el_dlopen(const char *path);
void *el_dlsym(el_u64 handle,const char *name);
el_i64 el_dlclose(el_u64 handle);
int el_runtime_single(void);
void el_runtime_tls_refresh(void);
static inline el_i64 el_wait(el_u64 pid) { return el_call(3,pid,0,0); }
static inline el_u64 el_ticks(void) { return el_call(4,0,0,0); }
static inline el_i64 el_map(el_u64 p,el_u64 pages) {return el_call(5,p,pages,0);}
static inline el_i64 el_unmap(el_u64 p) {return el_call(6,p,0,0);}
static inline el_i64 el_protect(el_u64 p,int writable) {return el_call(7,p,writable,0);}
static inline el_i64 el_close(el_u64 h) {return el_call(8,h,0,0);}
static inline void el_yield(void) {el_call(9,0,0,0);}
static inline el_u64 el_getpid(void) {return el_call(10,0,0,0);}
el_i64 el_open(const char *p,el_u64 n,el_u64 flags);
static inline el_i64 el_seek(el_u64 h,el_i64 offset,el_u64 whence) {return el_call(12,h,offset,whence);}
static inline el_i64 el_length(el_u64 h) {return el_call(13,h,0,0);}
static inline el_i64 el_truncate(el_u64 h,el_u64 n) {return el_call(14,h,n,0);}
static inline el_i64 el_sync(el_u64 h) {return el_call(15,h,0,0);}
static inline el_i64 el_dup(el_u64 h,int cloexec) {return el_call(16,h,cloexec,0);}
el_i64 el_launch_call(el_u64,const el_launch *);
static inline el_i64 el_spawn(const el_launch *r) {return el_launch_call(17,r);}
/* exec validates/loads before retiring siblings, then waits for all old CPUs
 * to detach. Success keeps this kernel thread identity and never returns;
 * -EL_AGAIN leaves all old contexts running and may be retried later. */
static inline el_i64 el_exec(const el_launch *r) {return el_launch_call(18,r);}
el_i64 el_fork(void);
static inline el_i64 el_set_tls(el_u64 address) {return el_call(20,address,0,0);}
static inline el_u64 el_getcpu(void) {return el_call(21,0,0,0);}
static inline el_i64 el_read_wait(el_u64 h,void *p,el_u64 n) {return el_call(22,h,(el_u64)p,n);}
static inline el_i64 el_write_wait(el_u64 h,const void *p,el_u64 n) {return el_call(23,h,(el_u64)p,n);}
static inline el_i64 el_interrupt(el_u64 pid) {return el_call(24,pid,0,0);}
static inline el_i64 el_restart(void) {return el_call(25,0,0,0);}
static inline el_i64 el_sleep_until(el_u64 deadline) {return el_call(26,deadline,0,0);}
/* info: 0=first heap address, 1=current TLS pointer, 2=ABI version. */
static inline el_i64 el_info(el_u64 selector) {return el_call(27,selector,0,0);}
/* Kernel scheduled threads share process capabilities, VM and I/O limits.
 * Supply a mapped writable stack with stack%16==8 and optional readable TLS.
 * Entry receives argument in rdi and must call el_kthread_exit; it cannot return.
 * Keep stack/TLS mappings until join succeeds. Syscall 2 exits the whole group.
 * The older el_thread_* M:1 scheduler is a separate API; do not run its mutable
 * scheduler concurrently from multiple kernel threads. */
typedef struct { el_u64 entry,stack,tls,argument; } el_kthread_start;
_Static_assert(sizeof(el_kthread_start)==32,"kernel thread start ABI");
static inline el_i64 el_kthread_create(const el_kthread_start *r) {return el_call(28,(el_u64)r,sizeof(*r),0);}
__attribute__((noreturn)) static inline void el_kthread_exit(int result) {el_call(29,(el_u64)result,0,0);__builtin_trap();}
/* Join uses the same nonnegative tagged exit status as process wait. */
static inline el_i64 el_kthread_join(el_u64 tid) {return el_call(30,tid,0,0);}
static inline el_u64 el_gettid(void) {return (el_u64)el_call(31,0,0,0);}
static inline el_i64 el_kthread_cancel(el_u64 tid) {return el_call(32,tid,0,0);}
static inline el_i64 el_pipe(el_u64 pair[2]) {return el_call(38,(el_u64)pair,0,0);}
/* Connected UDP4 capability ABI, syscall 49. IPv4 is a big-endian integer.
 * Payloads are atomic datagrams, maximum 1472 bytes. Short receive returns
 * -E2BIG without consuming. blocking=1 is interruptible and restartable.
 * No implicit network permission: the kernel must grant a process policy. */
static inline el_i64 el_udp_open(el_u64 port,el_u64 ipv4,el_u64 peer,el_u64 rights,int cloexec) {
    el_u64 r[8]={1,port,ipv4,peer,rights,(el_u64)cloexec,0,0};return el_call(49,0,(el_u64)r,sizeof(r));
}
static inline el_i64 el_udp_send(el_u64 h,const void *p,el_u64 n,int blocking) {
    el_u64 r[8]={h,(el_u64)p,n,(el_u64)blocking,0,0,0,0};return el_call(49,1,(el_u64)r,sizeof(r));
}
static inline el_i64 el_udp_receive(el_u64 h,void *p,el_u64 n,int blocking) {
    el_u64 r[8]={h,(el_u64)p,n,(el_u64)blocking,0,0,0,0};return el_call(49,2,(el_u64)r,sizeof(r));
}
/* Connected UDP6: explicit independent IPv6 grant, 1452 bytes at MTU1500
 * (1232 at MTU1280). Same send/receive and short-buffer/close semantics.
 * Address is sixteen network-order bytes; request words are little-endian. */
static inline el_i64 el_udp6_open(el_u64 port,const unsigned char ipv6[16],el_u64 peer,el_u64 rights,int cloexec) {
    el_u64 high=0,low=0;
    for (int i=0;i<8;i++) {high=(high<<8)|ipv6[i];low=(low<<8)|ipv6[i+8];}
    el_u64 r[8]={5,port,high,low,rights,(el_u64)cloexec,peer,0};return el_call(49,0,(el_u64)r,sizeof(r));
}
/* Bounded TCP4 byte streams use the same syscall 49 request frame. Connect
 * takes a fixed peer; listen uses a zero IPv4/port tuple. open rights are
 * EL_READ|EL_WRITE, and send/receive may complete partially. */
static inline el_i64 el_tcp_connect(el_u64 local_port,el_u64 ipv4,el_u64 peer_port,el_u64 rights,int cloexec) {
    el_u64 r[8]={2,local_port,ipv4,peer_port,rights,(el_u64)cloexec,0,0};return el_call(49,0,(el_u64)r,sizeof(r));
}
static inline el_i64 el_tcp_listen(el_u64 local_port,el_u64 rights,int cloexec) {
    el_u64 r[8]={3,local_port,0,0,rights,(el_u64)cloexec,0,0};return el_call(49,0,(el_u64)r,sizeof(r));
}
/* TCP6 requires its own explicit grant. Address is sixteen network-order
 * bytes; send/receive/shutdown/quiescence reuse the original stream calls.
 * el_tcp6_listen is one passive stream, without shared-port backlog. */
static inline el_i64 el_tcp6_connect(el_u64 port,const unsigned char ipv6[16],el_u64 peer,el_u64 rights,int cloexec) {
    el_u64 high=0,low=0;
    for (int i=0;i<8;i++) {high=(high<<8)|ipv6[i];low=(low<<8)|ipv6[i+8];}
    el_u64 r[8]={6,port,high,low,rights,(el_u64)cloexec,peer,0};return el_call(49,0,(el_u64)r,sizeof(r));
}
static inline el_i64 el_tcp6_listen(el_u64 port,el_u64 rights,int cloexec) {
    el_u64 r[8]={7,port,0,0,rights,(el_u64)cloexec,0,0};return el_call(49,0,(el_u64)r,sizeof(r));
}
/* Backlog listeners are independent of accepted streams. backlog=1..4.
 * peer may be null; otherwise it receives exactly eight bytes. Closing the
 * listener retains accepted streams. The older el_tcp_listen is one stream. */
typedef struct { unsigned char ipv4[4]; unsigned short port,reserved; } el_socket_address;
_Static_assert(sizeof(el_socket_address)==8,"socket peer ABI");
static inline el_i64 el_tcp_listen_backlog(el_u64 port,el_u64 backlog,el_u64 rights,int cloexec) {
    el_u64 r[8]={4,port,0,0,rights,(el_u64)cloexec,backlog,0};return el_call(49,0,(el_u64)r,sizeof(r));
}
static inline el_i64 el_tcp_accept(el_u64 listener,el_socket_address *peer,el_u64 rights,int cloexec,int blocking) {
    el_u64 r[8]={listener,(el_u64)peer,rights,(el_u64)cloexec,(el_u64)blocking,0,0,0};return el_call(49,4,(el_u64)r,sizeof(r));
}
/* IPv6 uses the same four-buffer pool and independent TCP6 grant. A wrong
 * address-family accept fails before dequeue. peer may be null, or 20 bytes. */
typedef struct { unsigned char ipv6[16]; unsigned short port,reserved; } el_socket_address6;
_Static_assert(sizeof(el_socket_address6)==20,"IPv6 socket peer ABI");
static inline el_i64 el_tcp6_listen_backlog(el_u64 port,el_u64 backlog,el_u64 rights,int cloexec) {
    el_u64 r[8]={8,port,0,0,rights,(el_u64)cloexec,backlog,0};return el_call(49,0,(el_u64)r,sizeof(r));
}
static inline el_i64 el_tcp6_accept(el_u64 listener,el_socket_address6 *peer,el_u64 rights,int cloexec,int blocking) {
    el_u64 r[8]={listener,(el_u64)peer,rights,(el_u64)cloexec,(el_u64)blocking,0,0,0};return el_call(49,6,(el_u64)r,sizeof(r));
}
static inline el_i64 el_tcp_send(el_u64 h,const void *p,el_u64 n,int blocking) {
    el_u64 r[8]={h,(el_u64)p,n,(el_u64)blocking,0,0,0,0};return el_call(49,1,(el_u64)r,sizeof(r));
}
static inline el_i64 el_tcp_receive(el_u64 h,void *p,el_u64 n,int blocking) {
    el_u64 r[8]={h,(el_u64)p,n,(el_u64)blocking,0,0,0,0};return el_call(49,2,(el_u64)r,sizeof(r));
}
enum {EL_TCP_PENDING=0,EL_TCP_FIN_ACKNOWLEDGED=1,EL_TCP_CLOSED_UNCONFIRMED=2};
static inline el_i64 el_tcp_quiescence(el_u64 h) {el_u64 r[8]={h,0,0,0,0,0,0,0};return el_call(49,5,(el_u64)r,64);}
static inline el_i64 el_tcp_shutdown_write(el_u64 h) {
    el_u64 r[8]={h,0,0,0,0,0,0,0};return el_call(49,3,(el_u64)r,sizeof(r));
}
static inline el_i64 el_socketpair(el_u64 pair[2]) {return el_call(39,(el_u64)pair,0,0);}
enum {EL_SIGHUP=1,EL_SIGINT=2,EL_SIGQUIT=3,EL_SIGKILL=9,EL_SIGUSR1=10,EL_SIGPIPE=13,EL_SIGTERM=15,EL_SIGCHLD=17,EL_SIGCONT=18,EL_SIGSTOP=19,EL_SIGTSTP=20,EL_SIGTTIN=21,EL_SIGTTOU=22};
void el_signal_restorer(void);
static inline el_i64 el_sigaction(el_u64 number,void (*handler)(int)) {el_u64 h=(el_u64)handler;return el_call(40,number,h,h>1?(el_u64)el_signal_restorer:0);}
static inline el_i64 el_kill(el_u64 pid,el_u64 sig) {return el_call(41,pid,sig,0);}
static inline el_i64 el_killpg(el_u64 group,el_u64 sig) {return el_call(41,group,sig,1);}
static inline el_i64 el_sigmask(el_u64 how,el_u64 mask) {return el_call(42,how,mask,0);}
static inline el_i64 el_sigpending(void) {return el_call(43,0,0,0);}
static inline el_i64 el_setpgid(el_u64 pid,el_u64 group) {return el_call(45,pid,group,0);}
static inline el_i64 el_tcsetpgrp(el_u64 group) {return el_call(46,group,0,0);}
static inline el_i64 el_waitpid(el_u64 pid,el_u64 flags) {return el_call(47,pid,flags,0);}
typedef struct {el_u64 kind,length,mode;} el_file_info;
typedef struct {el_u64 length,kind;char name[256];} el_directory_item;
typedef struct {el_u64 operation;el_string path,second;void *out;el_u64 capacity,index;} el_namespace_request;
_Static_assert(sizeof(el_namespace_request)==64,"namespace ABI");
static inline el_i64 el_namespace(el_namespace_request *r){return el_call(48,(el_u64)r,sizeof(*r),0);}
static inline el_i64 el_path(const char *p,el_u64 n,char out[256]){el_namespace_request r={8,{p,n},{0,0},out,256,0};return el_namespace(&r);}
static inline el_i64 el_getcwd(char *out,el_u64 size){el_namespace_request r={0,{0,0},{0,0},out,size,0};return el_namespace(&r);}
static inline el_i64 el_chdir(const char *p){el_namespace_request r={1,{p,el_strlen(p)},{0,0},0,0,0};return el_namespace(&r);}
static inline el_i64 el_stat(const char *p,el_file_info *out){el_namespace_request r={2,{p,el_strlen(p)},{0,0},out,sizeof(*out),0};return el_namespace(&r);}
static inline el_i64 el_readdir(const char *p,el_u64 index,el_directory_item *out){el_namespace_request r={3,{p,el_strlen(p)},{0,0},out,sizeof(*out),index};return el_namespace(&r);}
static inline el_i64 el_mkdir(const char *p){el_namespace_request r={4,{p,el_strlen(p)},{0,0},0,0,0};return el_namespace(&r);}
static inline el_i64 el_unlink(const char *p){el_namespace_request r={5,{p,el_strlen(p)},{0,0},0,0,0};return el_namespace(&r);}
static inline el_i64 el_rmdir(const char *p){el_namespace_request r={6,{p,el_strlen(p)},{0,0},0,0,0};return el_namespace(&r);}
static inline el_i64 el_rename(const char *p,const char *q){el_namespace_request r={7,{p,el_strlen(p)},{q,el_strlen(q)},0,0,0};return el_namespace(&r);}
static inline el_u64 el_strlen(const char *p) {el_u64 n=0;while(p[n])n++;return n;}
static inline int el_equal(const char *a,const char *b) {while(*a&&*a==*b){a++;b++;}return *a==*b;}
/* Returns negative errno, or the exact number already written on a partial error. */
el_i64 el_write_all(el_u64,const void *,el_u64);
void *el_memcpy(void *,const void *,el_u64);
void *el_memmove(void *,const void *,el_u64);
void *el_memset(void *,int,el_u64);
int el_memcmp(const void *,const void *,el_u64);
/* Concurrent SDK allocations remain bounded and consume ordinary user VMAs. */
#define EL_SDK_MAX_LIVE_ALLOCATIONS 128U
void *el_malloc(el_u64);
void *el_calloc(el_u64,el_u64);
void *el_realloc(void *,el_u64);
/* Returns -EINVAL on a foreign/interior/already-freed pointer. free(NULL)=0. */
el_i64 el_free(void *);
/* Up to seven cooperative user threads plus the initial thread, same process
 * and kernel budgets; private stack/TLS/FPU state. Blocking syscalls block the
 * process. These are M:1 user threads, not independently scheduled kernel tasks. */
typedef el_u64 el_thread;
el_i64 el_thread_create(el_thread *,el_i64 (*)(void *),void *);
el_i64 el_thread_join(el_thread,el_i64 *);
el_i64 el_thread_cancel(el_thread);
void el_thread_yield(void);
void el_runtime_init(void);
int el_main(el_u64 argc,char **argv,char **envp);
#endif
