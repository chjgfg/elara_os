#ifndef ELARA_USER_ABI_H
#define ELARA_USER_ABI_H
/* Freestanding x86-64 Elara ABI v3; v1/v2 numbers and layouts are unchanged. */
typedef unsigned long el_u64;
typedef long el_i64;
/* Main + four authorized libraries + the isolated interpreter. */
enum { EL_TLS_MODULES=6 };
enum { EL_READ=1, EL_WRITE=2, EL_CREATE=4, EL_EXCLUSIVE=8,
       EL_TRUNCATE=16, EL_APPEND=32, EL_CLOEXEC=64 };
enum { EL_INTR=4, EL_AGAIN=11, EL_NOMEM=12, EL_FAULT=14, EL_BUSY=16, EL_INVALID=22 };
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
__attribute__((noreturn)) static inline void el_exit(int status) { el_call(2,(el_u64)status,0,0);__builtin_trap(); }
static inline el_i64 el_wait(el_u64 pid) { return el_call(3,pid,0,0); }
static inline el_u64 el_ticks(void) { return el_call(4,0,0,0); }
static inline el_i64 el_map(el_u64 p,el_u64 pages) {return el_call(5,p,pages,0);}
static inline el_i64 el_unmap(el_u64 p) {return el_call(6,p,0,0);}
static inline el_i64 el_protect(el_u64 p,int writable) {return el_call(7,p,writable,0);}
static inline el_i64 el_close(el_u64 h) {return el_call(8,h,0,0);}
static inline void el_yield(void) {el_call(9,0,0,0);}
static inline el_u64 el_getpid(void) {return el_call(10,0,0,0);}
static inline el_i64 el_open(const char *p,el_u64 n,el_u64 flags) {return el_call(11,(el_u64)p,n,flags);}
static inline el_i64 el_seek(el_u64 h,el_i64 offset,el_u64 whence) {return el_call(12,h,offset,whence);}
static inline el_i64 el_length(el_u64 h) {return el_call(13,h,0,0);}
static inline el_i64 el_truncate(el_u64 h,el_u64 n) {return el_call(14,h,n,0);}
static inline el_i64 el_sync(el_u64 h) {return el_call(15,h,0,0);}
static inline el_i64 el_dup(el_u64 h,int cloexec) {return el_call(16,h,cloexec,0);}
static inline el_i64 el_spawn(const el_launch *r) {return el_call(17,(el_u64)r,sizeof(*r),0);}
/* exec validates/loads before retiring siblings, then waits for all old CPUs
 * to detach. Success keeps this kernel thread identity and never returns;
 * -EL_AGAIN leaves all old contexts running and may be retried later. */
static inline el_i64 el_exec(const el_launch *r) {return el_call(18,(el_u64)r,sizeof(*r),0);}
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
static inline el_u64 el_strlen(const char *p) {el_u64 n=0;while(p[n])n++;return n;}
static inline int el_equal(const char *a,const char *b) {while(*a&&*a==*b){a++;b++;}return *a==*b;}
/* Returns negative errno, or the exact number already written on a partial error. */
el_i64 el_write_all(el_u64,const void *,el_u64);
void *el_memcpy(void *,const void *,el_u64);
void *el_memmove(void *,const void *,el_u64);
void *el_memset(void *,int,el_u64);
int el_memcmp(const void *,const void *,el_u64);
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
