#ifndef ELARA_DIAGNOSTICS_ABI_H
#define ELARA_DIAGNOSTICS_ABI_H
#include "../elara.h"
#define EL_DIAG_EVENT_MAGIC "ELDE"
#define EL_DIAG_CRASH_MAGIC "ELCRSH01"
#define EL_DIAG_CRC32C_REFLECTED 0x82f63b78U
#define EL_DIAG_CRASH_CRC32_REFLECTED 0xedb88320U
/* syscall50 ABI v1. Sixteen little-endian words, never cast to Rust memory.
 * version,cpu,buffer-generation,next-sequence/offset,pointer,bytes,flags,
 * kinds,module(65535 all),severity,begin,end,domain,every,session,event-id(0 all).
 * STATS uses word3 as metric index 0..12; SNAPSHOT uses 0 summary,1..N thread.
 * RESTRICT uses word3 as the remaining rights mask; rights can only decrease.
 * HISTORY word3 is disk sequence (0 earliest), output one 256B event; syscall
 * returns its positive disk sequence, next=return+1; ENOENT end, ESTALE gap.
 * HISTORY word3=EL_DIAG_HISTORY_BOUNDS returns 0 and a CRC-protected ELDS0001
 * type11: words2..6=earliest/latest/capacity/floor/clear-generation. Floor is
 * the first retained sequence (not last deleted); empty earliest=latest+1.
 * HISTORY_CLEAR w2=expected-clear-generation,w3=through; requires SYSTEM|CLEAR,
 * returns the new positive generation after one metadata sector+normal flush.
 * Clear is logical, retains concurrent later append records and never resets
 * sequence high-water. Old cursors are ESTALE, and this is not secure erasure.
 * TRACE_START alone accepts TARGET flag8: w2=namespace,w3=gen<<32|slot,w4=pid,
 * w5=tid. It is incompatible with OWN flag2. OWN selects the Shell controller.
 * TRACE_SHOW type5 w15 enabled,w16..20=namespace/slot/generation/pid/tid.
 * STATS metric4 uses request CPU and per-CPU TSC domain; inclusive IRQ time.
 * w26..30=depth/max-depth/nested/missing/flags. Missing may be a lower bound
 * when flags report contention; different CPU clock domains are not merged.
 * STATS metric2/3 use request CPU: syscall all/error-subset, per-CPU TSC
 * domain EL_DIAG_SYSCALL_CLOCK_BASE+cpu; w26..30=cpu/0/0/missing/flags.
 * Exactly one timing-source bit is set. Hardware duration covers synchronous
 * Runtime.syscall after Guard acquisition, excluding pre-Guard queueing and
 * blocked/off-CPU wait. Zero delta is missing, never a fabricated tick.
 * Missing>0 requires a reason bit; MISSING_UNCOUNTED makes missing a lower
 * bound (including zero). Read error before all for monotonic subset checks.
 * STATS metric12 is SyncIoService: synchronous transfer progress after
 * admission, excluding queueing, user copy and blocked/off-CPU wait. Its
 * hardware stamps retain real TSC domain EL_DIAG_SYSCALL_CLOCK_BASE+cpu;
 * the independent ledger is never merged with syscall samples. The tail and
 * timing-source/missing bits match metric2/3. Coarse source uses
 * EL_DIAG_SERVICE_COARSE_CLOCK_BASE+cpu.
 * Original metric6 remains asynchronous completion in coarse Runtime ticks.
 * SNAPSHOT summary w2/w15=begin/end,w16 consistency,w17 missing; thread
 * w21/w20=begin/end,w22 consistency,w23 missing. Consistency bits1/2 mean
 * serialized Runtime row/cross-row non-atomic. Summary missing bits1/2/4 mean
 * external-device total unavailable/redacted/scheduler row stale. Thread bits
 * 4/8 mean execution/blocking budget unavailable, so zero is not a measurement.
 * Bounds select metadata only; concurrent writers can invalidate a cursor.
 * PROFILE_REPORT ELDS type6 words9..15: PMU supported, architectural version,
 * fixed-counter count, reason, BSP startup probe instructions, counter width,
 * logical CPU. Timer samples are separate events; a startup count is not cycles.
 * PMU reason: 0 available; 1 architectural absent; 2 unvalidated vendor/HVP;
 * 3 version<2; 4 no fixed0; 5 invalid width; 16 busy; 17 invalid state;
 * 18 no progress; 19 register restore mismatch. With supported=0, the three
 * measurement fields are unavailable zeroes, never a measured zero count. */
/* STATUS selector2 is OWN-only self accounting from the original IoShaper
 * Client, not Runtime-global totals. ELDS type12 w2..4 is the process I/O
 * owner's namespace/slot/generation (the same p.task used by admission),
 * w5 caller PID,w6 current caller TID,w7 authorized,w8 completed; w9..30=0.
 * For a sibling thread this budget-owner key differs from its execution key.
 * The request accepts no target identity or filters; use el_diag_init. */
enum {EL_DIAG_STATUS_SELF_IO=2,EL_DIAG_FRAME_SELF_IO=12};
enum {EL_DIAG_METRIC_SYNC_IO_SERVICE=12};
enum {EL_DIAG_SERVICE_HARDWARE_CLOCK_BASE=0x200,EL_DIAG_SERVICE_COARSE_CLOCK_BASE=0x400};
enum {EL_DIAG_TIMING_COARSE_RUNTIME_TICKS=65536,EL_DIAG_TIMING_HARDWARE_TSC=131072};
enum {EL_DIAG_SYSCALL_CLOCK_BASE=0x200,EL_DIAG_SYSCALL_BUSY=1,
      EL_DIAG_SYSCALL_CLOCK_UNAVAILABLE=2,EL_DIAG_SYSCALL_CLOCK_DOMAIN=4,
      EL_DIAG_SYSCALL_CLOCK_REVERSED=8,EL_DIAG_SYSCALL_EXHAUSTED=16,
      EL_DIAG_SYSCALL_MISSING_UNCOUNTED=32,EL_DIAG_SYSCALL_ZERO_DELTA=64,
      EL_DIAG_SYSCALL_FLAGS_ALL=127,
      EL_DIAG_SYSCALL_TIMING_COARSE_RUNTIME_TICKS=65536,
      EL_DIAG_SYSCALL_TIMING_HARDWARE_TSC=131072};
#define EL_DIAG_HISTORY_BOUNDS (~(el_u64)0)
enum {EL_DIAG_SYSCALL=50,EL_DIAG_VERSION=1,EL_DIAG_EVENT_VERSION=1,
      EL_DIAG_CRASH_VERSION=1,EL_DIAG_EVENT_BYTES=256,EL_DIAG_REQUEST_BYTES=128,
      EL_DIAG_WORDS=16,
      EL_DIAG_CRASH_BYTES=4096,EL_DIAG_EVENT_CRC_OFFSET=252,
      EL_DIAG_EVENT_CHECKSUM_BYTES=252,EL_DIAG_CRASH_CRC_OFFSET=4092,
      EL_DIAG_CRASH_CHECKSUM_BYTES=4092,EL_DIAG_STALE=116};
enum {EL_DIAG_EVENT_OFF_VERSION=4,EL_DIAG_EVENT_OFF_LENGTH=6,
      EL_DIAG_EVENT_OFF_KIND=8,EL_DIAG_EVENT_OFF_ID=12,
      EL_DIAG_EVENT_OFF_MODULE=16,EL_DIAG_EVENT_OFF_CPU=18,
      EL_DIAG_EVENT_OFF_FLAGS=20,EL_DIAG_EVENT_OFF_BOOT=24,
      EL_DIAG_EVENT_OFF_SESSION=32,EL_DIAG_EVENT_OFF_SEQUENCE=40,
      EL_DIAG_EVENT_OFF_GENERATION=48,EL_DIAG_EVENT_OFF_CLOCK_DOMAIN=56,
      EL_DIAG_EVENT_OFF_CLOCK_TICKS=64,EL_DIAG_EVENT_OFF_NAMESPACE=72,
      EL_DIAG_EVENT_OFF_SLOT=80,EL_DIAG_EVENT_OFF_TASK_GENERATION=84,
      EL_DIAG_EVENT_OFF_PID=88,EL_DIAG_EVENT_OFF_TID=96,
      EL_DIAG_EVENT_OFF_CLOCK_FLAGS=104,EL_DIAG_EVENT_OFF_TEXT_LENGTH=106,
      EL_DIAG_EVENT_OFF_VALUES=112,EL_DIAG_EVENT_OFF_TEXT=144,
      EL_DIAG_EVENT_OFF_BUILD=208};
enum {EL_DIAG_STATUS=0,EL_DIAG_LOG=1,EL_DIAG_EVENTS=2,EL_DIAG_STATS=3,
      EL_DIAG_SNAPSHOT=4,EL_DIAG_TRACE_START=5,EL_DIAG_TRACE_STOP=6,
      EL_DIAG_TRACE_SHOW=7,EL_DIAG_TRACE_EXPORT=8,EL_DIAG_PROFILE_START=9,
      EL_DIAG_PROFILE_STOP=10,EL_DIAG_PROFILE_REPORT=11,EL_DIAG_CRASH_LIST=12,
      EL_DIAG_CRASH_READ=13,EL_DIAG_CRASH_CLEAR=14,EL_DIAG_CLEAR=15,
      EL_DIAG_FREEZE=16,EL_DIAG_FOLLOW=17,EL_DIAG_RESTRICT=18,EL_DIAG_HISTORY=19,
      EL_DIAG_HISTORY_CLEAR=20};
enum {EL_DIAG_FLAG_CPU=1,EL_DIAG_FLAG_OWN=2,EL_DIAG_FLAG_TIME=4,
      EL_DIAG_FLAG_TARGET=8};
enum {EL_DIAG_KIND_BOOT=1,EL_DIAG_KIND_TASK=2,EL_DIAG_KIND_SCHEDULE=3,
      EL_DIAG_KIND_SYSCALL=4,EL_DIAG_KIND_EXCEPTION=5,EL_DIAG_KIND_MEMORY=6,
      EL_DIAG_KIND_DEVICE=7,EL_DIAG_KIND_IRQ=8,EL_DIAG_KIND_IPC=9,
      EL_DIAG_KIND_FILE=10,EL_DIAG_KIND_AUTHORIZATION=11,EL_DIAG_KIND_USER_LOG=12,
      EL_DIAG_KIND_SAMPLE=13,EL_DIAG_KIND_HEALTH=14,EL_DIAG_KIND_NETWORK=15,
      EL_DIAG_KIND_CRASH=16};
enum {EL_DIAG_SEVERITY_TRACE=0,EL_DIAG_SEVERITY_DEBUG=1,EL_DIAG_SEVERITY_INFO=2,
      EL_DIAG_SEVERITY_WARNING=3,EL_DIAG_SEVERITY_ERROR=4,EL_DIAG_SEVERITY_FATAL=5};
enum {EL_DIAG_RIGHT_LOG=1,EL_DIAG_RIGHT_OWN=2,EL_DIAG_RIGHT_SYSTEM=4,
      EL_DIAG_RIGHT_TRACE=8,EL_DIAG_RIGHT_CLEAR=16,EL_DIAG_RIGHT_RAW=32,
      EL_DIAG_RIGHT_PROFILE=64};
typedef struct {el_u64 words[EL_DIAG_WORDS];} el_diag_request;
_Static_assert(sizeof(el_diag_request)==EL_DIAG_REQUEST_BYTES,"diagnostic ABI");
static inline void el_diag_init(el_diag_request *r,void *out,el_u64 bytes){
    for(int i=0;i<EL_DIAG_WORDS;i++)r->words[i]=0;
    r->words[0]=EL_DIAG_VERSION;r->words[4]=(el_u64)out;r->words[5]=bytes;
    r->words[8]=65535;r->words[11]=~(el_u64)0;r->words[13]=1;
}
static inline el_i64 el_diag(el_u64 op,el_diag_request *r){return el_call(EL_DIAG_SYSCALL,op,(el_u64)r,sizeof(*r));}
static inline el_i64 el_diag_self_io(el_diag_request *r){r->words[3]=EL_DIAG_STATUS_SELF_IO;return el_diag(EL_DIAG_STATUS,r);}
/* TRACE_START only: complete live TaskKey/Pid/Tid, controller stays the Shell. */
static inline el_i64 el_diag_trace_start_task(const el_diag_request *request,el_u64 ns,unsigned slot,unsigned generation,el_u64 pid,el_u64 tid){
    el_diag_request r=*request;
    if(r.words[6]&EL_DIAG_FLAG_OWN)return -22;
    r.words[2]=ns;r.words[3]=((el_u64)generation<<32)|slot;
    r.words[4]=pid;r.words[5]=tid;r.words[6]|=EL_DIAG_FLAG_TARGET;
    return el_diag(EL_DIAG_TRACE_START,&r);
}
/* Logical deletion through this exact disk-sequence snapshot. No cursor retry. */
static inline el_i64 el_diag_history_clear(el_u64 generation,el_u64 through){
    el_diag_request r;el_diag_init(&r,0,0);r.words[2]=generation;r.words[3]=through;
    return el_diag(EL_DIAG_HISTORY_CLEAR,&r);
}
static inline el_u64 el_diag_u64(const unsigned char *p){el_u64 n=0;for(int i=7;i>=0;i--)n=(n<<8)|p[i];return n;}
static inline unsigned el_diag_u16(const unsigned char *p){return p[0]|((unsigned)p[1]<<8);}
static inline unsigned el_diag_u32(const unsigned char *p){return (unsigned)p[0]|((unsigned)p[1]<<8)|((unsigned)p[2]<<16)|((unsigned)p[3]<<24);}
static inline unsigned el_diag_crc(const unsigned char *p,el_u64 n){unsigned c=~0U;for(el_u64 i=0;i<n;i++){c^=p[i];for(int j=0;j<8;j++)c=(c>>1)^(EL_DIAG_CRC32C_REFLECTED*(c&1));}return ~c;}
static inline int el_diag_valid(const unsigned char p[EL_DIAG_EVENT_BYTES]){return el_diag_u32(p+EL_DIAG_EVENT_CRC_OFFSET)==el_diag_crc(p,EL_DIAG_EVENT_CHECKSUM_BYTES);}
#endif
