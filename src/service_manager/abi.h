#ifndef ELARA_SERVICE_ABI
#define ELARA_SERVICE_ABI
#include "../user_runtime/sdk/elara.h"
enum { SM_DORMANT, SM_QUEUED, SM_STARTING, SM_READY, SM_COMPLETED, SM_STOPPING, SM_BACKOFF, SM_STOPPED, SM_FAILED };
typedef struct {el_u64 phase,generation,pid,task,restarts,deadline,exit,forced,desired,timers,owner,owner_task,failure,cause,task_generation,runtime;} sm_status;
static inline el_i64 sm_call(el_u64 op,el_u64 value,el_u64 length){return el_call(63,op,value,length);}
static inline el_i64 sm_query(el_u64 index,sm_status *out){out->phase=index;return sm_call(4,(el_u64)out,sizeof(*out));}
static inline el_i64 sm_index(const char *name){return sm_call(12,(el_u64)name,el_strlen(name));}
#endif
