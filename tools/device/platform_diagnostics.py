"""Compile the exact Shell diagnostic formatter and count its write boundaries."""
from __future__ import annotations


def run(a, directory):
    source = a.device.snapshot()
    path = a.ROOT/'src/user_runtime/apps/shell_pipeline.c'
    functions = [line for line in path.read_text(encoding='utf-8').splitlines()
                 if line.startswith('static void number(')]
    a.require(len(functions) == 1, 'ambiguous shell diagnostic function')
    original = functions[0]
    old = 'el_write_all(output_handle,line,at);'
    new = 'el_write_all(output_handle,line,at-1);el_write_all(output_handle,line+at-1,1);'
    a.require(original.count(old) == 1, 'ambiguous atomic diagnostic boundary')
    root = directory/'shell-diagnostic'
    root.mkdir(parents=True)
    harness = r'''
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint64_t el_u64;
typedef int64_t el_i64;
static el_u64 output_handle;
static char written[128];
static size_t length, calls;
static el_i64 el_write_all(el_u64 handle,const void *data,el_u64 bytes){
    (void)handle;calls++;if(bytes>sizeof(written)-length)return -1;
    memcpy(written+length,data,(size_t)bytes);length+=(size_t)bytes;return (el_i64)bytes;
}
FUNCTION
int main(void){
    const char *prefixes[]={"error=","foreground=","status=","done=","job=","stopped=","running="};
    const el_i64 values[]={0,2,-2,INT64_MAX,INT64_MIN};
    const char *numbers[]={"0","2","-2","9223372036854775807","-9223372036854775808"};
    for(size_t p=0;p<sizeof(prefixes)/sizeof(prefixes[0]);p++){
        for(size_t v=0;v<sizeof(values)/sizeof(values[0]);v++){
            length=calls=0;memset(written,0,sizeof(written));number(prefixes[p],values[v]);
            char expected[64];snprintf(expected,sizeof(expected),"%s%s\n",prefixes[p],numbers[v]);
            if(length!=strlen(expected)||memcmp(written,expected,length)){puts("SHELL_DIAGNOSTIC_BYTES_CHANGED");return 2;}
            if(calls!=1){puts("SHELL_DIAGNOSTIC_NOT_ATOMIC");return 1;}
        }
    }
    puts("SHELL_DIAGNOSTIC_ATOMIC_OK 35");return 0;
}
'''
    def probe(function, name, expected):
        file, binary = root/(name+'.c'), root/(name+'.exe')
        file.write_text(harness.replace('FUNCTION', function), encoding='utf-8')
        build = a.capture([a.device.base.ZIG,'cc','-target','x86_64-windows-gnu','-O2',
                           '-Wall','-Wextra','-Werror',file,'-o',binary], timeout=180)
        result = a.capture([binary], expected=expected, timeout=30)
        return dict(build=build,result=result,sha256=a.device.digest(binary))
    positive = probe(original,'positive',0)
    a.require('SHELL_DIAGNOSTIC_ATOMIC_OK 35' in positive['result']['stdout'], 'formatter cases missing')
    negative = probe(original.replace(old,new,1),'split-writes',1)
    a.require('SHELL_DIAGNOSTIC_NOT_ATOMIC' in negative['result']['stdout'], 'wrong formatter failure')
    a.require(source == a.device.snapshot(), 'diagnostic control changed production')
    print('DEVICE_SHELL_DIAGNOSTIC_CONTROL_OK 35',flush=True)
    return dict(kind='host-diagnostic',gate='shell-diagnostic-atomic',positive=positive,
                build=negative['build'],result=negative['result'],
                assertion='SHELL_DIAGNOSTIC_NOT_ATOMIC',
                mutation=dict(path='user_runtime/apps/shell_pipeline.c',old=old,new=new,
                              original_sha256=a.device.digest(path)))
