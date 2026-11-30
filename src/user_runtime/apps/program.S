.section .text,"ax"
.global _start
_start:
// r12 mode; r13 output capability; r14 child pid; r15 input capability.
// Every process verifies its own initial stack and private BSS.
test rsp, 15
jnz failed
cmp qword ptr [rsp], 2
jne failed
mov rax, [rsp+8]
cmp dword ptr [rax], 0x676f7270
jne failed
mov rax, [rsp+32]
cmp word ptr [rax], 0x3d4b
jne failed
cmp qword ptr [rip+private_word], 0
jne failed
mov [rip+private_word], r12
// Distinct XMM and x87 state must survive asynchronous timer and syscall traps.
movq xmm15, r12
mov eax, 1
cpuid
and ecx, 0x18000000
cmp ecx, 0x18000000
jne no_avx_seed
movq xmm14, r12
vinsertf128 ymm15, ymm15, xmm14, 1
no_avx_seed:
fninit
fld1
lea rdi, [rip+tls_word]
mov [rdi], r12
mov eax, 20
int 0x80
test rax, rax
jnz failed
mov rax, [rsp+16]
cmp dword ptr [rax], 0x6c696863
je disk_child
cmp dword ptr [rax], 0x63657865
je disk_exec
cmp r12, 17
je disk_shell
cmp r12, 31
je async_device
cmp r12, 21
jae pressure
cmp r12, 3
je bad_write
cmp r12, 4
je bad_exec
cmp r12, 5
je bad_kernel
cmp r12, 6
je bad_opcode
cmp r12, 7
je bad_stack
cmp r12, 8
je bad_io
cmp r12, 10
je bad_debug
cmp r12, 11
je bad_breakpoint
cmp r12, 12
je bad_divide
cmp r12, 13
je bad_sse
cmp r12, 14
je bad_x87
cmp r12, 15
je bad_alignment
cmp r12, 16
je bad_noncanonical_stack
cmp r12, 0
je syscalls
cmp r12, 1
je parent_wait
// Child performs a CPU loop with no cooperative yield. Clock polls don't rotate.
mov eax, 4
int 0x80
lea rbx, [rax+6]
spin:
mov ecx, 100000
inner:
pause
loop inner
mov eax, 4
int 0x80
cmp rax, rbx
jb spin
movq rax, xmm15
cmp rax, r12
jne failed
cmp [rip+private_word], r12
jne failed
mov eax, 1
cpuid
and ecx, 0x18000000
cmp ecx, 0x18000000
jne no_avx_check
vextractf128 xmm14, ymm15, 1
vmovq rax, xmm14
cmp rax, r12
jne failed
no_avx_check:
mov rax, fs:[0]
cmp rax, r12
jne failed
fistp qword ptr [rip+fp_word]
cmp qword ptr [rip+fp_word], 1
jne failed
mov edi, 7
jmp exit
parent_wait:
mov eax, 3
mov rdi, r14
int 0x80
cmp rax, 7
jne failed
movq rax, xmm15
cmp rax, r12
jne failed
mov edi, 17
jmp exit
syscalls:
// Write rodata, then reject handles and buffers before external side effects.
mov eax, 1
mov rdi, r13
lea rsi, [rip+message]
mov edx, 8
int 0x80
cmp rax, 8
jne failed
mov eax, 1
mov edi, -1
int 0x80
cmp rax, -9
jne failed
mov eax, 1
mov rdi, r13
mov esi, 0x100000
int 0x80
cmp rax, -14
jne failed
mov eax, 0
mov rdi, r15
lea rsi, [rip+message]
int 0x80
cmp rax, -13
jne failed
mov eax, 5
mov edi, 0x40600000
mov esi, 2
xor edx, edx
int 0x80
cmp rax, 0x40600000
jne failed
mov ebp, eax
cmp qword ptr [rbp], 0
jne failed
mov eax, 0
mov rdi, r15
mov esi, ebp
mov edx, 5
int 0x80
cmp rax, 5
jne failed
cmp dword ptr [rbp], 0x75706e69
jne failed
mov eax, 7
mov edi, ebp
xor esi, esi
int 0x80
test rax, rax
jnz failed
mov eax, 0
mov rdi, r15
mov esi, ebp
mov edx, 5
int 0x80
cmp rax, -13
jne failed
mov eax, 6
mov edi, ebp
int 0x80
test rax, rax
jnz failed
mov eax, 1
mov rdi, r13
mov esi, ebp
mov edx, 5
int 0x80
cmp rax, -14
jne failed
mov eax, 999
int 0x80
cmp rax, -38
jne failed
mov edi, 41
jmp exit
bad_write:
lea rax, [rip+message]
mov byte ptr [rax], 0
jmp failed
bad_exec:
lea rax, [rip+nx_code]
call rax
jmp failed
bad_kernel:
mov eax, 0x100000
mov rax, [rax]
jmp failed
bad_opcode:
ud2
jmp failed
bad_stack:
mov eax, 0x407fbfff
mov byte ptr [rax], 1
jmp failed
bad_io:
out 0x80, al
jmp failed
bad_debug:
pushfq
or qword ptr [rsp], 0x100
popfq
nop
jmp failed
bad_breakpoint:
int3
jmp failed
bad_divide:
xor edx, edx
mov eax, 1
xor ecx, ecx
div rcx
jmp failed
bad_sse:
ldmxcsr [rip+mxcsr_unmask]
movss xmm0, [rip+one]
xorps xmm1, xmm1
.global sse_fault_instruction
sse_fault_instruction:
divss xmm0, xmm1
jmp backend_gap
bad_x87:
fldcw [rip+x87_unmask]
fld1
fldz
fdivp st(1), st(0)
fwait
jmp failed
bad_alignment:
pushfq
or qword ptr [rsp], 0x40000
popfq
lea rax, [rip+private_word]
.global alignment_fault_instruction
alignment_fault_instruction:
mov rax, [rax+1]
jmp backend_gap
bad_noncanonical_stack:
movabs rsp, 0x800000001000
push rax
jmp failed
backend_gap:
// Capability probe, explicitly excluded from the passed fault-delivery gates.
mov edi, 90
jmp exit
pressure:
mov eax, 5
mov edi, 0x40600000
mov esi, 256
int 0x80
test rax, rax
js failed
mov eax, 5
mov edi, 0x40700000
mov esi, 250
int 0x80
test rax, rax
js failed
mov ebx, 0x40600000
movabs rbp, 0x6a09e667f3bcc909
xor rbp, r13
xor r14, r14
pressure_fill:
mov rax, rbp
shl rax, 13
xor rbp, rax
mov rax, rbp
shr rax, 7
xor rbp, rax
mov rax, rbp
shl rax, 17
xor rbp, rax
mov [rbx], rbp
xor r14, rbp
add rbx, 8
cmp rbx, 0x407fa000
jb pressure_fill
mov ebx, 0x40600000
xor rbp, rbp
pressure_check:
xor rbp, [rbx]
add rbx, 8
cmp rbx, 0x407fa000
jb pressure_check
cmp rbp, r14
jne failed
mov eax, 1
mov rdi, r13
lea rsi, [rip+one]
mov edx, 1
int 0x80
cmp rax, 1
jne failed
mov eax, 26
mov rdi, -1
xor esi, esi
xor edx, edx
int 0x80
jmp failed
disk_child:
mov edi, 37
jmp exit
disk_exec:
mov edi, 39
jmp exit
disk_shell:
// This launch/read/spawn/wait/exec sequence runs in Ring3 against an ATA archive.
mov eax, 11
lea rdi, [rip+disk_input_path]
mov esi, 11
mov edx, 1
int 0x80
test rax, rax
js failed
mov rbx, rax
mov eax, 13
mov rdi, rbx
int 0x80
cmp rax, 12
jne failed
mov eax, 0
mov rdi, rbx
lea rsi, [rip+disk_buffer]
mov edx, 5
int 0x80
cmp rax, 5
jne failed
cmp dword ptr [rip+disk_buffer], 0x6b736964
jne failed
cmp byte ptr [rip+disk_buffer+4], 45
jne failed
mov eax, 16
mov rdi, rbx
xor esi, esi
xor edx, edx
int 0x80
test rax, rax
js failed
mov r14, rax
mov eax, 0
mov rdi, r14
lea rsi, [rip+disk_buffer]
mov edx, 7
int 0x80
cmp rax, 7
jne failed
cmp dword ptr [rip+disk_buffer], 0x75706e69
jne failed
mov eax, 8
mov rdi, rbx
int 0x80
test rax, rax
jnz failed
mov eax, 0
mov rdi, rbx
lea rsi, [rip+disk_buffer]
mov edx, 1
int 0x80
cmp rax, -9
jne failed
mov eax, 8
mov rdi, r14
int 0x80
test rax, rax
jnz failed
disk_spawn_retry:
// Fork must clone the post-int80 machine context and COW private data.
mov eax, 19
int 0x80
test rax, rax
js failed
jz disk_fork_child
mov rdi, rax
mov eax, 3
int 0x80
cmp rax, 35
jne failed
cmp qword ptr [rip+private_word], 17
jne failed
disk_spawn_only_retry:
mov eax, 17
lea rdi, [rip+disk_spawn_request]
mov esi, 64
xor edx, edx
int 0x80
cmp rax, -11
je disk_spawn_only_retry
test rax, rax
js failed
mov rdi, rax
mov eax, 3
int 0x80
cmp rax, 37
jne failed
disk_exec_retry:
mov eax, 18
lea rdi, [rip+disk_exec_request]
mov esi, 64
xor edx, edx
int 0x80
cmp rax, -11
je disk_exec_retry
jmp failed
disk_fork_child:
mov qword ptr [rip+private_word], 0x1234
mov edi, 35
jmp exit
async_device:
mov rdi, r15
lea rsi, [rip+disk_buffer]
mov edx, 256
mov eax, 22
int 0x80
cmp rax, 256
jne failed
cmp dword ptr [rip+disk_buffer], 0x52414c45
jne failed
cmp byte ptr [rip+disk_buffer+252], 73
jne failed
movq rax, xmm15
cmp rax, r12
jne failed
mov rax, fs:[0]
cmp rax, r12
jne failed
mov edi, 77
jmp exit
failed:
mov edi, 99
exit:
mov eax, 2
int 0x80
ud2
.section .rodata,"a"
message: .ascii "USER_OK\n"
.balign 4
one: .long 0x3f800000
mxcsr_unmask: .long 0x1d80
x87_unmask: .word 0x37b
disk_input_path: .ascii "/home/input"
disk_program_path: .ascii "/bin/prog"
disk_argv0: .ascii "prog"
disk_child_arg: .ascii "child"
disk_exec_arg: .ascii "exec"
disk_env_string: .ascii "K=V"
.balign 8
disk_child_argv: .quad disk_argv0, 4, disk_child_arg, 5
disk_exec_argv: .quad disk_argv0, 4, disk_exec_arg, 4
disk_env: .quad disk_env_string, 3
disk_spawn_request: .quad disk_program_path, 9, disk_child_argv, 2, disk_env, 1, 0, 0
disk_exec_request: .quad disk_program_path, 9, disk_exec_argv, 2, disk_env, 1, 0, 0
.section .data,"aw"
nx_code: .byte 0xc3
.section .bss,"aw",@nobits
.balign 8
private_word: .skip 8
fp_word: .skip 8
disk_buffer: .skip 256
tls_word: .skip 8
