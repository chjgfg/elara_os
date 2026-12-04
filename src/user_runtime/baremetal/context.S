// Uniform frame: 15 GPRs, vector, error, RIP, CS, RFLAGS, RSP, SS.
// Interrupt gates clear IF. The kernel is non-preemptible; only Ring3 rotates.
.pushsection .text.process_context,"ax"
.code64
.global process_timer, process_call, process_pf, process_gp, process_ud, process_de
.global process_db, process_bp, process_mf, process_ac, process_xm
.global process_ts, process_np, process_ss
.global process_reschedule
.global process_shootdown
.global process_crash_stop
process_crash_stop:
push 0
push 242
jmp process_trap
.global process_device_35
process_device_35:
push 0
push 35
jmp process_trap
.global process_device_36
process_device_36:
push 0
push 36
jmp process_trap
.global process_device_37
process_device_37:
push 0
push 37
jmp process_trap
.global process_device_38
process_device_38:
push 0
push 38
jmp process_trap
.global process_device_39
process_device_39:
push 0
push 39
jmp process_trap
.global process_device_40
process_device_40:
push 0
push 40
jmp process_trap
.global process_device_41
process_device_41:
push 0
push 41
jmp process_trap
.global process_device_42
process_device_42:
push 0
push 42
jmp process_trap
.global process_device_43
process_device_43:
push 0
push 43
jmp process_trap
.global process_device_44
process_device_44:
push 0
push 44
jmp process_trap
.global process_device_45
process_device_45:
push 0
push 45
jmp process_trap
.global process_device_46
process_device_46:
push 0
push 46
jmp process_trap
.global process_device_47
process_device_47:
push 0
push 47
jmp process_trap
.global process_device_96
process_device_96:
push 0
push 96
jmp process_trap
.global process_device_97
process_device_97:
push 0
push 97
jmp process_trap
.global process_device_98
process_device_98:
push 0
push 98
jmp process_trap
.global process_device_99
process_device_99:
push 0
push 99
jmp process_trap
.global process_device_100
process_device_100:
push 0
push 100
jmp process_trap
.global process_device_101
process_device_101:
push 0
push 101
jmp process_trap
.global process_device_102
process_device_102:
push 0
push 102
jmp process_trap
.global process_device_103
process_device_103:
push 0
push 103
jmp process_trap
process_shootdown:
push 0
push 241
jmp process_trap
process_reschedule:
push 0
push 240
jmp process_trap
process_ts:
push 10
jmp process_trap
process_np:
push 11
jmp process_trap
process_ss:
push 12
jmp process_trap
process_db:
push 0
push 1
jmp process_trap
process_bp:
push 0
push 3
jmp process_trap
process_mf:
push 0
push 16
jmp process_trap
process_ac:
push 17
jmp process_trap
process_xm:
push 0
push 19
jmp process_trap
process_timer:
push 0
push 32
jmp process_trap
process_call:
push 0
push 128
jmp process_trap
process_pf:
push 14
jmp process_trap
process_gp:
push 13
jmp process_trap
process_ud:
push 0
push 6
jmp process_trap
process_de:
push 0
push 0
process_trap:
// Keep this entry self-contained: global_asm module emission order can change.
push rax
push rcx
push rdx
push rbx
push rbp
push rsi
push rdi
push r8
push r9
push r10
push r11
push r12
push r13
push r14
push r15
cld
mov rdi, rsp
mov rbx, rsp
and rsp, -64
sub rsp, 832
mov rdi, rsp
mov ecx, 104
xor eax, eax
rep stosq
cmp byte ptr [rip+XSAVE_ENABLED], 0
je process_fx_save
mov eax, 7
xor edx, edx
xsave64 [rsp]
jmp process_saved
process_fx_save:
fxsave64 [rsp]
process_saved:
// Supervisor Rust must not inherit user exception masks or pending x87 faults.
fninit
ldmxcsr [rip+kernel_mxcsr]
cmp byte ptr [rip+XSAVE_ENABLED], 0
je process_no_avx_clear
vzeroall
process_no_avx_clear:
mov rdi, rbx
mov rsi, rsp
// FS belongs to the user context. Kernel Rust always runs with FS.base=0.
mov ecx, 0xc0000100
rdmsr
shl rdx, 32
or rax, rdx
mov r12, rax
xor eax, eax
xor edx, edx
wrmsr
mov rdx, r12
call process_interrupt
test rax, rax
jz process_kernel_return
cmp rax, 1
je process_idle
// rax points to a per-process FxSave+GPR snapshot, not the outgoing stack.
.global process_restore
process_restore:
mov rbx, rax
mov rax, [rbx+1008]
mov rdx, rax
shr rdx, 32
mov ecx, 0xc0000100
wrmsr
cmp byte ptr [rip+XSAVE_ENABLED], 0
je process_fx_restore
mov eax, 7
xor edx, edx
xrstor64 [rbx]
jmp process_restored
process_fx_restore:
fxrstor64 [rbx]
process_restored:
lea rsp, [rbx+832]
process_pop:
pop r15
pop r14
pop r13
pop r12
pop r11
pop r10
pop r9
pop r8
pop rdi
pop rsi
pop rbp
pop rbx
pop rdx
pop rcx
pop rax
add rsp, 16
iretq
process_kernel_return:
mov rax, r12
mov rdx, rax
shr rdx, 32
mov ecx, 0xc0000100
wrmsr
cmp byte ptr [rip+XSAVE_ENABLED], 0
je process_kernel_fx_restore
mov eax, 7
xor edx, edx
xrstor64 [rsp]
jmp process_kernel_restored
process_kernel_fx_restore:
fxrstor64 [rsp]
process_kernel_restored:
mov rsp, rbx
jmp process_pop
process_idle:
call process_idle_stack
mov rsp, rax
call process_idle_loop
ud2
.global process_enter
process_enter:
mov rax, rdi
jmp process_restore
.pushsection .rodata.process_context,"a"
.balign 4
kernel_mxcsr: .long 0x1f80
.popsection
.popsection
