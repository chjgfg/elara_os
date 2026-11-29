// Uniform frame: 15 GPRs, vector, error, RIP, CS, RFLAGS, RSP, SS.
// Interrupt gates clear IF. The kernel is non-preemptible; only Ring3 rotates.
.global process_timer, process_call, process_pf, process_gp, process_ud, process_de
.global process_db, process_bp, process_mf, process_ac, process_xm
.global process_ts, process_np, process_ss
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
SAVE
cld
mov rdi, rsp
mov rbx, rsp
and rsp, -16
sub rsp, 512
fxsave64 [rsp]
// Supervisor Rust must not inherit user exception masks or pending x87 faults.
fninit
ldmxcsr [rip+kernel_mxcsr]
mov rsi, rsp
call process_interrupt
// rax points to a per-process FxSave+GPR snapshot, not the outgoing stack.
.global process_restore
process_restore:
fxrstor64 [rax]
lea rsp, [rax+512]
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
.global process_enter
process_enter:
mov rax, rdi
jmp process_restore
.section .rodata,"a"
.balign 4
kernel_mxcsr: .long 0x1f80
