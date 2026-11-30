// global_asm blocks share assembler section state; never inherit rodata/bss.
.pushsection .text.device_irq,"ax"
.code64
.global device_irq_entry
device_irq_entry:
cld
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
mov rbx, rsp
and rsp, -16
sub rsp, 512
fxsave64 [rsp]
call device_irq
fxrstor64 [rsp]
mov rsp, rbx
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
iretq

.macro message_entry number
.global device_message_\number
device_message_\number:
cld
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
mov rbx, rsp
and rsp, -16
sub rsp, 512
fxsave64 [rsp]
mov edi, \number
call device_message
fxrstor64 [rsp]
mov rsp, rbx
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
iretq
.endm
message_entry 0
message_entry 1
message_entry 2
message_entry 3
message_entry 4
message_entry 5
message_entry 6
message_entry 7
.popsection
