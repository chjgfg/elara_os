// Firmware S3 waking vector. Reserved low page; BSP-only entry.
.section .text.s3,"ax"
.code16
.global s3_begin, s3_end
s3_begin:
cli
cld
xor ax, ax
mov ds, ax
mov es, ax
mov ss, ax
.set s3_gdt_address, 0x7000 + s3_gdtr - s3_begin
lgdt [s3_gdt_address]
mov eax, cr0
or eax, 1
mov cr0, eax
.byte 0x66, 0xea
.long 0x7000 + s3_protected - s3_begin
.word 8
.code32
s3_protected:
mov ax, 0x10
mov ds, ax
mov es, ax
mov ss, ax
mov eax, dword ptr [s3_cr4]
mov cr4, eax
mov eax, dword ptr [s3_cr3]
mov cr3, eax
mov ecx, 0xc0000080
mov eax, dword ptr [s3_efer]
mov edx, dword ptr [s3_efer+4]
wrmsr
mov eax, dword ptr [s3_cr0]
mov cr0, eax
.byte 0xea
.long 0x7000 + s3_long - s3_begin
.word 0x18
.code64
s3_long:
movabs rax, offset s3_resume_high
jmp rax
.balign 8
s3_gdt:
.quad 0, 0x00cf9a000000ffff, 0x00cf92000000ffff, 0x00af9a000000ffff
s3_gdtr:
.word 31
.long 0x7000 + s3_gdt - s3_begin
s3_end:
.code64
.global s3_enter
s3_enter:
pushfq
cli
push rbx
push rbp
push r12
push r13
push r14
push r15
mov [rip+s3_rsp], rsp
sgdt [rip+s3_saved_gdt]
sidt [rip+s3_saved_idt]
fxsave64 [rip+s3_fpu]
mov rax, cr0
mov [rip+s3_cr0], rax
mov rax, cr3
mov [rip+s3_cr3], rax
mov rax, cr4
mov [rip+s3_cr4], rax
mov ecx, 0xc0000080
rdmsr
mov [rip+s3_efer], eax
mov [rip+s3_efer+4], edx
mov edx, edi
mov eax, esi
out dx, ax
1: hlt
jmp 1b
s3_resume_high:
lgdt [rip+s3_saved_gdt]
mov rsp, [rip+s3_rsp]
push 8
lea rax, [rip+s3_kernel_cs]
push rax
retfq
s3_kernel_cs:
mov ax, 0x10
mov ds, ax
mov es, ax
mov ss, ax
xor eax, eax
mov fs, ax
mov gs, ax
lidt [rip+s3_saved_idt]
fxrstor64 [rip+s3_fpu]
pop r15
pop r14
pop r13
pop r12
pop rbp
pop rbx
popfq
ret
.section .bss
.balign 16
s3_fpu: .skip 512
s3_rsp: .skip 8
s3_cr0: .skip 8
s3_cr3: .skip 8
s3_cr4: .skip 8
s3_efer: .skip 8
s3_saved_gdt: .skip 10
s3_saved_idt: .skip 10
