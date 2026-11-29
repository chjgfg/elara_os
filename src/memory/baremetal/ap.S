// Copied below 1 MiB. All pre-long-mode references are relative to 0x8000.
.section .text.ap,"ax"
.code16
.global ap_begin, ap_end
ap_begin:
cli
cld
xor ax, ax
mov ds, ax
mov es, ax
mov ss, ax
mov sp, 0x7ff0
.set ap_gdt_address, 0x8000 + ap_gdtr - ap_begin
lgdt [ap_gdt_address]
mov eax, cr0
or eax, 1
mov cr0, eax
.byte 0x66, 0xea
.long 0x8000 + ap_protected - ap_begin
.word 8
.code32
ap_protected:
mov ax, 0x10
mov ds, ax
mov es, ax
mov ss, ax
mov eax, cr4
or eax, 0x620
mov cr4, eax
mov eax, dword ptr [0x9ff0]
mov cr3, eax
mov ecx, 0xc0000080
rdmsr
or eax, 0x900
wrmsr
mov eax, cr0
and eax, 0xfffffffb
or eax, 0x80010003
mov cr0, eax
.byte 0xea
.long 0x8000 + ap_long - ap_begin
.word 0x18
.code64
ap_long:
mov rsp, qword ptr [0x9fe8]
mov edi, dword ptr [0x9fe0]
movabs rax, offset ap_high
jmp rax
.balign 8
ap_gdt:
.quad 0, 0x00cf9a000000ffff, 0x00cf92000000ffff, 0x00af9a000000ffff
ap_gdtr:
.word 31
.long 0x8000 + ap_gdt - ap_begin
ap_end:
ap_high:
lea rax, [rip + ap_kernel_gdtr]
lgdt [rax]
push 8
lea rax, [rip + ap_kernel_cs]
push rax
retfq
ap_kernel_cs:
mov ax, 0x10
mov ds, ax
mov es, ax
mov ss, ax
and rsp, -16
call ap_main
ud2
ap_kernel_gdtr:
.word 55
.quad gdt
.global ipi_entry, spurious_entry
ipi_entry:
SAVE
cld
mov rbx, rsp
and rsp, -16
sub rsp, 512
fxsave64 [rsp]
call kernel_ipi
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
spurious_entry:
iretq
