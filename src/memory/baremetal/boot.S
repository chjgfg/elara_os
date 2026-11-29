.section .multiboot,"a"
.balign 4
multiboot_header:
.long 0x1badb002, 0x10003, -(0x1badb002 + 0x10003)
.long multiboot_header, __load_start, __load_end, __bss_end, _start
.section .data
boot_magic: .long 0
boot_information: .long 0
.balign 8
.global gdt
gdt:
.quad 0, 0x00af9a000000ffff, 0x00cf92000000ffff
.quad 0x00affa000000ffff, 0x00cff2000000ffff, 0, 0
gdt_end:
gdt_pointer:
.word gdt_end - gdt - 1
.long gdt
.section .bss
.balign 4096
.global boot_pml4, boot_pdpt, boot_pd
boot_pml4: .skip 4096
boot_pdpt: .skip 4096
boot_pd: .skip 4096
.balign 16
boot_stack: .skip 8388608
boot_stack_end:
saved_kernel_rsp: .skip 8
.section .text.boot,"ax"
.code32
.global _start
_start:
cli
cld
mov dword ptr [boot_magic], eax
mov dword ptr [boot_information], ebx
mov esp, offset boot_stack_end
mov eax, offset boot_pdpt
or eax, 3
mov dword ptr [boot_pml4], eax
mov eax, offset boot_pd
or eax, 3
mov dword ptr [boot_pdpt], eax
xor ecx, ecx
1:
mov eax, ecx
shl eax, 21
or eax, 0x83
mov dword ptr [boot_pd + ecx*8], eax
inc ecx
cmp ecx, 512
jne 1b
mov eax, cr4
or eax, 0x620
mov cr4, eax
mov eax, offset boot_pml4
mov cr3, eax
mov ecx, 0xc0000080
rdmsr
or eax, 0x900
wrmsr
mov eax, cr0
and eax, 0xfffffffb
or eax, 0x80010001
mov cr0, eax
lgdt [gdt_pointer]
.byte 0xea
.long long_start
.word 8
.code64
long_start:
mov ax, 0x10
mov ds, ax
mov es, ax
mov ss, ax
xor eax, eax
mov fs, ax
mov gs, ax
lea rsp, [rip + boot_stack_end]
and rsp, -16
xor rbp, rbp
mov edi, dword ptr [rip + boot_magic]
mov esi, dword ptr [rip + boot_information]
call kernel_main
2: cli
hlt
jmp 2b

.macro SAVE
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
.endm
.global page_fault_entry
page_fault_entry:
SAVE
cld
mov rdi, rsp
mov rbx, rsp
and rsp, -16
sub rsp, 512
fxsave64 [rsp]
call kernel_page_fault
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
add rsp, 8
iretq
.global fatal_entry
fatal_entry:
cli
and rsp, -16
call kernel_fatal
jmp 2b
.global probe_write, probe_read, probe_exec, probe_recover
probe_write:
mov [rdi], rsi
ret
probe_read:
mov rax, [rdi]
ret
probe_exec:
jmp rdi
probe_recover:
xor eax, eax
ret

// System V arguments: user RIP, stack, operation, target, value.
.global enter_user, user_return
enter_user:
push rbx
push rbp
push r12
push r13
push r14
push r15
mov [rip + saved_kernel_rsp], rsp
mov rax, rdi
mov rdi, rcx
mov rcx, rsi
mov rsi, r8
push 0x23
push rcx
push 2
push 0x1b
push rax
iretq
user_return:
cli
mov rsp, [rip + saved_kernel_rsp]
pop r15
pop r14
pop r13
pop r12
pop rbp
pop rbx
ret
.global user_begin, user_done, user_end
user_begin:
cmp edx, 0
je user_read
cmp edx, 1
je user_write
call rdi
jmp user_done
user_read:
mov rax, [rdi]
jmp user_done
user_write:
mov [rdi], rsi
user_done:
int 0x80
ud2
user_end:
