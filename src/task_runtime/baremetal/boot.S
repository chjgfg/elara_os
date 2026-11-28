.section .multiboot,"a"
.balign 4
multiboot_header:
.long 0x1badb002, 0x10003, -(0x1badb002 + 0x10003)
.long multiboot_header, __load_start, __load_end, __bss_end, _start
.section .data
boot_magic: .long 0
boot_information: .long 0
.balign 8
gdt:
.quad 0, 0x00af9a000000ffff, 0x00cf92000000ffff
gdt_end:
gdt_pointer:
.word gdt_end - gdt - 1
.long gdt
.section .bss
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
pd: .skip 4096
.balign 16
boot_stack: .skip 131072
boot_stack_end:
.section .text.boot,"ax"
.code32
.global _start
_start:
cli
cld
mov dword ptr [boot_magic], eax
mov dword ptr [boot_information], ebx
mov esp, offset boot_stack_end
mov eax, offset pdpt
or eax, 3
mov dword ptr [pml4], eax
mov eax, offset pd
or eax, 3
mov dword ptr [pdpt], eax
xor ecx, ecx
1:
mov eax, ecx
shl eax, 21
or eax, 0x83
mov dword ptr [pd + ecx*8], eax
inc ecx
cmp ecx, 512
jne 1b
mov eax, cr4
or eax, 0x20
mov cr4, eax
mov eax, offset pml4
mov cr3, eax
mov ecx, 0xc0000080
rdmsr
or eax, 0x100
wrmsr
mov eax, cr0
or eax, 0x80000001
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
.global timer_entry
timer_entry:
SAVE
xor esi, esi
jmp interrupt_common
.global yield_entry
yield_entry:
SAVE
mov esi, 1
interrupt_common:
cld
mov rdi, rsp
and rsp, -16
call kernel_interrupt
mov rsp, rax
.global restore_context
restore_context:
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
.global fault_entry
fault_entry:
cli
and rsp, -16
call kernel_fault
3: hlt
jmp 3b
.global enter_context
enter_context:
mov rsp, rdi
jmp restore_context
