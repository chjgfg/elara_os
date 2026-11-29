// Test-only BIOS handoff. E820 is obtained from firmware, never synthesized.
// The kernel is read through EDD, moved above 1 MiB with INT 15h/AH=87h, then
// entered using its unchanged Multiboot header. It does not inject exceptions.
.intel_syntax noprefix
.section .text
.code16
.global _start
_start:
    cli
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x7c00
    sti
    mov [drive], dl
    mov si, offset stage_dap
    mov ah, 0x42
    int 0x13
    jc boot_error
    jmp stage2
boot_error:
    mov al, 'E'
    out 0xe9, al
    cli
1:  hlt
    jmp 1b
.balign 4
stage_dap:
    .byte 16, 0
    .word 7, 0x7e00, 0
    .quad 1
drive: .byte 0
.org 510
    .word 0xaa55
stage2:
    // Multiboot info at 0x5000, E820 entries (size + 20 bytes) at 0x6000.
    xor ax, ax
    mov es, ax
    mov di, 0x5000
    mov cx, 58
    rep stosw
    mov dword ptr [0x5000], 64
    mov dword ptr [0x5030], 0x6000
    mov di, 0x6004
    xor ebx, ebx
e820:
    mov eax, 0xe820
    mov edx, 0x534d4150
    mov ecx, 20
    int 0x15
    jc boot_error
    cmp eax, 0x534d4150
    jne boot_error
    cmp ecx, 20
    jb boot_error
    mov dword ptr [di-4], 20
    add di, 24
    cmp di, 0x6c04
    jae boot_error
    test ebx, ebx
    jne e820
    sub di, 0x6004
    movzx eax, di
    mov dword ptr [0x502c], eax
read_chunk:
    mov ax, word ptr [remaining]
    cmp ax, 64
    jbe chunk_size
    mov ax, 64
chunk_size:
    mov word ptr [kernel_dap+2], ax
    mov si, offset kernel_dap
    mov dl, [drive]
    mov ah, 0x42
    int 0x13
    jc boot_error
    mov cx, word ptr [kernel_dap+2]
    shl cx, 8
    mov si, offset move_table
    mov ax, 0x8700
    int 0x15
    jc boot_error
    test ah, ah
    jne boot_error
    movzx eax, word ptr [kernel_dap+2]
    sub dword ptr [remaining], eax
    jz enter_kernel
    add dword ptr [kernel_dap+8], eax
    shl eax, 9
    add word ptr [move_table+26], ax
    adc byte ptr [move_table+28], 0
    jmp read_chunk
enter_kernel:
    cli
    in al, 0x92
    or al, 2
    out 0x92, al
    lgdt [gdtr]
    mov eax, cr0
    or eax, 1
    mov cr0, eax
    .byte 0x66, 0xea
    .long protected
    .word 8
.code32
protected:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov esp, 0x90000
    cld
    mov edi, LOAD_END
    mov ecx, (BSS_END-LOAD_END+3)/4
    xor eax, eax
    rep stosd
    mov eax, 0x2badb002
    mov ebx, 0x5000
    mov edx, KERNEL_ENTRY
    jmp edx
.balign 8
gdt:
    .quad 0, 0x00cf9a000000ffff, 0x00cf92000000ffff
gdtr:
    .word 23
    .long gdt
.balign 4
remaining: .long KERNEL_SECTORS
kernel_dap:
    .byte 16, 0
    .word 64, 0, 0x1000
    .quad 8192
move_table:
    .quad 0, 0
    .word 0xffff, 0
    .byte 1, 0x93, 0, 0
    .word 0xffff, 0
    .byte 0x10, 0x93, 0, 0
    .quad 0, 0
.org 4096
