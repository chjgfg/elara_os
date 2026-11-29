.section .text
.global _start
.type _start,@function
_start:
    xor %ebp,%ebp
    mov %rsp,%r12
    mov %rsp,%rdi
    call el_interpret
    test %rax,%rax
    jz 1f
    mov %r12,%rsp
    xor %edx,%edx
    jmp *%rax
1:  mov $90,%edi
    mov $2,%eax
    int $0x80
    ud2
.section .note.GNU-stack,"",@progbits
