.section .text
.global _start
.type _start,@function
_start:
    xor %ebp,%ebp
    mov (%rsp),%rdi
    lea 8(%rsp),%rsi
    lea 16(%rsp,%rdi,8),%rdx
    and $-16,%rsp
    call el_main
    mov %eax,%edi
    mov $2,%eax
    int $0x80
    ud2
.section .note.GNU-stack,"",@progbits
