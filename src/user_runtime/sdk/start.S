.section .text
.global _start
.type _start,@function
_start:
    xor %ebp,%ebp
    mov (%rsp),%rdi
    lea 8(%rsp),%rsi
    lea 16(%rsp,%rdi,8),%rdx
    mov %rdi,%r12
    mov %rsi,%r13
    mov %rdx,%r14
    and $-16,%rsp
    call el_runtime_init
    call el_loader_init
    mov %r12,%rdi
    mov %r13,%rsi
    mov %r14,%rdx
    call el_main
    mov %eax,%edi
    call el_exit
    ud2
.section .note.GNU-stack,"",@progbits
