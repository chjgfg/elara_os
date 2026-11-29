.section .text
.global el_signal_restorer
.type el_signal_restorer,@function
el_signal_restorer:
    mov $44,%eax
    xor %edi,%edi
    xor %esi,%esi
    xor %edx,%edx
    int $0x80
    ud2
.global el_thread_switch
.type el_thread_switch,@function
el_thread_switch:
    mov %rsp,0(%rdi)
    mov %rbx,8(%rdi)
    mov %rbp,16(%rdi)
    mov %r12,24(%rdi)
    mov %r13,32(%rdi)
    mov %r14,40(%rdi)
    mov %r15,48(%rdi)
    call el_thread_save_fp
    cmpq $0,el_thread_xsave(%rip)
    je .Lrestore_sse
    mov $7,%eax
    xor %edx,%edx
    xrstor64 64(%rsi)
    jmp .Lrestored
.Lrestore_sse:
    fxrstor64 64(%rsi)
.Lrestored:
    mov 0(%rsi),%rsp
    mov 8(%rsi),%rbx
    mov 16(%rsi),%rbp
    mov 24(%rsi),%r12
    mov 32(%rsi),%r13
    mov 40(%rsi),%r14
    mov 48(%rsi),%r15
    ret
.size el_thread_switch,.-el_thread_switch
.global el_thread_save_fp
.type el_thread_save_fp,@function
el_thread_save_fp:
    cmpq $0,el_thread_xsave(%rip)
    je .Lsave_sse
    mov $7,%eax
    xor %edx,%edx
    xsave64 64(%rdi)
    ret
.Lsave_sse:
    fxsave64 64(%rdi)
    ret
.size el_thread_save_fp,.-el_thread_save_fp
.section .note.GNU-stack,"",@progbits
