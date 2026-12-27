//
//  message_stub.S
//  Vermillion
//
//  Created by Requis on 24/12/26.
//

.text

#if defined(__arm64__)

#if __has_feature(ptrauth_calls)
#define SIGN_RETURN pacibsp
#define CHECK_RETURN autibsp
#define JUMP_TO_METHOD braaz x16
#else
#define SIGN_RETURN
#define CHECK_RETURN
#define JUMP_TO_METHOD br x16
#endif

.private_extern _vrm_call_inherited
.p2align 2
_vrm_call_inherited:
    SIGN_RETURN
    stp x29, x30, [sp, #-224]!
    mov x29, sp
    stp x0, x1, [sp, #16]
    stp x2, x3, [sp, #32]
    stp x4, x5, [sp, #48]
    stp x6, x7, [sp, #64]
    str x8, [sp, #80]
    stp q0, q1, [sp, #96]
    stp q2, q3, [sp, #128]
    stp q4, q5, [sp, #160]
    stp q6, q7, [sp, #192]
    mov x0, x17
    bl _vrm_find_inherited
    mov x16, x0
    ldp q6, q7, [sp, #192]
    ldp q4, q5, [sp, #160]
    ldp q2, q3, [sp, #128]
    ldp q0, q1, [sp, #96]
    ldr x8, [sp, #80]
    ldp x6, x7, [sp, #64]
    ldp x4, x5, [sp, #48]
    ldp x2, x3, [sp, #32]
    ldp x0, x1, [sp, #16]
    ldp x29, x30, [sp], #224
    CHECK_RETURN
    JUMP_TO_METHOD

#elif defined(__x86_64__)

.private_extern _vrm_call_inherited
.p2align 4
_vrm_call_inherited:
    pushq %rbp
    movq %rsp, %rbp
    subq $192, %rsp
    movaps %xmm0, (%rsp)
    movaps %xmm1, 16(%rsp)
    movaps %xmm2, 32(%rsp)
    movaps %xmm3, 48(%rsp)
    movaps %xmm4, 64(%rsp)
    movaps %xmm5, 80(%rsp)
    movaps %xmm6, 96(%rsp)
    movaps %xmm7, 112(%rsp)
    movq %rdi, 128(%rsp)
    movq %rsi, 136(%rsp)
    movq %rdx, 144(%rsp)
    movq %rcx, 152(%rsp)
    movq %r8, 160(%rsp)
    movq %r9, 168(%rsp)
    movq %rax, 176(%rsp)
    movq %r11, %rdi
    callq _vrm_find_inherited
    movq %rax, %r11
    movaps (%rsp), %xmm0
    movaps 16(%rsp), %xmm1
    movaps 32(%rsp), %xmm2
    movaps 48(%rsp), %xmm3
    movaps 64(%rsp), %xmm4
    movaps 80(%rsp), %xmm5
    movaps 96(%rsp), %xmm6
    movaps 112(%rsp), %xmm7
    movq 128(%rsp), %rdi
    movq 136(%rsp), %rsi
    movq 144(%rsp), %rdx
    movq 152(%rsp), %rcx
    movq 160(%rsp), %r8
    movq 168(%rsp), %r9
    movq 176(%rsp), %rax
    leave
    jmpq *%r11

#else

.private_extern _vrm_call_inherited
.p2align 4
_vrm_call_inherited:
    subl $92, %esp
    movl %eax, (%esp)
    movaps %xmm0, 16(%esp)
    movaps %xmm1, 32(%esp)
    movaps %xmm2, 48(%esp)
    movaps %xmm3, 64(%esp)
    calll _vrm_find_inherited
    movaps 16(%esp), %xmm0
    movaps 32(%esp), %xmm1
    movaps 48(%esp), %xmm2
    movaps 64(%esp), %xmm3
    addl $92, %esp
    jmpl *%eax

#endif
