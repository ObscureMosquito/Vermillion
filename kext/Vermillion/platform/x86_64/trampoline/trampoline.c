//
//  trampoline.c
//  Vermillion
//
//  Created by Requis on 19/12/26.
//

#include <mach/boolean.h>
#include <stddef.h>
#include <stdint.h>

#include "platform/x86_64/trampoline/trampoline_arch.h"
#include "platform/x86_64/x86asm/x86asm.h"
#include "platform/shared/loader/loader.h"
#include "shared/vrmlog.h"

#define UNIX_SYSCALL_CLASS 0x2000000u

size_t trampoline_x86_64_jump(void *out, uint64_t from, uint64_t to) {
    size_t len = x86_encode_jump((uint8_t *)out, from, to);

    if (len != 0) {

        return len;
    }

    struct x86builder b = { .out = (uint8_t *)out, .cap = TRAMPOLINE_X86_64_MAX_JUMP_BYTES, .n = 0, .ok = TRUE };

    x86_jmp_abs(&b, to);

    return b.n;
}

size_t trampoline_x86_64_displaced(const uint8_t *orig, uint64_t ep_va) {
    return x86_displaceable(orig, TRAMPOLINE_X86_64_MAX_DISPLACED_BYTES, TRAMPOLINE_X86_64_ENTRY_JUMP_BYTES, ep_va, TRUE);
}

static void emit_signal(struct x86builder *b, const struct trampoline_target *t, uint32_t signal) {
    x86_movabs(b, REG_RDI, t->policy_name_va);
    x86_mov32_imm(b, REG_ESI, signal);
    x86_mov32_imm(b, REG_EDX, 0);
    x86_mov32_imm(b, REG_EAX, UNIX_SYSCALL_CLASS | USER_SYS_MAC_SYSCALL);
    x86_syscall(b);
}

size_t trampoline_x86_64_build(void *out, size_t out_cap, const struct trampoline_target *t) {
    struct x86builder b = { .out = (uint8_t *)out, .cap = out_cap, .n = 0, .ok = TRUE };

    x86_push(&b, REG_RAX);
    x86_push(&b, REG_RCX);
    x86_push(&b, REG_RDX);
    x86_push(&b, REG_RBX);
    x86_push(&b, REG_RSP);
    x86_push(&b, REG_RBP);
    x86_push(&b, REG_RSI);
    x86_push(&b, REG_RDI);
    x86_push(&b, REG_R8);
    x86_push(&b, REG_R9);
    x86_push(&b, REG_R10);
    x86_push(&b, REG_R11);
    x86_push(&b, REG_R12);
    x86_push(&b, REG_R13);
    x86_push(&b, REG_R14);
    x86_push(&b, REG_R15);
    x86_pushf(&b);
    x86_mov_reg(&b, REG_RBX, REG_RSP);
    x86_and_imm8(&b, REG_RSP, -16);
    x86_movabs(&b, REG_RAX, 0);
    x86_push(&b, REG_RAX);
    x86_push(&b, REG_RAX);
    x86_mov_reg(&b, REG_RBP, REG_RSP);

    emit_signal(&b, t, VRM_SIGNAL_LIFT);

    x86_load_rax(&b, t->dlopen_slot_va);
    x86_test_reg(&b, REG_RAX);

    size_t no_dlopen = x86_jz_near(&b);

    x86_movabs(&b, REG_RDI, t->loader_path_va);
    x86_movabs(&b, REG_RSI, 2);
    x86_call_reg(&b, REG_RAX);
    x86_test_reg(&b, REG_RAX);

    size_t no_loader = x86_jz_near(&b);

    x86_mov_reg(&b, REG_RDI, REG_RAX);
    x86_movabs(&b, REG_RSI, t->symname_va);
    x86_load_rax(&b, t->dlsym_slot_va);
    x86_call_reg(&b, REG_RAX);
    x86_test_reg(&b, REG_RAX);

    size_t no_entry = x86_jz_near(&b);

    x86_mov_reg(&b, REG_R11, REG_RAX);
    x86_movabs(&b, REG_RDI, t->payload_va);
    x86_call_reg(&b, REG_R11);

    size_t cleanup = b.n;

    x86_patch_jz_near(&b, no_dlopen, cleanup);
    x86_patch_jz_near(&b, no_loader, cleanup);
    x86_patch_jz_near(&b, no_entry, cleanup);

    emit_signal(&b, t, VRM_SIGNAL_RESTORE);

    x86_mov_reg(&b, REG_RSP, REG_RBX);
    x86_popf(&b);
    x86_pop(&b, REG_R15);
    x86_pop(&b, REG_R14);
    x86_pop(&b, REG_R13);
    x86_pop(&b, REG_R12);
    x86_pop(&b, REG_R11);
    x86_pop(&b, REG_R10);
    x86_pop(&b, REG_R9);
    x86_pop(&b, REG_R8);
    x86_pop(&b, REG_RDI);
    x86_pop(&b, REG_RSI);
    x86_pop(&b, REG_RBP);
    x86_pop(&b, REG_RSP);
    x86_pop(&b, REG_RBX);
    x86_pop(&b, REG_RDX);
    x86_pop(&b, REG_RCX);
    x86_pop(&b, REG_RAX);

    if (!x86_relocate(&b, t->orig, t->displaced, t->ep_va, t->stub_va, TRUE)) {
        VRMLOG("displaced instructions do not fit at 0x%llx.", t->stub_va);

        return 0;
    }

    x86_jmp_abs(&b, t->ep_va + t->displaced);

    if (!b.ok) {
        VRMLOG("stub buffer too small (%lu bytes).", (unsigned long)out_cap);

        return 0;
    }

    return b.n;
}
