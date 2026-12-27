//
//  trampoline.c
//  Vermillion
//
//  Created by Requis on 13/12/26.
//

#include <mach/boolean.h>
#include <stddef.h>
#include <stdint.h>

#include "platform/arm64/trampoline/trampoline_arch.h"
#include "platform/arm64/arm64asm/arm64asm.h"
#include "platform/shared/loader/loader.h"
#include "shared/vrmlog.h"

size_t trampoline_arm64_jump(void *out, uint64_t from, uint64_t to) {
    return encode_jump((uint32_t *)out, from, to) * sizeof(uint32_t);
}

size_t trampoline_arm64_displaced(const uint8_t *orig, uint64_t ep_va) {
    size_t count = TRAMPOLINE_ARM64_ENTRY_JUMP_BYTES / sizeof(uint32_t);

    return displaceable((const uint32_t *)orig, count, ep_va) ? TRAMPOLINE_ARM64_ENTRY_JUMP_BYTES : 0;
}

static void emit_signal(struct builder *b, const struct trampoline_target *t, unsigned signal) {
    emit_pool_load(b, 0, t->policy_name_va);
    emit(b, movz(1, signal));
    emit(b, movz(2, 0));
    emit(b, movz(REG_X16, USER_SYS_MAC_SYSCALL));
    emit(b, svc(0x80));
}

static size_t emit_branch_if_zero(struct builder *b, unsigned rt) {
    size_t at = b->n;

    emit(b, cbz(rt, 0));

    return at;
}

static void set_branch_target(struct builder *b, size_t at, size_t target) {
    if (b->ok) {
        b->out[at] |= (uint32_t)((target - at) & 0x7FFFFu) << 5;
    }
}

static void emit_load(struct builder *b, unsigned rt, uint64_t va) {
    emit_pool_load(b, rt, va);
    emit(b, ldr_x_reg(rt, rt));
}

size_t trampoline_arm64_build(void *out, size_t out_cap, const struct trampoline_target *t) {
    const uint32_t *orig = (const uint32_t *)t->orig;
    size_t count = t->displaced / sizeof(uint32_t);

    struct builder b = { .out = (uint32_t *)out, .cap = out_cap / 4, .ok = TRUE };

    emit(&b, sub_sp(160));

    for (unsigned i = 0; i < 8; i++) {
        emit(&b, stp_sp(2 * i, 2 * i + 1, 16 * i));
    }

    emit(&b, stp_sp(REG_X16, REG_X17, 128));
    emit(&b, stp_sp(REG_X29, REG_X30, 144));

    emit_signal(&b, t, VRM_SIGNAL_LIFT);

    emit_load(&b, REG_X16, t->dlopen_slot_va);

    size_t no_dlopen = emit_branch_if_zero(&b, REG_X16);

    emit_pool_load(&b, 0, t->loader_path_va);
    emit(&b, movz(1, 2));
    emit(&b, blr(REG_X16));

    size_t no_loader = emit_branch_if_zero(&b, 0);

    emit_pool_load(&b, 1, t->symname_va);
    emit_load(&b, REG_X16, t->dlsym_slot_va);
    emit(&b, blr(REG_X16));

    size_t no_entry = emit_branch_if_zero(&b, 0);

    emit(&b, mov_reg(REG_X16, 0));
    emit(&b, xpaci(REG_X16));
    emit_pool_load(&b, 0, t->payload_va);
    emit(&b, blr(REG_X16));

    size_t cleanup = b.n;

    set_branch_target(&b, no_dlopen, cleanup);
    set_branch_target(&b, no_loader, cleanup);
    set_branch_target(&b, no_entry, cleanup);

    emit_signal(&b, t, VRM_SIGNAL_RESTORE);

    for (unsigned i = 0; i < 8; i++) {
        emit(&b, ldp_sp(2 * i, 2 * i + 1, 16 * i));
    }

    emit(&b, ldp_sp(REG_X16, REG_X17, 128));
    emit(&b, ldp_sp(REG_X29, REG_X30, 144));
    emit(&b, add_sp(160));

    for (size_t i = 0; i < count; i++) {
        if (!relocate(&b, orig[i], t->ep_va + i * 4, REG_X16)) {
            VRMLOG("displaced insn[%lu]=0x%08x is unrelocatable; refusing.", (unsigned long)i, orig[i]);

            return 0;
        }
    }

    emit_abs_branch(&b, t->ep_va + t->displaced, REG_X16);

    size_t bytes = finalize(&b);

    if (bytes == 0) {
        VRMLOG("buffer too small (%lu words).", (unsigned long)(out_cap / 4));
    }

    return bytes;
}
