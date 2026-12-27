//
//  trampoline.c
//  Vermillion
//
//  Created by Requis on 21/12/26.
//

#include <mach/boolean.h>
#include <stddef.h>
#include <stdint.h>

#include "platform/i386/trampoline/trampoline_arch.h"
#include "platform/x86_64/x86asm/x86asm.h"
#include "platform/shared/loader/loader.h"
#include "shared/vrmlog.h"

size_t trampoline_i386_jump(void *out, uint64_t from, uint64_t to) {
    struct x86builder b = { .out = (uint8_t *)out, .cap = TRAMPOLINE_I386_ENTRY_JUMP_BYTES, .n = 0, .ok = TRUE };

    x86_jmp32(&b, from, to);

    return b.n;
}

size_t trampoline_i386_displaced(const uint8_t *orig, uint64_t ep_va) {
    return x86_displaceable(orig, TRAMPOLINE_I386_MAX_DISPLACED_BYTES, TRAMPOLINE_I386_ENTRY_JUMP_BYTES, ep_va, FALSE);
}

static void emit_signal(struct x86builder *b, const struct trampoline_target *t, uint32_t signal) {
    x86_store32_esp_imm(b, 4, (uint32_t)t->policy_name_va);
    x86_store32_esp_imm(b, 8, signal);
    x86_store32_esp_imm(b, 12, 0);
    x86_mov32_imm(b, REG_EAX, USER_SYS_MAC_SYSCALL);
    x86_int80(b);
}

size_t trampoline_i386_build(void *out, size_t out_cap, const struct trampoline_target *t) {
    struct x86builder b = { .out = (uint8_t *)out, .cap = out_cap, .n = 0, .ok = TRUE };

    x86_pushad(&b);
    x86_pushf(&b);
    x86_mov32_reg(&b, REG_EBX, REG_ESP);
    x86_and32_imm8(&b, REG_ESP, -16);
    x86_push_imm32(&b, 0);
    x86_push_imm32(&b, 0);
    x86_mov32_reg(&b, REG_EBP, REG_ESP);
    x86_sub32_imm8(&b, REG_ESP, 24);

    emit_signal(&b, t, VRM_SIGNAL_LIFT);

    x86_load32_eax(&b, (uint32_t)t->dlopen_slot_va);
    x86_test32_reg(&b, REG_EAX);

    size_t no_dlopen = x86_jz_near(&b);

    x86_store32_esp_imm(&b, 0, (uint32_t)t->loader_path_va);
    x86_store32_esp_imm(&b, 4, 2);
    x86_call_reg(&b, REG_EAX);
    x86_test32_reg(&b, REG_EAX);

    size_t no_loader = x86_jz_near(&b);

    x86_store32_esp(&b, 0, REG_EAX);
    x86_store32_esp_imm(&b, 4, (uint32_t)t->symname_va);
    x86_load32_eax(&b, (uint32_t)t->dlsym_slot_va);
    x86_call_reg(&b, REG_EAX);
    x86_test32_reg(&b, REG_EAX);

    size_t no_entry = x86_jz_near(&b);

    x86_store32_esp_imm(&b, 0, (uint32_t)t->payload_va);
    x86_call_reg(&b, REG_EAX);

    size_t cleanup = b.n;

    x86_patch_jz_near(&b, no_dlopen, cleanup);
    x86_patch_jz_near(&b, no_loader, cleanup);
    x86_patch_jz_near(&b, no_entry, cleanup);

    emit_signal(&b, t, VRM_SIGNAL_RESTORE);

    x86_mov32_reg(&b, REG_ESP, REG_EBX);
    x86_popf(&b);
    x86_popad(&b);

    if (!x86_relocate(&b, t->orig, t->displaced, t->ep_va, t->stub_va, FALSE)) {
        VRMLOG("displaced instructions do not fit at 0x%llx.", t->stub_va);

        return 0;
    }

    x86_jmp32(&b, t->stub_va, t->ep_va + t->displaced);

    if (!b.ok) {
        VRMLOG("stub buffer too small (%lu bytes).", (unsigned long)out_cap);

        return 0;
    }

    return b.n;
}
