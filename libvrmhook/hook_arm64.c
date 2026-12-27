//
//  hook_arm64.c
//  Vermillion
//
//  Created by Requis on 26/12/26.
//

#if defined(__arm64__)

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <mach-o/dyld.h>
#include <ptrauth.h>

#include "hook.h"
#include "image.h"
#include "patch.h"
#include "relay.h"
#include "platform/arm64/arm64asm/arm64asm.h"

#define CLOSE_RANGE 0x7FF0000ull
#define FAR_RANGE 0xF7FF0000ull

static bool is_call(uint32_t insn) {
    return (insn & 0xFC000000u) == 0x94000000u;
}

static bool is_jump(uint32_t insn) {
    return (insn & 0xFC000000u) == 0x14000000u;
}

static bool builds_frame(uint32_t insn) {
    bool signs_return = insn == 0xD503237Fu;
    bool stores_pair = (insn & 0xFFC003E0u) == 0xA98003E0u;
    bool lowers_stack = (insn & 0xFF8003FFu) == 0xD10003FFu;

    return signs_return || stores_pair || lowers_stack;
}

bool jumps_inside(const struct function *function, uintptr_t target, size_t size) {
    bool recurses = builds_frame(*(const uint32_t *)target);

    for (uintptr_t va = function->start; va < function->end; va += sizeof(uint32_t)) {
        uint32_t insn = *(const uint32_t *)va;
        uint64_t to = 0;
        bool enters = recurses || is_call(insn) || (!function->exact && is_jump(insn));

        if (branch_target(insn, va, &to) && to >= target && to < target + size && (to != target || !enters)) {

            return true;
        }
    }

    return false;
}

static uint32_t *find_slot(const image_header_t *own, uint64_t target) {
    uint32_t count = _dyld_image_count();
    uint32_t jump[JUMP_MAX_WORDS];

    for (uint32_t i = 0; i < count; i++) {
        const image_header_t *mh = (const image_header_t *)_dyld_get_image_header(i);

        if (mh == NULL || (mh != own && !(mh->flags & MH_DYLIB_IN_CACHE)) || encode_jump(jump, target, (uint64_t)mh) != 1) {
            continue;
        }

        struct image_layout layout;
        uint32_t *slot = (uint32_t *)((uintptr_t)(mh + 1) + mh->sizeofcmds);

        read_layout(mh, &layout);

        for (; (uintptr_t)(slot + JUMP_MAX_WORDS) <= layout.first_section; slot++) {
            if (slot[0] == 0 && slot[1] == 0 && slot[2] == 0 && encode_jump(jump, target, (uint64_t)slot) == 1) {

                return slot;
            }
        }
    }

    return NULL;
}

static size_t encode_near_jump(uint32_t *patch, const image_header_t *own, uint64_t target, uint64_t relay) {
    size_t words = encode_jump(patch, target, relay);

    if (words <= 1) {

        return words;
    }

    uint32_t *slot = find_slot(own, target);
    uint32_t jump[JUMP_MAX_WORDS];
    size_t slot_words = slot ? encode_jump(jump, (uint64_t)slot, relay) : 0;

    if (slot_words != 0 && patch_memory(slot, jump, slot_words * sizeof(*jump), true, false)) {
        words = encode_jump(patch, target, (uint64_t)slot);
    }

    return words;
}

static bool may_write(uint32_t insn, unsigned reg) {
    bool is_memory = (insn & 0x0A000000u) == 0x08000000u;
    bool is_pair = (insn & 0x3A000000u) == 0x28000000u;
    bool is_vector = is_memory && (insn & 0x04000000u) != 0;

    if (branch_target(insn, 0, &(uint64_t){ 0 })) {

        return false;
    }

    if (is_memory && ((insn >> 5) & 0x1Fu) == reg) {

        return true;
    }

    return !is_vector && ((insn & 0x1Fu) == reg || (is_pair && ((insn >> 10) & 0x1Fu) == reg));
}

static unsigned free_register(const uint32_t *insns, size_t count) {
    for (unsigned reg = REG_X16; reg <= REG_X17; reg++) {
        bool is_free = true;

        for (size_t i = 0; i < count; i++) {
            is_free = is_free && !may_write(insns[i], reg);
        }

        if (is_free) {

            return reg;
        }
    }

    return 0;
}

void hook_function(void *target, void *replace, const struct function *function, void **result) {
    const uint32_t *insns = (const uint32_t *)target;
    uint64_t base = (uint64_t)target;

    if (!can_overwrite(function, base, sizeof(*insns))) {

        return;
    }

    struct reach close = reach_around(base, CLOSE_RANGE);
    struct reach far = reach_around(base, FAR_RANGE);
    uint8_t *relay = relay_reserve(&close);

    if (!relay) {
        relay = relay_reserve(&far);
    }

    if (!relay) {

        return;
    }

    uint32_t patch[JUMP_MAX_WORDS];
    uint32_t code[RELAY_BYTES / sizeof(uint32_t)];
    size_t words = encode_near_jump(patch, function->image, base, (uint64_t)relay);
    unsigned scratch = free_register(insns, words);

    if (words == 0 || scratch == 0 || (words > 1 && (!displaceable(insns, words, base) || !can_overwrite(function, base, words * sizeof(*insns))))) {

        return;
    }

    struct builder b = { .out = code, .cap = RELAY_BYTES / sizeof(*code), .ok = TRUE };

    emit_abs_branch(&b, (uint64_t)replace, REG_X16);

    uint8_t *original = relay + b.n * sizeof(*code);

    for (size_t i = 0; i < words; i++) {
        if (!relocate(&b, insns[i], base + i * sizeof(*insns), scratch)) {

            return;
        }
    }

    emit_abs_branch(&b, base + words * sizeof(*insns), scratch);

    size_t bytes = finalize(&b);

    if (bytes != 0 && relay_write(relay, code, bytes)) {
        install_patch(function, target, patch, words * sizeof(*patch), words == 1, ptrauth_sign_unauthenticated((void *)original, ptrauth_key_function_pointer, 0), result);
    }
}

#endif
