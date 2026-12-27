//
//  hook_x86.c
//  Vermillion
//
//  Created by Requis on 26/12/26.
//

#if defined(__x86_64__) || defined(__i386__)

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "hook_x86.h"
#include "hook.h"
#include "image.h"
#include "patch.h"
#include "relay.h"
#include "translated.h"
#include "platform/x86_64/x86asm/x86asm.h"

#define LONG_MODE (sizeof(void *) == 8)
#define SHORT_JUMP_RANGE 128
#define X86_NEAR_RANGE 0x7FFF0000ull
#define MAX_STOLEN (X86_JUMP_LEN - 1 + X86_MAX_INSN_LEN)
#define NOP 0x90

static bool is_short_jump(uint8_t opcode) {
    return opcode == 0xEB || (opcode >= 0x70 && opcode <= 0x7F) || (opcode >= 0xE0 && opcode <= 0xE3);
}

static bool builds_frame(const uint8_t *code) {
    return (code[0] & 0xF8) == 0x50 || (code[0] == 0x41 && (code[1] & 0xF8) == 0x50);
}

static bool lands_inside(const struct function *function, uint8_t opcode, uint64_t to, uintptr_t target, size_t size) {
    bool leaves = !function->exact && (opcode == 0xE9 || opcode == 0xEB);
    bool enters = to == target && (leaves || builds_frame((const uint8_t *)target));

    return to >= target && to < target + size && !enters;
}

static bool short_jumps_inside(const struct function *function, uintptr_t target, size_t size) {
    uintptr_t limit = target + size + SHORT_JUMP_RANGE;
    uintptr_t va = function->start;
    bool decoded = true;

    while (va < function->end && va < limit) {
        uint8_t code[2 * X86_MAX_INSN_LEN] = { 0 };
        size_t avail = function->end - va;
        uint64_t to = 0;

        memcpy(code, (const void *)va, avail < X86_MAX_INSN_LEN ? avail : X86_MAX_INSN_LEN);

        size_t len = decoded ? x86_decode(code, va, LONG_MODE, &to) : 1;

        if (!decoded && is_short_jump(code[0])) {
            to = va + 2 + (uintptr_t)(intptr_t)(int8_t)code[1];
        }

        if (lands_inside(function, code[0], to, target, size)) {

            return true;
        }

        decoded = decoded && len != 0;
        va += len;
    }

    return false;
}

static bool long_jumps_inside(const struct function *function, uintptr_t target, size_t size) {
    for (uintptr_t va = function->start; va + X86_JUMP_LEN <= function->end; va++) {
        const uint8_t *code = (const uint8_t *)va;
        bool is_conditional = va > function->start && code[-1] == 0x0F && (code[0] & 0xF0) == 0x80;
        int32_t distance = 0;

        if (code[0] != 0xE9 && !is_conditional) {
            continue;
        }

        memcpy(&distance, code + 1, sizeof(distance));

        if (lands_inside(function, code[0], va + X86_JUMP_LEN + (uintptr_t)(intptr_t)distance, target, size)) {

            return true;
        }
    }

    return false;
}

bool jumps_inside(const struct function *function, uintptr_t target, size_t size) {
    return short_jumps_inside(function, target, size) || long_jumps_inside(function, target, size);
}

static void emit_jump(struct x86builder *b, const uint8_t *place, uint64_t to) {
    if (LONG_MODE) {
        x86_jmp_abs(b, to);
    } else {
        x86_jmp32(b, (uint64_t)(uintptr_t)place, to);
    }
}

struct reach reach_of(const uint8_t *code, size_t size, uint64_t from) {
    struct reach reach = reach_around(from, X86_NEAR_RANGE);
    size_t len = 0;

    reach.near = (uint64_t)(uintptr_t)code;

    for (size_t at = 0; at < size; at += len) {
        uint64_t va = (uint64_t)(uintptr_t)code + at;
        uint64_t to = 0;

        len = x86_decode_ref(code + at, va, &to);

        if (len == 0) {
            break;
        }

        if (to != 0) {
            reach_also(&reach, to, X86_NEAR_RANGE);
        }
    }

    return reach;
}

static uint8_t *reserve_near(const uint8_t *code, size_t size, uint64_t from) {
    if (!LONG_MODE) {

        return relay_reserve(NULL);
    }

    struct reach reach = reach_of(code, size, from);

    return relay_reserve(&reach);
}

void hook_function(void *target, void *replace, const struct function *function, void **result) {
    if (LONG_MODE && is_translated() && hook_translated(target, replace, function, result)) {

        return;
    }

    const uint8_t *code = (const uint8_t *)target;
    uint64_t base = (uint64_t)(uintptr_t)target;
    vm_prot_t prot = VM_PROT_NONE;
    size_t avail = protection_span(target, MAX_STOLEN, &prot);
    size_t first = x86_displaceable(code, avail, 1, base, LONG_MODE);
    size_t stolen = x86_displaceable(code, avail, X86_JUMP_LEN, base, LONG_MODE);
    size_t covered = stolen > X86_JUMP_LEN ? stolen : X86_JUMP_LEN;

    if (stolen == 0 || !can_overwrite(function, (uintptr_t)target, covered)) {

        return;
    }

    uint8_t *relay = reserve_near(code, stolen, base);

    if (!relay) {

        return;
    }

    uint8_t bytes[RELAY_BYTES];
    uint8_t jump[MAX_STOLEN];
    struct x86builder b = { .out = bytes, .cap = sizeof(bytes), .n = 0, .ok = TRUE };
    struct x86builder patch = { .out = jump, .cap = sizeof(jump), .n = 0, .ok = TRUE };

    emit_jump(&b, relay, (uint64_t)(uintptr_t)replace);

    uint8_t *original = relay + b.n;

    if (!x86_relocate(&b, code, stolen, base, (uint64_t)(uintptr_t)relay, LONG_MODE)) {

        return;
    }

    emit_jump(&b, relay, base + stolen);
    memset(jump, NOP, sizeof(jump));
    x86_jmp32(&patch, base, (uint64_t)(uintptr_t)relay);

    if (b.ok && relay_write(relay, bytes, b.n)) {
        install_patch(function, target, jump, covered, first >= X86_JUMP_LEN, original, result);
    }
}

#endif
