//
//  arm64asm.c
//  Vermillion
//
//  Created by Requis on 17/12/26.
//

#include <mach/boolean.h>
#include <stddef.h>
#include <stdint.h>

#include "platform/arm64/arm64asm/arm64asm.h"

#define INSN_NOP 0xD503201Fu
#define BRANCH_VENEER_WORDS 3
#define CALL_BIT 0x00200000u
#define JUMP_NEAR_RANGE (128LL << 20)
#define JUMP_PAGE_RANGE (1LL << 20)

uint32_t stp_sp(unsigned rt, unsigned rt2, unsigned off) {
    return 0xA9000000u | (((off / 8u) & 0x7Fu) << 15) | (rt2 << 10) | (SP << 5) | rt;
}

uint32_t ldp_sp(unsigned rt, unsigned rt2, unsigned off) {
    return 0xA9400000u | (((off / 8u) & 0x7Fu) << 15) | (rt2 << 10) | (SP << 5) | rt;
}

uint32_t sub_sp(unsigned imm) {
    return 0xD1000000u | ((imm & 0xFFFu) << 10) | (SP << 5) | SP;
}

uint32_t add_sp(unsigned imm) {
    return 0x91000000u | ((imm & 0xFFFu) << 10) | (SP << 5) | SP;
}

uint32_t movz(unsigned rt, unsigned imm16) {
    return 0xD2800000u | ((imm16 & 0xFFFFu) << 5) | rt;
}

static uint32_t ldr_literal(unsigned rt) {
    return 0x58000000u | rt;
}

uint32_t ldr_x_reg(unsigned rt, unsigned rn) {
    return 0xF9400000u | (rn << 5) | rt;
}

static uint32_t ldr_vector_reg(unsigned opc, unsigned rt, unsigned rn) {
    static const uint32_t load[] = { 0xBD400000u, 0xFD400000u, 0x3DC00000u };

    return load[opc] | (rn << 5) | rt;
}

static uint32_t ldr_w_reg(unsigned rt, unsigned rn) {
    return 0xB9400000u | (rn << 5) | rt;
}

static uint32_t ldrsw_reg(unsigned rt, unsigned rn) {
    return 0xB9800000u | (rn << 5) | rt;
}

static uint32_t br(unsigned rn) {
    return 0xD61F0000u | (rn << 5);
}

uint32_t blr(unsigned rn) {
    return 0xD63F0000u | (rn << 5);
}

uint32_t xpaci(unsigned rd) {
    return 0xDAC143E0u | rd;
}

uint32_t svc(unsigned imm16) {
    return 0xD4000001u | (imm16 << 5);
}

static uint32_t adr_enc(unsigned rd, int32_t imm) {
    return 0x10000000u | (((uint32_t)imm & 0x3u) << 29) | ((((uint32_t)imm >> 2) & 0x7FFFFu) << 5) | rd;
}

uint32_t cbz(unsigned rt, int32_t imm19) {
    return 0xB4000000u | (((uint32_t)imm19 & 0x7FFFFu) << 5) | (rt & 0x1Fu);
}

uint32_t mov_reg(unsigned rd, unsigned rm) {
    return 0xAA0003E0u | ((rm & 0x1Fu) << 16) | (rd & 0x1Fu);
}

int64_t sign_extend(uint64_t value, unsigned bits) {
    uint64_t m = 1ull << (bits - 1);

    return (int64_t)((value ^ m) - m);
}

void emit(struct builder *b, uint32_t w) {
    if (!b->ok) {

        return;
    }

    if (b->n >= b->cap) {
        b->ok = FALSE;

        return;
    }

    b->out[b->n++] = w;
}

void emit_pool_load(struct builder *b, unsigned rt, uint64_t value) {
    if (!b->ok) {

        return;
    }

    if (b->pool_n >= POOL_MAX) {
        b->ok = FALSE;

        return;
    }

    b->load_at[b->pool_n] = b->n;
    b->pool[b->pool_n++] = value;

    emit(b, ldr_literal(rt));
}

void emit_abs_branch(struct builder *b, uint64_t target, unsigned scratch) {
    emit_pool_load(b, scratch, target);
    emit(b, br(scratch));
}

static boolean_t is_plain_branch(uint32_t insn) {
    return (insn & 0x7C000000u) == 0x14000000u;
}

static boolean_t is_test_branch(uint32_t insn) {
    return (insn & 0x7E000000u) == 0x36000000u;
}

static boolean_t is_flag_branch(uint32_t insn) {
    return (insn & 0xFF000000u) == 0x54000000u;
}

boolean_t branch_target(uint32_t insn, uint64_t va, uint64_t *target) {
    if (is_plain_branch(insn)) {
        *target = va + (uint64_t)(sign_extend(insn & 0x3FFFFFFu, 26) * 4);

        return TRUE;
    }

    if (is_test_branch(insn)) {
        *target = va + (uint64_t)(sign_extend((insn >> 5) & 0x3FFFu, 14) * 4);

        return TRUE;
    }

    if (is_flag_branch(insn) || (insn & 0x7E000000u) == 0x34000000u) {
        *target = va + (uint64_t)(sign_extend((insn >> 5) & 0x7FFFFu, 19) * 4);

        return TRUE;
    }

    return FALSE;
}

static boolean_t ends_block(uint32_t insn) {
    return is_plain_branch(insn) || (insn & 0xFE000000u) == 0xD6000000u;
}

static boolean_t is_register_call(uint32_t insn) {
    boolean_t uses_return = ((insn >> 5) & 0x1Fu) == REG_X30 || (insn & 0x1Fu) == REG_X30;

    return (insn & 0xFEFFF000u) == 0xD63F0000u && !uses_return;
}

boolean_t displaceable(const uint32_t *insns, size_t count, uint64_t va) {
    for (size_t i = 0; i < count; i++) {
        uint64_t target = 0;

        if (i + 1 < count && ends_block(insns[i])) {

            return FALSE;
        }

        if (branch_target(insns[i], va + i * 4, &target) && target > va && target < va + count * 4) {

            return FALSE;
        }
    }

    return TRUE;
}

size_t encode_jump(uint32_t *out, uint64_t from, uint64_t to) {
    int64_t distance = (int64_t)(to - from);
    int64_t pages = (int64_t)(to >> 12) - (int64_t)(from >> 12);

    if (distance >= -JUMP_NEAR_RANGE && distance < JUMP_NEAR_RANGE) {
        out[0] = 0x14000000u | ((uint32_t)((uint64_t)distance >> 2) & 0x3FFFFFFu);

        return 1;
    }

    if (pages < -JUMP_PAGE_RANGE || pages >= JUMP_PAGE_RANGE) {

        return 0;
    }

    out[0] = 0x80000000u | adr_enc(REG_X16, (int32_t)pages);
    out[1] = 0x91000000u | ((uint32_t)(to & 0xFFFu) << 10) | (REG_X16 << 5) | REG_X16;
    out[2] = br(REG_X16);

    return JUMP_MAX_WORDS;
}

boolean_t relocate(struct builder *b, uint32_t insn, uint64_t orig_va, unsigned scratch) {
    if ((insn & 0x1F000000u) == 0x10000000u) {
        unsigned rd = insn & 0x1Fu;
        int64_t imm = sign_extend(((insn >> 5) & 0x7FFFFu) << 2 | ((insn >> 29) & 0x3u), 21);

        if (insn & 0x80000000u) {
            emit_pool_load(b, rd, (orig_va & ~0xFFFull) + ((uint64_t)imm << 12));
        } else {
            emit_pool_load(b, rd, orig_va + (uint64_t)imm);
        }

        return TRUE;
    }

    if ((insn & 0x3B000000u) == 0x18000000u) {
        unsigned rt = insn & 0x1Fu;
        unsigned opc = (insn >> 30) & 0x3u;
        boolean_t is_vector = (insn & 0x04000000u) != 0;
        uint64_t lit = orig_va + (uint64_t)(sign_extend((insn >> 5) & 0x7FFFFu, 19) * 4);

        if (opc == 3u) {

            return !is_vector;
        }

        if (is_vector) {
            emit_pool_load(b, scratch, lit);
            emit(b, ldr_vector_reg(opc, rt, scratch));

            return TRUE;
        }

        emit_pool_load(b, rt, lit);

        if (opc == 0u) {
            emit(b, ldr_w_reg(rt, rt));
        } else if (opc == 1u) {
            emit(b, ldr_x_reg(rt, rt));
        } else {
            emit(b, ldrsw_reg(rt, rt));
        }

        return TRUE;
    }

    uint64_t target = 0;

    if (is_register_call(insn)) {
        emit_pool_load(b, REG_X30, orig_va + 4);
        emit(b, insn ^ CALL_BIT);

        return TRUE;
    }

    if (!branch_target(insn, orig_va, &target)) {
        emit(b, insn);

        return TRUE;
    }

    if (is_plain_branch(insn)) {
        if (insn & 0x80000000u) {
            emit_pool_load(b, REG_X30, orig_va + 4);
        }
    } else {
        uint32_t offset_mask = is_test_branch(insn) ? 0x3FFFu << 5 : 0x7FFFFu << 5;
        uint32_t invert = is_flag_branch(insn) ? 1u : 1u << 24;

        emit(b, ((insn & ~offset_mask) | (BRANCH_VENEER_WORDS << 5)) ^ invert);
    }

    emit_abs_branch(b, target, scratch);

    return TRUE;
}

size_t finalize(struct builder *b) {
    if (!b->ok) {

        return 0;
    }

    if (b->n & 1u) {
        emit(b, INSN_NOP);
    }

    size_t pool_base = b->n;

    for (unsigned i = 0; i < b->pool_n; i++) {
        if (b->n + 2 > b->cap) {
            b->ok = FALSE;

            return 0;
        }

        b->out[b->n++] = (uint32_t)b->pool[i];
        b->out[b->n++] = (uint32_t)(b->pool[i] >> 32);
    }

    for (unsigned i = 0; i < b->pool_n; i++) {
        size_t pool_word = pool_base + (size_t)i * 2;
        uint32_t imm19 = (uint32_t)(pool_word - b->load_at[i]) & 0x7FFFFu;
        b->out[b->load_at[i]] |= imm19 << 5;
    }

    return b->n * 4;
}
