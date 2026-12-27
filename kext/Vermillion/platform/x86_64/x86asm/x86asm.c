//
//  x86asm.c
//  Vermillion
//
//  Created by Requis on 19/12/26.
//

#include <mach/boolean.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "platform/x86_64/x86asm/x86asm.h"

static boolean_t is_prefix(uint8_t b) {
    return b == 0x67 || b == 0xF0 || b == 0xF2 || b == 0xF3 || b == 0x2E || b == 0x36 || b == 0x3E || b == 0x26 || b == 0x64 || b == 0x65;
}

static int twobyte_imm(uint8_t op) {
    if ((op >= 0x70 && op <= 0x73) || op == 0xA4 || op == 0xAC || op == 0xBA || op == 0xC2 || (op >= 0xC4 && op <= 0xC6)) {

        return 1;
    }

    if (op == 0x01 || op == 0x0D || (op >= 0x10 && op <= 0x1F) || (op >= 0x28 && op <= 0x2F) || (op >= 0x40 && op <= 0x76) || (op >= 0x7C && op <= 0x7F) || (op >= 0x90 && op <= 0x9F) || op == 0xA3 || op == 0xA5 || (op >= 0xAB && op <= 0xAF) || op == 0xB0 || op == 0xB1 || op == 0xB3 || (op >= 0xB6 && op <= 0xC7) || (op >= 0xD0 && op <= 0xFE)) {

        return 0;
    }

    return -1;
}

static boolean_t twobyte_plain(uint8_t op) {
    return op == 0x05 || op == 0x0B || op == 0x31 || op == 0x77 || op == 0xA2 || (op >= 0xC8 && op <= 0xCF);
}

static size_t vex_len(const uint8_t *p, boolean_t long_mode) {
    size_t len = p[0] == 0xC5 ? 2 : p[0] == 0xC4 ? 3 : p[0] == 0x62 ? 4 : 0;

    return len != 0 && !long_mode && (p[1] & 0xC0) != 0xC0 ? 0 : len;
}

static uint8_t vex_map(const uint8_t *p) {
    return p[0] == 0xC5 ? 1 : p[1] & (p[0] == 0xC4 ? 0x1F : 0x07);
}

enum insn_kind {
    INSN_PLAIN = 0,
    INSN_RIP,
    INSN_CALL,
    INSN_JMP,
    INSN_JCC
};

struct insn {
    size_t len;
    size_t rip_disp;
    enum insn_kind kind;
    boolean_t leaves;
    boolean_t is_call;
    uint8_t cond;
    uint64_t next;
    uint64_t target;
};

static boolean_t onebyte_plain(uint8_t op, boolean_t long_mode) {
    return (op >= 0x50 && op <= 0x5F) || (!long_mode && op >= 0x40 && op <= 0x4F) || (op >= 0x90 && op <= 0x99) || (op >= 0x9B && op <= 0x9F) || (op >= 0xA4 && op <= 0xA7) || (op >= 0xAA && op <= 0xAF) || op == 0xC3 || op == 0xC9 || op == 0xCC || op == 0xF4 || op == 0xF5 || op == 0xF8 || op == 0xF9 || op == 0xFC || op == 0xFD;
}

static size_t insn_len(const uint8_t *p, boolean_t long_mode, size_t *rip_disp) {
    const uint8_t *s = p;
    boolean_t opsize = FALSE;
    boolean_t rex_w = FALSE;

    *rip_disp = 0;

    for (; p - s < X86_MAX_INSN_LEN - 1; p++) {
        if (*p == 0x66) {
            opsize = TRUE;
        } else if (*p == 0x67 && !long_mode) {

            return 0;
        } else if (!is_prefix(*p)) {
            break;
        }
    }

    if (long_mode && (*p & 0xF0) == 0x40) {
        rex_w = (*p & 0x08) != 0;
        p++;
    }

    size_t vex = vex_len(p, long_mode);
    uint8_t map = vex ? vex_map(p) : 0;

    p += vex;

    uint8_t op = *p++;

    if (!vex && op == 0x0F) {
        map = *p == 0x38 ? 2 : *p == 0x3A ? 3 : 1;
        p += map == 1 ? 0 : 1;
        op = *p++;
    }

    if (map > 3 || (vex && map == 0)) {

        return 0;
    }

    if ((map == 0 && onebyte_plain(op, long_mode)) || (map == 1 && twobyte_plain(op))) {

        return (size_t)(p - s);
    }

    uint8_t reg = (uint8_t)((*p >> 3) & 7);
    int immz = opsize && !rex_w ? 2 : 4;
    boolean_t has_modrm = FALSE;
    int imm = 0;

    if (map != 0) {
        has_modrm = TRUE;
        imm = map == 1 ? twobyte_imm(op) : map == 3 ? 1 : 0;

        if (imm < 0) {

            return 0;
        }
    } else if (op < 0x40 && (op & 7) < 4) {
        has_modrm = TRUE;
    } else if (op < 0x40 && (op & 7) == 4) {
        imm = 1;
    } else if (op < 0x40 && (op & 7) == 5) {
        imm = immz;
    } else if (op == 0x68 || op == 0xA9) {
        imm = immz;
    } else if (op == 0xC2) {
        imm = 2;
    } else if (op == 0xC8) {
        imm = 3;
    } else if (op == 0x6A || op == 0xA8 || (op >= 0xB0 && op <= 0xB7)) {
        imm = 1;
    } else if (!long_mode && op >= 0xA0 && op <= 0xA3) {
        imm = 4;
    } else if (op >= 0xB8 && op <= 0xBF) {
        imm = rex_w ? 8 : immz;
    } else if ((op == 0x63 && long_mode) || (op >= 0x84 && op <= 0x8B) || op == 0x8D || (op >= 0xD0 && op <= 0xD3) || (op >= 0xD8 && op <= 0xDF) || (op == 0x8F && reg == 0)) {
        has_modrm = TRUE;
    } else if (op == 0x6B || op == 0x80 || op == 0x83 || op == 0xC0 || op == 0xC1 || (op == 0xC6 && reg == 0)) {
        has_modrm = TRUE;
        imm = 1;
    } else if (op == 0x69 || op == 0x81 || (op == 0xC7 && reg == 0)) {
        has_modrm = TRUE;
        imm = immz;
    } else if (op == 0xF6 || op == 0xF7) {
        has_modrm = TRUE;
        imm = reg >= 2 ? 0 : op == 0xF6 ? 1 : immz;
    } else if ((op == 0xFE && reg < 2) || (op == 0xFF && reg < 7)) {
        has_modrm = TRUE;
    } else {

        return 0;
    }

    if (has_modrm) {
        uint8_t modrm = *p++;
        uint8_t mod = (uint8_t)(modrm >> 6);
        uint8_t rm = (uint8_t)(modrm & 7);

        if (mod != 3) {
            if (rm == 4) {
                uint8_t sib = *p++;

                if (mod == 0 && (sib & 7) == 5) {
                    p += 4;
                }
            } else if (mod == 0 && rm == 5) {
                if (long_mode) {
                    *rip_disp = (size_t)(p - s);
                }

                p += 4;
            }

            if (mod == 1) {
                p += 1;
            } else if (mod == 2) {
                p += 4;
            }
        }
    }

    p += imm;

    if (p - s > X86_MAX_INSN_LEN) {

        return 0;
    }

    return (size_t)(p - s);
}

size_t x86_encode_jump(uint8_t *out, uint64_t from, uint64_t to) {
    int64_t distance = (int64_t)(to - (from + X86_JUMP_LEN));
    int32_t rel = (int32_t)distance;

    if (rel != distance) {

        return 0;
    }

    out[0] = 0xE9;
    memcpy(out + 1, &rel, sizeof(rel));

    return X86_JUMP_LEN;
}

void x86_emit(struct x86builder *b, const uint8_t *bytes, size_t len) {
    if (!b->ok) {

        return;
    }

    if (b->n + len > b->cap) {
        b->ok = FALSE;

        return;
    }

    memcpy(b->out + b->n, bytes, len);
    b->n += len;
}

static const uint8_t *skip_prefixes(const uint8_t *p, boolean_t long_mode) {
    while (*p == 0x66 || is_prefix(*p) || (long_mode && (*p & 0xF0) == 0x40)) {
        p++;
    }

    return p;
}

static boolean_t is_indirect_call(const uint8_t *p) {
    return p[0] == 0xFF && ((p[1] >> 3) & 7) == 2;
}

static boolean_t leaves_block(const uint8_t *p) {
    boolean_t jumps_to_reg = p[0] == 0xFF && (((p[1] >> 3) & 7) == 4 || ((p[1] >> 3) & 7) == 5);

    return jumps_to_reg || p[0] == 0xC2 || p[0] == 0xC3 || p[0] == 0xCC || p[0] == 0xF4 || (p[0] == 0x0F && p[1] == 0x0B);
}

static size_t branch_hint(const uint8_t *p) {
    boolean_t is_hint = p[0] == 0x2E || p[0] == 0x3E;

    return is_hint && ((p[1] & 0xF0) == 0x70 || (p[1] == 0x0F && (p[2] & 0xF0) == 0x80)) ? 1 : 0;
}

static boolean_t decode_insn(const uint8_t *p, uint64_t va, boolean_t long_mode, struct insn *in) {
    int32_t rel = 0;
    size_t hint = branch_hint(p);

    p += hint;

    in->rip_disp = 0;
    in->kind = INSN_PLAIN;
    in->leaves = FALSE;
    in->is_call = p[0] == 0xE8 || is_indirect_call(skip_prefixes(p, long_mode));
    in->cond = 0;

    if (p[0] == 0xE8 || p[0] == 0xE9) {
        memcpy(&rel, p + 1, sizeof(rel));
        in->len = 5;
        in->kind = p[0] == 0xE8 ? INSN_CALL : INSN_JMP;
        in->leaves = TRUE;
    } else if (p[0] == 0xEB) {
        rel = (int8_t)p[1];
        in->len = 2;
        in->kind = INSN_JMP;
        in->leaves = TRUE;
    } else if (p[0] >= 0x70 && p[0] <= 0x7F) {
        rel = (int8_t)p[1];
        in->len = 2;
        in->kind = INSN_JCC;
        in->cond = p[0] & 0x0F;
    } else if (p[0] == 0x0F && p[1] >= 0x80 && p[1] <= 0x8F) {
        memcpy(&rel, p + 2, sizeof(rel));
        in->len = 6;
        in->kind = INSN_JCC;
        in->cond = p[1] & 0x0F;
    } else if (p[0] == 0xFF && (p[1] == 0x15 || p[1] == 0x25)) {
        in->len = 6;
        in->rip_disp = long_mode ? 2 : 0;
        in->leaves = p[1] == 0x25;
    } else {
        in->len = insn_len(p, long_mode, &in->rip_disp);

        if (in->len == 0) {

            return FALSE;
        }

        in->leaves = leaves_block(skip_prefixes(p, long_mode));
    }

    if (in->rip_disp) {
        memcpy(&rel, p + in->rip_disp, sizeof(rel));
        in->kind = INSN_RIP;
    }

    in->len += hint;
    in->next = va + in->len;
    in->target = in->next + (uint64_t)(int64_t)rel;

    if (!long_mode) {
        in->target = (uint32_t)in->target;
    }

    return TRUE;
}

static size_t padding_len(const uint8_t *code, size_t avail) {
    size_t opcode = 0;
    size_t rip_disp = 0;

    if (avail != 0 && (code[0] == 0x00 || code[0] == 0x90 || code[0] == 0xCC)) {

        return 1;
    }

    while (opcode < avail && (code[opcode] == 0x66 || code[opcode] == 0x2E)) {
        opcode++;
    }

    boolean_t is_nop = opcode < avail && code[opcode] == 0x90;
    boolean_t is_long_nop = opcode + 3 < avail && code[opcode] == 0x0F && code[opcode + 1] == 0x1F;

    return is_nop ? opcode + 1 : is_long_nop ? insn_len(code, TRUE, &rip_disp) : 0;
}

static boolean_t is_padding(const uint8_t *code, size_t avail, size_t need) {
    size_t len = 0;

    while (len < need) {
        size_t step = padding_len(code + len, avail - len);

        if (step == 0) {

            return FALSE;
        }

        len += step;
    }

    return TRUE;
}

size_t x86_displaceable(const uint8_t *code, size_t avail, size_t need, uint64_t va, boolean_t long_mode) {
    struct insn in = { .leaves = FALSE };
    size_t len = 0;

    if (need > avail) {

        return 0;
    }

    while (len < need && !in.leaves) {
        if (!decode_insn(code + len, va + len, long_mode, &in) || len + in.len > avail) {

            return 0;
        }

        len += in.len;

        if (in.is_call && len < need) {

            return 0;
        }
    }

    if (len < need && !is_padding(code + len, avail - len, need - len)) {

        return 0;
    }

    uint64_t end = va + (len < need ? need : len);

    for (size_t off = 0; off < len; off += in.len) {
        if (!decode_insn(code + off, va + off, long_mode, &in) || (in.kind != INSN_PLAIN && in.target >= va && in.target < end)) {

            return 0;
        }
    }

    return len;
}

size_t x86_decode(const uint8_t *p, uint64_t va, boolean_t long_mode, uint64_t *target) {
    struct insn in;

    if (!decode_insn(p, va, long_mode, &in)) {

        return 0;
    }

    *target = in.kind == INSN_JMP || in.kind == INSN_JCC ? in.target : 0;

    return in.len;
}

size_t x86_decode_ref(const uint8_t *p, uint64_t va, uint64_t *target) {
    struct insn in;

    if (!decode_insn(p, va, TRUE, &in)) {

        return 0;
    }

    *target = in.kind == INSN_RIP ? in.target : 0;

    return in.len;
}

static void emit_rel32(struct x86builder *b, uint64_t out_va, uint64_t target) {
    uint32_t rel = (uint32_t)(target - (out_va + b->n + sizeof(rel)));

    x86_emit(b, (const uint8_t *)&rel, sizeof(rel));
}

static void emit_jump(struct x86builder *b, uint64_t out_va, uint64_t target, boolean_t long_mode) {
    if (long_mode) {
        x86_jmp_abs(b, target);
    } else {
        x86_jmp32(b, out_va, target);
    }
}

static void push_return(struct x86builder *b, uint64_t address, boolean_t long_mode) {
    x86_push_imm32(b, (uint32_t)address);

    if (long_mode) {
        x86_store32_esp_imm(b, sizeof(uint32_t), (uint32_t)(address >> 32));
    }
}

static boolean_t call_to_jump(uint8_t *code, boolean_t long_mode) {
    size_t at = (size_t)(skip_prefixes(code, long_mode) - code);
    uint8_t modrm = code[at + 1];

    if (!is_indirect_call(code + at)) {

        return FALSE;
    }

    if ((modrm & 7) == REG_RSP && ((modrm >> 6) == 3 || (code[at + 2] & 7) == REG_RSP)) {

        return FALSE;
    }

    code[at + 1] = modrm ^ 0x30;

    return TRUE;
}

static boolean_t relocate_rip(struct x86builder *b, const uint8_t *code, const struct insn *in, uint64_t out_va) {
    int64_t distance = (int64_t)(in->target - (out_va + b->n + in->len));
    int32_t disp = (int32_t)distance;

    if (disp != distance) {

        return FALSE;
    }

    x86_emit(b, code, in->rip_disp);
    x86_emit(b, (const uint8_t *)&disp, sizeof(disp));
    x86_emit(b, code + in->rip_disp + sizeof(disp), in->len - in->rip_disp - sizeof(disp));

    return TRUE;
}

static void relocate_branch(struct x86builder *b, const struct insn *in, uint64_t out_va, boolean_t long_mode) {
    if (in->kind == INSN_JCC && !long_mode) {
        const uint8_t opcode[2] = { 0x0F, (uint8_t)(0x80 | in->cond) };

        x86_emit(b, opcode, sizeof(opcode));
        emit_rel32(b, out_va, in->target);

        return;
    }

    if (in->kind == INSN_JCC) {
        const uint8_t skip[2] = { (uint8_t)(0x70 | (in->cond ^ 1)), 0x0E };

        x86_emit(b, skip, sizeof(skip));
    } else if (in->kind == INSN_CALL) {
        push_return(b, in->next, long_mode);
    }

    emit_jump(b, out_va, in->target, long_mode);
}

boolean_t x86_relocate(struct x86builder *b, const uint8_t *code, size_t len, uint64_t va, uint64_t out_va, boolean_t long_mode) {
    struct insn in;

    for (size_t off = 0; off < len; off += in.len) {
        uint8_t moved[X86_MAX_INSN_LEN];

        if (!decode_insn(code + off, va + off, long_mode, &in)) {

            return FALSE;
        }

        memcpy(moved, code + off, in.len);

        if (off + in.len == len && call_to_jump(moved, long_mode)) {
            push_return(b, in.next, long_mode);
        }

        if (in.kind == INSN_PLAIN) {
            x86_emit(b, moved, in.len);
        } else if (in.kind != INSN_RIP) {
            relocate_branch(b, &in, out_va, long_mode);
        } else if (!relocate_rip(b, moved, &in, out_va)) {

            return FALSE;
        }
    }

    return b->ok;
}

void x86_push(struct x86builder *b, unsigned reg) {
    if (reg >= 8) {
        uint8_t bytes[2] = { 0x41, (uint8_t)(0x50 + (reg - 8)) };

        x86_emit(b, bytes, 2);
    } else {
        uint8_t bytes[1] = { (uint8_t)(0x50 + reg) };

        x86_emit(b, bytes, 1);
    }
}

void x86_pop(struct x86builder *b, unsigned reg) {
    if (reg >= 8) {
        uint8_t bytes[2] = { 0x41, (uint8_t)(0x58 + (reg - 8)) };

        x86_emit(b, bytes, 2);
    } else {
        uint8_t bytes[1] = { (uint8_t)(0x58 + reg) };

        x86_emit(b, bytes, 1);
    }
}

void x86_pushf(struct x86builder *b) {
    uint8_t byte = 0x9C;

    x86_emit(b, &byte, 1);
}

void x86_popf(struct x86builder *b) {
    uint8_t byte = 0x9D;

    x86_emit(b, &byte, 1);
}

void x86_pushad(struct x86builder *b) {
    uint8_t byte = 0x60;

    x86_emit(b, &byte, 1);
}

void x86_popad(struct x86builder *b) {
    uint8_t byte = 0x61;

    x86_emit(b, &byte, 1);
}

void x86_push_imm32(struct x86builder *b, uint32_t imm) {
    uint8_t bytes[5] = { 0x68 };

    memcpy(bytes + 1, &imm, sizeof(imm));
    x86_emit(b, bytes, 5);
}

void x86_movabs(struct x86builder *b, unsigned reg, uint64_t imm) {
    uint8_t bytes[10];

    if (reg >= 8) {
        bytes[0] = 0x49;
        bytes[1] = (uint8_t)(0xB8 + (reg - 8));
    } else {
        bytes[0] = 0x48;
        bytes[1] = (uint8_t)(0xB8 + reg);
    }

    memcpy(bytes + 2, &imm, 8);
    x86_emit(b, bytes, 10);
}

void x86_mov_reg(struct x86builder *b, unsigned dst, unsigned src) {
    uint8_t rex = (uint8_t)(0x48 | ((src >= 8) ? 4 : 0) | ((dst >= 8) ? 1 : 0));
    uint8_t modrm = (uint8_t)(0xC0 | ((src & 7) << 3) | (dst & 7));
    uint8_t bytes[3] = { rex, 0x89, modrm };

    x86_emit(b, bytes, 3);
}

void x86_load_rax(struct x86builder *b, uint64_t va) {
    uint8_t bytes[10] = { 0x48, 0xA1 };

    memcpy(bytes + 2, &va, sizeof(va));
    x86_emit(b, bytes, sizeof(bytes));
}

void x86_test_reg(struct x86builder *b, unsigned reg) {
    uint8_t rex = (uint8_t)(0x48 | ((reg >= 8) ? 4 : 0) | ((reg >= 8) ? 1 : 0));
    uint8_t modrm = (uint8_t)(0xC0 | ((reg & 7) << 3) | (reg & 7));
    uint8_t bytes[3] = { rex, 0x85, modrm };

    x86_emit(b, bytes, 3);
}

void x86_and_imm8(struct x86builder *b, unsigned reg, int8_t imm) {
    uint8_t rex = (uint8_t)(0x48 | ((reg >= 8) ? 1 : 0));
    uint8_t bytes[4] = { rex, 0x83, (uint8_t)(0xE0 | (reg & 7)), (uint8_t)imm };

    x86_emit(b, bytes, 4);
}

void x86_mov32_imm(struct x86builder *b, unsigned reg, uint32_t imm) {
    uint8_t bytes[5] = { (uint8_t)(0xB8 + reg) };

    memcpy(bytes + 1, &imm, sizeof(imm));
    x86_emit(b, bytes, 5);
}

void x86_mov32_reg(struct x86builder *b, unsigned dst, unsigned src) {
    uint8_t bytes[2] = { 0x89, (uint8_t)(0xC0 | (src << 3) | dst) };

    x86_emit(b, bytes, 2);
}

void x86_load32_eax(struct x86builder *b, uint32_t va) {
    uint8_t bytes[5] = { 0xA1 };

    memcpy(bytes + 1, &va, sizeof(va));
    x86_emit(b, bytes, sizeof(bytes));
}

void x86_test32_reg(struct x86builder *b, unsigned reg) {
    uint8_t bytes[2] = { 0x85, (uint8_t)(0xC0 | (reg << 3) | reg) };

    x86_emit(b, bytes, 2);
}

void x86_and32_imm8(struct x86builder *b, unsigned reg, int8_t imm) {
    uint8_t bytes[3] = { 0x83, (uint8_t)(0xE0 | reg), (uint8_t)imm };

    x86_emit(b, bytes, 3);
}

void x86_sub32_imm8(struct x86builder *b, unsigned reg, int8_t imm) {
    uint8_t bytes[3] = { 0x83, (uint8_t)(0xE8 | reg), (uint8_t)imm };

    x86_emit(b, bytes, 3);
}

void x86_store32_esp(struct x86builder *b, uint8_t disp, unsigned reg) {
    uint8_t bytes[4] = { 0x89, (uint8_t)(0x44 | (reg << 3)), 0x24, disp };

    x86_emit(b, bytes, 4);
}

void x86_store32_esp_imm(struct x86builder *b, uint8_t disp, uint32_t imm) {
    uint8_t bytes[8] = { 0xC7, 0x44, 0x24, disp };

    memcpy(bytes + 4, &imm, sizeof(imm));
    x86_emit(b, bytes, 8);
}

void x86_syscall(struct x86builder *b) {
    x86_emit(b, (const uint8_t[]){ 0x0F, 0x05 }, 2);
}

void x86_int80(struct x86builder *b) {
    x86_emit(b, (const uint8_t[]){ 0xCD, 0x80 }, 2);
}

void x86_call_reg(struct x86builder *b, unsigned reg) {
    if (reg >= 8) {
        uint8_t bytes[3] = { 0x41, 0xFF, (uint8_t)(0xD0 + (reg - 8)) };

        x86_emit(b, bytes, 3);
    } else {
        uint8_t bytes[2] = { 0xFF, (uint8_t)(0xD0 + reg) };

        x86_emit(b, bytes, 2);
    }
}

void x86_jmp_abs(struct x86builder *b, uint64_t target) {
    const uint8_t opcode[6] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };

    x86_emit(b, opcode, sizeof(opcode));
    x86_emit(b, (const uint8_t *)&target, sizeof(target));
}

void x86_jmp32(struct x86builder *b, uint64_t out_va, uint64_t target) {
    const uint8_t opcode = 0xE9;

    x86_emit(b, &opcode, sizeof(opcode));
    emit_rel32(b, out_va, target);
}

size_t x86_jz_near(struct x86builder *b) {
    size_t at = b->n;
    uint8_t bytes[6] = { 0x0F, 0x84, 0, 0, 0, 0 };

    x86_emit(b, bytes, 6);

    return at;
}

void x86_patch_jz_near(struct x86builder *b, size_t at, size_t target) {
    if (!b->ok) {

        return;
    }

    int32_t rel = (int32_t)(target - (at + 6));

    memcpy(b->out + at + 2, &rel, sizeof(rel));
}
