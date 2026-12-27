//
//  arm64asm.h
//  Vermillion
//
//  Created by Requis on 17/12/26.
//

#ifndef VERMILLION_ARM64ASM_H
#define VERMILLION_ARM64ASM_H

#include <mach/boolean.h>
#include <stddef.h>
#include <stdint.h>

#define SP 31u
#define REG_X16 16u
#define REG_X17 17u
#define REG_X29 29u
#define REG_X30 30u
#define POOL_MAX 24
#define JUMP_MAX_WORDS 3

struct builder {
    uint32_t *out;
    size_t cap;
    size_t n;
    uint64_t pool[POOL_MAX];
    size_t load_at[POOL_MAX];
    unsigned pool_n;
    boolean_t ok;
};

uint32_t stp_sp(unsigned rt, unsigned rt2, unsigned off);
uint32_t ldp_sp(unsigned rt, unsigned rt2, unsigned off);
uint32_t sub_sp(unsigned imm);
uint32_t add_sp(unsigned imm);
uint32_t movz(unsigned rt, unsigned imm16);
uint32_t blr(unsigned rn);
uint32_t xpaci(unsigned rd);
uint32_t svc(unsigned imm16);
uint32_t cbz(unsigned rt, int32_t imm19);
uint32_t mov_reg(unsigned rd, unsigned rm);
uint32_t ldr_x_reg(unsigned rt, unsigned rn);
int64_t sign_extend(uint64_t value, unsigned bits);
void emit(struct builder *b, uint32_t w);
void emit_pool_load(struct builder *b, unsigned rt, uint64_t value);
void emit_abs_branch(struct builder *b, uint64_t target, unsigned scratch);
boolean_t branch_target(uint32_t insn, uint64_t va, uint64_t *target);
boolean_t displaceable(const uint32_t *insns, size_t count, uint64_t va);
size_t encode_jump(uint32_t *out, uint64_t from, uint64_t to);
boolean_t relocate(struct builder *b, uint32_t insn, uint64_t orig_va, unsigned scratch);
size_t finalize(struct builder *b);

#endif
