//
//  x86asm.h
//  Vermillion
//
//  Created by Requis on 19/12/26.
//

#ifndef VERMILLION_X86ASM_H
#define VERMILLION_X86ASM_H

#include <mach/boolean.h>
#include <stddef.h>
#include <stdint.h>

#define X86_MAX_INSN_LEN 15
#define X86_JUMP_LEN 5

#define REG_RAX 0u
#define REG_RCX 1u
#define REG_RDX 2u
#define REG_RBX 3u
#define REG_RSP 4u
#define REG_RBP 5u
#define REG_RSI 6u
#define REG_RDI 7u
#define REG_R8 8u
#define REG_R9 9u
#define REG_R10 10u
#define REG_R11 11u
#define REG_R12 12u
#define REG_R13 13u
#define REG_R14 14u
#define REG_R15 15u
#define REG_EAX 0u
#define REG_EDX 2u
#define REG_EBX 3u
#define REG_ESP 4u
#define REG_EBP 5u
#define REG_ESI 6u

struct x86builder {
    uint8_t *out;
    size_t cap;
    size_t n;
    boolean_t ok;
};

size_t x86_decode(const uint8_t *p, uint64_t va, boolean_t long_mode, uint64_t *target);
size_t x86_decode_ref(const uint8_t *p, uint64_t va, uint64_t *target);
size_t x86_encode_jump(uint8_t *out, uint64_t from, uint64_t to);
size_t x86_displaceable(const uint8_t *code, size_t avail, size_t need, uint64_t va, boolean_t long_mode);
boolean_t x86_relocate(struct x86builder *b, const uint8_t *code, size_t len, uint64_t va, uint64_t out_va, boolean_t long_mode);
void x86_emit(struct x86builder *b, const uint8_t *bytes, size_t len);
void x86_push(struct x86builder *b, unsigned reg);
void x86_pop(struct x86builder *b, unsigned reg);
void x86_pushf(struct x86builder *b);
void x86_popf(struct x86builder *b);
void x86_pushad(struct x86builder *b);
void x86_popad(struct x86builder *b);
void x86_push_imm32(struct x86builder *b, uint32_t imm);
void x86_movabs(struct x86builder *b, unsigned reg, uint64_t imm);
void x86_mov_reg(struct x86builder *b, unsigned dst, unsigned src);
void x86_load_rax(struct x86builder *b, uint64_t va);
void x86_test_reg(struct x86builder *b, unsigned reg);
void x86_and_imm8(struct x86builder *b, unsigned reg, int8_t imm);
void x86_mov32_imm(struct x86builder *b, unsigned reg, uint32_t imm);
void x86_mov32_reg(struct x86builder *b, unsigned dst, unsigned src);
void x86_load32_eax(struct x86builder *b, uint32_t va);
void x86_test32_reg(struct x86builder *b, unsigned reg);
void x86_and32_imm8(struct x86builder *b, unsigned reg, int8_t imm);
void x86_sub32_imm8(struct x86builder *b, unsigned reg, int8_t imm);
void x86_store32_esp(struct x86builder *b, uint8_t disp, unsigned reg);
void x86_store32_esp_imm(struct x86builder *b, uint8_t disp, uint32_t imm);
void x86_syscall(struct x86builder *b);
void x86_int80(struct x86builder *b);
void x86_call_reg(struct x86builder *b, unsigned reg);
void x86_jmp_abs(struct x86builder *b, uint64_t target);
void x86_jmp32(struct x86builder *b, uint64_t out_va, uint64_t target);
size_t x86_jz_near(struct x86builder *b);
void x86_patch_jz_near(struct x86builder *b, size_t at, size_t target);

#endif
