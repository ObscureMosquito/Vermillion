//
//  trampoline_arch.h
//  Vermillion
//
//  Created by Requis on 19/12/26.
//

#ifndef VERMILLION_X86_64_TRAMPOLINE_ARCH_H
#define VERMILLION_X86_64_TRAMPOLINE_ARCH_H

#include <stddef.h>
#include <stdint.h>

#include "platform/trampoline_target.h"

#define TRAMPOLINE_X86_64_MAX_JUMP_BYTES 14
#define TRAMPOLINE_X86_64_ENTRY_JUMP_BYTES 5
#define TRAMPOLINE_X86_64_MAX_DISPLACED_BYTES 32
#define TRAMPOLINE_X86_64_THREAD_FLAVOR 4
#define TRAMPOLINE_X86_64_THREAD_PC_OFFSET 128
#define TRAMPOLINE_X86_64_THREAD_PC_SIZE 8

size_t trampoline_x86_64_jump(void *out, uint64_t from, uint64_t to);
size_t trampoline_x86_64_displaced(const uint8_t *orig, uint64_t ep_va);
size_t trampoline_x86_64_build(void *out, size_t out_cap, const struct trampoline_target *t);

#endif
