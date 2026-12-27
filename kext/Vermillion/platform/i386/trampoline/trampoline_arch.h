//
//  trampoline_arch.h
//  Vermillion
//
//  Created by Requis on 21/12/26.
//

#ifndef VERMILLION_I386_TRAMPOLINE_ARCH_H
#define VERMILLION_I386_TRAMPOLINE_ARCH_H

#include <stddef.h>
#include <stdint.h>

#include "platform/trampoline_target.h"

#define TRAMPOLINE_I386_ENTRY_JUMP_BYTES 5
#define TRAMPOLINE_I386_MAX_DISPLACED_BYTES 32
#define TRAMPOLINE_I386_THREAD_FLAVOR 1
#define TRAMPOLINE_I386_THREAD_PC_OFFSET 40
#define TRAMPOLINE_I386_THREAD_PC_SIZE 4

size_t trampoline_i386_jump(void *out, uint64_t from, uint64_t to);
size_t trampoline_i386_displaced(const uint8_t *orig, uint64_t ep_va);
size_t trampoline_i386_build(void *out, size_t out_cap, const struct trampoline_target *t);

#endif
