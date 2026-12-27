//
//  trampoline_arch.h
//  Vermillion
//
//  Created by Requis on 13/12/26.
//

#ifndef VERMILLION_ARM64_TRAMPOLINE_ARCH_H
#define VERMILLION_ARM64_TRAMPOLINE_ARCH_H

#include <stddef.h>
#include <stdint.h>

#include "platform/trampoline_target.h"

#define TRAMPOLINE_ARM64_ENTRY_JUMP_BYTES 4
#define TRAMPOLINE_ARM64_MAX_DISPLACED_BYTES 4
#define TRAMPOLINE_ARM64_THREAD_FLAVOR 6
#define TRAMPOLINE_ARM64_THREAD_PC_OFFSET 256
#define TRAMPOLINE_ARM64_THREAD_PC_SIZE 8

size_t trampoline_arm64_jump(void *out, uint64_t from, uint64_t to);
size_t trampoline_arm64_displaced(const uint8_t *orig, uint64_t ep_va);
size_t trampoline_arm64_build(void *out, size_t out_cap, const struct trampoline_target *t);

#endif
