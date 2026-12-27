//
//  trampoline.h
//  Vermillion
//
//  Created by Requis on 13/12/26.
//

#ifndef VERMILLION_TRAMPOLINE_H
#define VERMILLION_TRAMPOLINE_H

#include <stddef.h>
#include <stdint.h>
#include <mach/machine.h>

#include "platform/arm64/trampoline/trampoline_arch.h"
#include "platform/i386/trampoline/trampoline_arch.h"
#include "platform/x86_64/trampoline/trampoline_arch.h"

#define TRAMPOLINE_MAX_JUMP_BYTES 16
#define TRAMPOLINE_MAX(a, b) ((a) > (b) ? (a) : (b))
#define TRAMPOLINE_MAX_DISPLACED_BYTES TRAMPOLINE_MAX(TRAMPOLINE_ARM64_MAX_DISPLACED_BYTES, TRAMPOLINE_MAX(TRAMPOLINE_X86_64_MAX_DISPLACED_BYTES, TRAMPOLINE_I386_MAX_DISPLACED_BYTES))

struct trampoline_ops {
    size_t max_displaced;
    size_t entry_jump;
    uint32_t thread_flavor;
    uint32_t thread_pc_offset;
    uint32_t thread_pc_size;
    size_t (*jump)(void *out, uint64_t from, uint64_t to);
    size_t (*displaced)(const uint8_t *orig, uint64_t ep_va);
    size_t (*build)(void *out, size_t out_cap, const struct trampoline_target *t);
};

const struct trampoline_ops *trampoline_for_cputype(cpu_type_t cputype);

#endif
