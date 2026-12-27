//
//  trampoline.c
//  Vermillion
//
//  Created by Requis on 19/12/26.
//

#include <stddef.h>
#include <mach/machine.h>

#include "platform/trampoline.h"

static const struct trampoline_ops g_arm64 = {
    .max_displaced = TRAMPOLINE_ARM64_MAX_DISPLACED_BYTES,
    .entry_jump = TRAMPOLINE_ARM64_ENTRY_JUMP_BYTES,
    .thread_flavor = TRAMPOLINE_ARM64_THREAD_FLAVOR,
    .thread_pc_offset = TRAMPOLINE_ARM64_THREAD_PC_OFFSET,
    .thread_pc_size = TRAMPOLINE_ARM64_THREAD_PC_SIZE,
    .jump = trampoline_arm64_jump,
    .displaced = trampoline_arm64_displaced,
    .build = trampoline_arm64_build,
};

static const struct trampoline_ops g_i386 = {
    .max_displaced = TRAMPOLINE_I386_MAX_DISPLACED_BYTES,
    .entry_jump = TRAMPOLINE_I386_ENTRY_JUMP_BYTES,
    .thread_flavor = TRAMPOLINE_I386_THREAD_FLAVOR,
    .thread_pc_offset = TRAMPOLINE_I386_THREAD_PC_OFFSET,
    .thread_pc_size = TRAMPOLINE_I386_THREAD_PC_SIZE,
    .jump = trampoline_i386_jump,
    .displaced = trampoline_i386_displaced,
    .build = trampoline_i386_build,
};

static const struct trampoline_ops g_x86_64 = {
    .max_displaced = TRAMPOLINE_X86_64_MAX_DISPLACED_BYTES,
    .entry_jump = TRAMPOLINE_X86_64_ENTRY_JUMP_BYTES,
    .thread_flavor = TRAMPOLINE_X86_64_THREAD_FLAVOR,
    .thread_pc_offset = TRAMPOLINE_X86_64_THREAD_PC_OFFSET,
    .thread_pc_size = TRAMPOLINE_X86_64_THREAD_PC_SIZE,
    .jump = trampoline_x86_64_jump,
    .displaced = trampoline_x86_64_displaced,
    .build = trampoline_x86_64_build,
};

const struct trampoline_ops *trampoline_for_cputype(cpu_type_t cputype) {
    if (cputype == CPU_TYPE_ARM64) {

        return &g_arm64;
    }

    if (cputype == CPU_TYPE_X86_64) {

        return &g_x86_64;
    }

    if (cputype == CPU_TYPE_I386) {

        return &g_i386;
    }

    return NULL;
}
