//
//  umacho.h
//  Vermillion
//
//  Created by Requis on 15/12/26.
//

#ifndef VERMILLION_UMACHO_H
#define VERMILLION_UMACHO_H

#include <mach/boolean.h>
#include <mach/mach_types.h>
#include <mach/vm_types.h>
#include <stdint.h>

#include "platform/shared/machcmds/machcmds.h"

struct umacho_segment {
    char name[16];
    uint64_t vmaddr;
    uint64_t fileoff;
    boolean_t is64;
};

boolean_t umacho_walk(task_t task, mach_vm_address_t image_base, machcmds_step_fn step, void *ctx);
boolean_t umacho_segment(const struct load_command *cmd, struct umacho_segment *seg);
boolean_t umacho_find_shared_exports(task_t task, mach_vm_address_t cache_base, mach_vm_address_t image_base, mach_vm_address_t *trie_va, uint32_t *trie_size);
boolean_t umacho_find_uuid(task_t task, mach_vm_address_t image_base, uint8_t uuid[16]);

#endif
