//
//  entrypoint.h
//  Vermillion
//
//  Created by Requis on 14/12/26.
//

#ifndef VERMILLION_ENTRYPOINT_H
#define VERMILLION_ENTRYPOINT_H

#include <mach/boolean.h>
#include <mach/mach_types.h>
#include <mach/vm_types.h>

#include "platform/trampoline.h"

struct mach_header;

struct entrypoint {
    mach_vm_address_t va;
    mach_vm_address_t field_va;
    uint64_t field_bias;
    size_t field_size;
    mach_vm_address_t spare_va;
    mach_vm_address_t spare_end;
    mach_vm_address_t uuid_va;
};

boolean_t entrypoint_find(task_t task, mach_vm_address_t base, const struct mach_header *mh, const struct trampoline_ops *tramp, struct entrypoint *ep);
boolean_t entrypoint_redirect(task_t task, const struct entrypoint *ep, mach_vm_address_t new_va);
boolean_t entrypoint_change_uuid(task_t task, const struct entrypoint *ep);

#endif
