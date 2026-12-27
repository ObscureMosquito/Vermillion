//
//  inject.h
//  Vermillion
//
//  Created by Requis on 13/12/26.
//

#ifndef VERMILLION_INJECT_H
#define VERMILLION_INJECT_H

#include <mach/boolean.h>
#include <mach/mach_types.h>
#include <mach/machine.h>
#include <mach/vm_types.h>
#include <stdint.h>

struct inject_slots {
    mach_vm_address_t va;
    cpu_type_t cputype;
    boolean_t filled;
};

boolean_t inject_proc(task_t task, int pid, const char *loader_path, const void *payload, uint32_t payload_size, struct inject_slots *slots);
boolean_t inject_fill_slots(task_t task, int pid, struct inject_slots *slots);

#endif
