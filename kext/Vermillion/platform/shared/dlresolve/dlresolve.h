//
//  dlresolve.h
//  Vermillion
//
//  Created by Requis on 14/12/26.
//

#ifndef VERMILLION_DLRESOLVE_H
#define VERMILLION_DLRESOLVE_H

#include <mach/boolean.h>
#include <mach/mach_types.h>
#include <mach/machine.h>
#include <stdint.h>

struct dlresolve_functions {
    uint64_t dlopen_va;
    uint64_t dlsym_va;
};

void dlresolve_init(void);
boolean_t dlresolve_lookup(task_t task, cpu_type_t cputype, struct dlresolve_functions *out);

#endif
