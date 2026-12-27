//
//  sysdyld.h
//  Vermillion
//
//  Created by Requis on 25/12/26.
//

#ifndef VERMILLION_SYSDYLD_H
#define VERMILLION_SYSDYLD_H

#include <mach/boolean.h>
#include <mach/machine.h>
#include <stdint.h>

#define SYSDYLD_UUID_SIZE 16

struct sysdyld {
    uint8_t uuid[SYSDYLD_UUID_SIZE];
    uint64_t dlopen_off;
    uint64_t dlsym_off;
};

boolean_t sysdyld_read(cpu_type_t cputype, struct sysdyld *out);

#endif
