//
//  targetmem.h
//  Vermillion
//
//  Created by Requis on 15/12/26.
//

#ifndef VERMILLION_TARGETMEM_H
#define VERMILLION_TARGETMEM_H

#include <mach/boolean.h>
#include <mach/mach_types.h>
#include <mach/vm_types.h>

boolean_t targetmem_alloc(vm_map_t map, mach_vm_address_t addr, vm_size_t size);
boolean_t targetmem_make_exec(vm_map_t map, mach_vm_address_t addr, vm_size_t size);
void targetmem_free(vm_map_t map, mach_vm_address_t addr, vm_size_t size);

#endif
