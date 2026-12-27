//
//  targetmem.c
//  Vermillion
//
//  Created by Requis on 15/12/26.
//

#include <stdint.h>
#include <mach/kern_return.h>
#include <mach/vm_map.h>
#include <mach/vm_prot.h>
#include <mach/vm_statistics.h>

#include "platform/shared/targetmem/targetmem.h"
#include "shared/vrmlog.h"

boolean_t targetmem_alloc(vm_map_t map, mach_vm_address_t addr, vm_size_t size) {
    vm_address_t start = (vm_address_t)addr;
    kern_return_t kr = vm_allocate(map, &start, size, VM_FLAGS_FIXED);

    if (kr != KERN_SUCCESS) {
        VRMLOG("targetmem: vm_allocate failed=%d at 0x%llx (size=%lu).", kr, (uint64_t)addr, (unsigned long)size);

        return FALSE;
    }

    return TRUE;
}

boolean_t targetmem_make_exec(vm_map_t map, mach_vm_address_t addr, vm_size_t size) {
    kern_return_t kr = vm_protect(map, (vm_address_t)addr, size, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);

    if (kr != KERN_SUCCESS) {
        VRMLOG("targetmem: vm_protect RX failed=%d at 0x%llx.", kr, (uint64_t)addr);

        return FALSE;
    }

    return TRUE;
}

void targetmem_free(vm_map_t map, mach_vm_address_t addr, vm_size_t size) {
    (void)vm_deallocate(map, (vm_address_t)addr, size);
}
