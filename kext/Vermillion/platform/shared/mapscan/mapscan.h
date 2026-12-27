//
//  mapscan.h
//  Vermillion
//
//  Created by Requis on 16/12/26.
//

#ifndef VERMILLION_MAPSCAN_H
#define VERMILLION_MAPSCAN_H

#include <mach/boolean.h>
#include <mach/mach_types.h>
#include <mach/vm_types.h>
#include <stddef.h>

struct mach_header;

mach_vm_address_t mapscan_main_image(task_t task, struct mach_header *mh);
mach_vm_address_t mapscan_dylinker(task_t task);
mach_vm_address_t mapscan_shared_cache(task_t task);
boolean_t mapscan_is_shared(task_t task, mach_vm_address_t cache_base, mach_vm_address_t va, mach_vm_size_t size);
boolean_t mapscan_read_shared(task_t task, mach_vm_address_t cache_base, mach_vm_address_t va, void *buf, size_t len);
mach_vm_address_t mapscan_gap_after(task_t task, mach_vm_address_t va, mach_vm_size_t size);

#endif
