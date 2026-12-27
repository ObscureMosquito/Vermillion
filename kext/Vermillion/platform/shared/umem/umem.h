//
//  umem.h
//  Vermillion
//
//  Created by Requis on 20/12/26.
//

#ifndef VERMILLION_UMEM_H
#define VERMILLION_UMEM_H

#include <sys/cdefs.h>
#include <sys/types.h>
#include <mach/boolean.h>
#include <mach/mach_types.h>
#include <mach/vm_types.h>

__BEGIN_DECLS

vm_map_t get_task_map(task_t task);
boolean_t umem_read(task_t task, mach_vm_address_t va, void *buf, size_t len);
boolean_t umem_write(task_t task, mach_vm_address_t va, const void *buf, size_t len);

__END_DECLS

#endif
