//
//  kwrite.h
//  Vermillion
//
//  Created by Requis on 13/12/26.
//

#ifndef VERMILLION_KWRITE_H
#define VERMILLION_KWRITE_H

#include <mach/mach_types.h>
#include <mach/vm_types.h>
#include <mach/boolean.h>
#include <sys/types.h>
#include <stdint.h>

boolean_t kwrite_exec(task_t task, uint64_t dest_va, const void *buf, size_t len);

#endif
