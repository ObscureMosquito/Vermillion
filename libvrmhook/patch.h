//
//  patch.h
//  Vermillion
//
//  Created by Requis on 26/12/26.
//

#ifndef VERMILLION_PATCH_H
#define VERMILLION_PATCH_H

#include <stdbool.h>
#include <stddef.h>

#include <mach/mach.h>

bool is_translated(void);
size_t protection_span(const void *target, size_t size, vm_prot_t *prot);
bool patch_memory(void *target, const void *data, size_t size, bool whole, bool generated);
bool patch_own(void *target, const void *data, size_t size);

#endif
