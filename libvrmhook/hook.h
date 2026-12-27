//
//  hook.h
//  Vermillion
//
//  Created by Requis on 26/12/26.
//

#ifndef VERMILLION_HOOK_H
#define VERMILLION_HOOK_H

#include <stdbool.h>
#include <stddef.h>

#include "image.h"

bool can_overwrite(const struct function *function, uintptr_t target, size_t size);
bool jumps_inside(const struct function *function, uintptr_t target, size_t size);
bool install_patch(const struct function *function, void *target, const void *data, size_t size, bool whole, void *original, void **result);
void hook_function(void *target, void *replace, const struct function *function, void **result);

#endif
