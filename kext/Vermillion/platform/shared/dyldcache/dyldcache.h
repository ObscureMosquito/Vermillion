//
//  dyldcache.h
//  Vermillion
//
//  Created by Requis on 15/12/26.
//

#ifndef VERMILLION_DYLDCACHE_H
#define VERMILLION_DYLDCACHE_H

#include <mach/boolean.h>
#include <mach/mach_types.h>
#include <mach/vm_types.h>
#include <stdint.h>

#include "platform/shared/dyldcache/dyldcache_format.h"

#define DYLDCACHE_KEY_SIZE (offsetof(struct dyld_cache_header, uuid) + sizeof(((struct dyld_cache_header *)0)->uuid))

boolean_t dyldcache_key(task_t task, mach_vm_address_t cache_base, uint8_t key[DYLDCACHE_KEY_SIZE]);
mach_vm_address_t dyldcache_find_image(task_t task, mach_vm_address_t cache_base, const char *path);

#endif
