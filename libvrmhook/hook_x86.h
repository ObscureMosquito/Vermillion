//
//  hook_x86.h
//  Vermillion
//
//  Created by Requis on 26/12/26.
//

#ifndef VERMILLION_HOOK_X86_H
#define VERMILLION_HOOK_X86_H

#include <stddef.h>
#include <stdint.h>

#include "relay.h"

struct reach reach_of(const uint8_t *code, size_t size, uint64_t from);

#endif
