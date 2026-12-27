//
//  relay.h
//  Vermillion
//
//  Created by Requis on 26/12/26.
//

#ifndef VERMILLION_RELAY_H
#define VERMILLION_RELAY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define RELAY_BYTES 128

struct reach {
    uint64_t near;
    uint64_t lowest;
    uint64_t highest;
};

struct reach reach_around(uint64_t address, uint64_t range);
void reach_also(struct reach *reach, uint64_t address, uint64_t range);
bool claim_page(uint64_t page);
void *relay_reserve(const struct reach *reach);
bool relay_write(void *place, const void *code, size_t size);

#endif
