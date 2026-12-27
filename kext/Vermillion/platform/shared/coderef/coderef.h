//
//  coderef.h
//  Vermillion
//
//  Created by Requis on 24/12/26.
//

#ifndef VERMILLION_CODEREF_H
#define VERMILLION_CODEREF_H

#include <stddef.h>
#include <stdint.h>

size_t coderef_collect(const void *function, uint64_t *out, size_t cap);

#endif
