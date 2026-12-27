//
//  coderef.c
//  Vermillion
//
//  Created by Requis on 24/12/26.
//

#if __x86_64__

#include "platform/shared/coderef/coderef.h"
#include "platform/x86_64/x86asm/x86asm.h"

#define SCAN_BYTES 768

size_t coderef_collect(const void *function, uint64_t *out, size_t cap) {
    const uint8_t *code = function;
    size_t count = 0;
    size_t at = 0;

    while (at < SCAN_BYTES && count < cap) {
        uint64_t target;
        size_t len = x86_decode_ref(code + at, (uint64_t)(code + at), &target);

        if (len == 0) {
            break;
        }

        if (target != 0) {
            out[count++] = target;
        }

        at += len;
    }

    return count;
}

#endif
