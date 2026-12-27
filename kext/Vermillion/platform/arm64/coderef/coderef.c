//
//  coderef.c
//  Vermillion
//
//  Created by Requis on 24/12/26.
//

#if __arm64__

#include <mach/boolean.h>
#include <ptrauth.h>

#include "platform/shared/coderef/coderef.h"
#include "platform/arm64/arm64asm/arm64asm.h"

#define SCAN_WORDS 256
#define ADRP_PAGE_SIZE 4096u

static uint64_t adrp_page(uint32_t insn, uint64_t pc) {
    uint64_t imm = (((insn >> 5) & 0x7FFFFu) << 2) | ((insn >> 29) & 0x3u);

    return (pc & ~(uint64_t)(ADRP_PAGE_SIZE - 1)) + (uint64_t)sign_extend(imm, 21) * ADRP_PAGE_SIZE;
}

static boolean_t page_offset(uint32_t insn, uint32_t *offset) {
    uint32_t imm = (insn >> 10) & 0xFFFu;

    if ((insn & 0xFFC00000u) == 0x91000000u) {
        *offset = imm;

        return TRUE;
    }

    if ((insn & 0x3F000000u) == 0x39000000u) {
        *offset = imm << (insn >> 30);

        return *offset < ADRP_PAGE_SIZE;
    }

    return FALSE;
}

size_t coderef_collect(const void *function, uint64_t *out, size_t cap) {
    const uint32_t *code = ptrauth_strip(function, ptrauth_key_function_pointer);
    uint64_t pages[32] = {0};
    size_t count = 0;

    for (size_t i = 0; i < SCAN_WORDS && count < cap; i++) {
        uint32_t offset;

        if ((code[i] & 0x9F000000u) == 0x90000000u) {
            pages[code[i] & 31u] = adrp_page(code[i], (uint64_t)&code[i]);
            continue;
        }

        uint64_t page = pages[(code[i] >> 5) & 31u];

        if (page != 0 && page_offset(code[i], &offset)) {
            out[count++] = page + offset;
        }
    }

    return count;
}

#endif
