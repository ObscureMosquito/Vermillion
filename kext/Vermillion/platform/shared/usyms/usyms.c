//
//  usyms.c
//  Vermillion
//
//  Created by Requis on 15/12/26.
//

#include <mach-o/loader.h>

#include "platform/shared/usyms/usyms.h"
#include "shared/vrmlog.h"

static uint64_t read_uleb128(const uint8_t **pp, const uint8_t *end, boolean_t *ok) {
    uint64_t result = 0;
    int bit = 0;
    const uint8_t *p = *pp;
    uint8_t byte;

    do {
        if (p == end || bit > 63) {
            *ok = FALSE;
            *pp = p;

            return 0;
        }

        byte = *p++;
        result |= ((uint64_t)(byte & 0x7f)) << bit;
        bit += 7;
    } while (byte & 0x80);

    *pp = p;

    return result;
}

static const uint8_t *trie_walk(const uint8_t *start, const uint8_t *end, const char *symbol) {
    uint32_t visited[128];
    uint32_t visited_count = 0;
    visited[visited_count++] = 0;

    const uint8_t *p = start;

    while (p < end) {
        boolean_t ok = TRUE;
        uint64_t terminal_size = *p++;

        if (terminal_size > 127) {
            --p;
            terminal_size = read_uleb128(&p, end, &ok);

            if (!ok) {

                return NULL;
            }
        }

        if (*symbol == '\0' && terminal_size != 0) {

            return p;
        }

        if (terminal_size >= (uint64_t)(end - p)) {

            return NULL;
        }

        const uint8_t *children = p + terminal_size;
        uint8_t children_remaining = *children++;
        p = children;
        uint64_t node_offset = 0;

        for (; children_remaining > 0; --children_remaining) {
            const char *ss = symbol;
            boolean_t wrong_edge = FALSE;

            if (p >= end) {

                return NULL;
            }

            char c = *p;

            while (c != '\0') {
                if (!wrong_edge) {
                    if (c != *ss) {
                        wrong_edge = TRUE;
                    }

                    ++ss;
                }

                ++p;

                if (p >= end) {

                    return NULL;
                }

                c = *p;
            }

            if (wrong_edge) {
                ++p;

                if (p >= end) {

                    return NULL;
                }

                while ((*p & 0x80) != 0) {
                    ++p;

                    if (p >= end) {

                        return NULL;
                    }
                }

                ++p;

                if (p > end) {

                    return NULL;
                }
            } else {
                ++p;
                node_offset = read_uleb128(&p, end, &ok);

                if (!ok || node_offset == 0 || node_offset > (uint64_t)(end - start)) {

                    return NULL;
                }

                symbol = ss;
                break;
            }
        }

        if (node_offset != 0) {
            for (uint32_t i = 0; i < visited_count; i++) {
                if (visited[i] == node_offset) {

                    return NULL;
                }
            }

            if (visited_count >= 128) {

                return NULL;
            }

            visited[visited_count++] = (uint32_t)node_offset;
            p = &start[node_offset];
        } else {
            p = end;
        }
    }

    return NULL;
}

boolean_t usyms_find_export(const uint8_t *buf, size_t size, const char *symbol, uint64_t *out) {
    const uint8_t *node = trie_walk(buf, buf + size, symbol);

    if (node == NULL) {
        VRMLOG("usyms: %s not in export trie.", symbol);

        return FALSE;
    }

    const uint8_t *p = node;
    boolean_t ok = TRUE;
    uint64_t flags = read_uleb128(&p, buf + size, &ok);

    if (!ok) {
        VRMLOG("usyms: malformed terminal for %s.", symbol);

        return FALSE;
    }

    if (flags & EXPORT_SYMBOL_FLAGS_REEXPORT) {
        VRMLOG("usyms: %s is a re-export (unhandled).", symbol);

        return FALSE;
    }

    uint64_t value = read_uleb128(&p, buf + size, &ok);

    if (!ok) {
        VRMLOG("usyms: malformed terminal value for %s.", symbol);

        return FALSE;
    }

    *out = value;

    return TRUE;
}
