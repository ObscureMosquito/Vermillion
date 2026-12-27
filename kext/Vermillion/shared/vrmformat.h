//
//  vrmformat.h
//  Vermillion
//
//  Created by Requis on 17/12/26.
//

#ifndef VERMILLION_VRMFORMAT_H
#define VERMILLION_VRMFORMAT_H

#include <stdint.h>

#define VRM_MAGIC "VR2"
#define VRM_MAX_SIZE (4u * 1024 * 1024)
#define VRM_MAX_RULES 65536u

enum {
    VRM_MATCH_EXEC_PATH = 0,
    VRM_MATCH_EXEC_NAME = 1,
    VRM_MATCH_DYLIB_PATH = 2,
    VRM_MATCH_DYLIB_NAME = 3
};

enum {
    VRM_RULE_UNSANDBOX = 1
};

struct vrm_header {
    char magic[4];
    uint32_t rule_count;
    uint32_t tweak_ref_count;
    uint32_t strtab_len;
};

struct vrm_rule {
    uint32_t str_off;
    uint32_t tweak_first;
    uint32_t tweak_count;
    uint32_t kind;
    uint32_t flags;
};

#endif
