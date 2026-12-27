//
//  loader.h
//  Vermillion
//
//  Created by Requis on 18/12/26.
//

#ifndef VERMILLION_LOADER_H
#define VERMILLION_LOADER_H

#include <stdint.h>

#define VRM_INJECT_MAGIC "VRMP"
#define VRM_INJECT_MAX 64
#define VRM_LOADER_ENTRY "vermillion_start"
#define VRM_POLICY_NAME "com.skyglow.vermillion"

enum {
    VRM_SIGNAL_LIFT = 1,
    VRM_SIGNAL_RESTORE = 2,
    VRM_SIGNAL_LOG = 3
};

struct payload {
    char magic[4];
    uint32_t count;
    uint32_t total_size;
};

#endif
