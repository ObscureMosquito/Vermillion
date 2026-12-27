//
//  loader.c
//  Vermillion
//
//  Created by Requis on 18/12/26.
//

#include <stdint.h>
#include <string.h>
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>

#include "loader.h"

#define PAYLOAD_SIZE_MAX (sizeof(struct payload) + VRM_INJECT_MAX * PATH_MAX)
#define HOOK_LIBRARY "libvrmhook.dylib"

extern int __mac_syscall(const char *policy, int call, const void *arg);

static void load(const char *path, int mode) {
    if (dlopen(path, mode) == NULL) {
        (void)__mac_syscall(VRM_POLICY_NAME, VRM_SIGNAL_LOG, dlerror());
    }
}

static void load_hook_library(void) {
    Dl_info self;
    char path[PATH_MAX];

    if (dladdr((const void *)load_hook_library, &self) == 0) {

        return;
    }

    const char *slash = strrchr(self.dli_fname, '/');

    if (slash == NULL) {

        return;
    }

    (void)snprintf(path, sizeof(path), "%.*s/" HOOK_LIBRARY, (int)(slash - self.dli_fname), self.dli_fname);
    load(path, RTLD_LAZY);
}

__attribute__((visibility("default")))
void vermillion_start(const struct payload *p) {
    static int ran = 0;

    if (ran || p == NULL) {

        return;
    }

    ran = 1;

    if (memcmp(p->magic, VRM_INJECT_MAGIC, sizeof(p->magic)) != 0) {

        return;
    }

    if (p->count == 0 || p->count > VRM_INJECT_MAX || p->total_size < sizeof(struct payload) || p->total_size > PAYLOAD_SIZE_MAX) {

        return;
    }

    load_hook_library();

    const char *cur = (const char *)p + sizeof(struct payload);
    const char *end = (const char *)p + p->total_size;

    for (uint32_t i = 0; i < p->count && cur < end; i++) {
        size_t avail = (size_t)(end - cur);
        size_t len = strnlen(cur, avail);

        if (len == 0 || len == avail) {
            break;
        }

        load(cur, RTLD_NOW);
        cur += len + 1;
    }

    (void)dlerror();
    errno = 0;
}
