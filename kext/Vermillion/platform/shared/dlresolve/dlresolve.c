//
//  dlresolve.c
//  Vermillion
//
//  Created by Requis on 14/12/26.
//

#include <stdint.h>
#include <string.h>
#include <libkern/libkern.h>
#include <kern/locks.h>
#include <IOKit/IOLib.h>

#include "platform/shared/dlresolve/dlresolve.h"
#include "platform/shared/dyldcache/dyldcache.h"
#include "platform/shared/mapscan/mapscan.h"
#include "platform/shared/osver/osver.h"
#include "platform/shared/sysdyld/sysdyld.h"
#include "platform/shared/umacho/umacho.h"
#include "platform/shared/usyms/usyms.h"
#include "shared/vrmlog.h"

#define DYLD_LIBDYLD_PATH "/usr/lib/system/libdyld.dylib"
#define RESOLVED_SLOTS 8

struct resolved {
    boolean_t used;
    uint8_t key[DYLDCACHE_KEY_SIZE];
    mach_vm_address_t base;
    uint64_t dlopen_off;
    uint64_t dlsym_off;
};

static struct resolved g_from_cache[RESOLVED_SLOTS];
static struct resolved g_from_dyld[RESOLVED_SLOTS];
static lck_grp_t *g_grp;
static lck_mtx_t *g_lock;

static uint32_t used_count(const struct resolved *table) {
    uint32_t count = 0;

    while (count < RESOLVED_SLOTS && __atomic_load_n(&table[count].used, __ATOMIC_ACQUIRE)) {
        count++;
    }

    return count;
}

static const struct resolved *find_key(const struct resolved *table, const uint8_t *key) {
    uint32_t count = used_count(table);

    for (uint32_t i = 0; i < count; i++) {
        if (memcmp(table[i].key, key, sizeof(table[i].key)) == 0) {

            return &table[i];
        }
    }

    return NULL;
}

static void store(struct resolved *table, const struct resolved *new) {
    lck_mtx_lock(g_lock);

    uint32_t count = used_count(table);

    if (count < RESOLVED_SLOTS && find_key(table, new->key) == NULL) {
        memcpy(table[count].key, new->key, sizeof(new->key));
        table[count].base = new->base;
        table[count].dlopen_off = new->dlopen_off;
        table[count].dlsym_off = new->dlsym_off;
        __atomic_store_n(&table[count].used, TRUE, __ATOMIC_RELEASE);
    }

    lck_mtx_unlock(g_lock);
}

static void set_functions(struct dlresolve_functions *out, mach_vm_address_t base, const struct resolved *from) {
    out->dlopen_va = base + from->dlopen_off;
    out->dlsym_va = base + from->dlsym_off;
}

static boolean_t cache_exports(task_t task, mach_vm_address_t cache_base, uint64_t *dlopen_off, uint64_t *dlsym_off) {
    mach_vm_address_t libdyld = dyldcache_find_image(task, cache_base, DYLD_LIBDYLD_PATH);

    if (libdyld == 0) {
        VRMLOG("dlresolve: libdyld not found in cache.");

        return FALSE;
    }

    mach_vm_address_t trie_va = 0;
    uint32_t trie_size = 0;

    if (!umacho_find_shared_exports(task, cache_base, libdyld, &trie_va, &trie_size)) {
        VRMLOG("dlresolve: libdyld has no usable exports trie.");

        return FALSE;
    }

    uint8_t *buf = IOMalloc(trie_size);

    if (buf == NULL) {
        VRMLOG("dlresolve: trie alloc failed (size=%u).", trie_size);

        return FALSE;
    }

    if (!mapscan_read_shared(task, cache_base, trie_va, buf, trie_size)) {
        IOFree(buf, trie_size);
        VRMLOG("dlresolve: trie read failed at 0x%llx.", (uint64_t)trie_va);

        return FALSE;
    }

    uint64_t dlopen_value = 0;
    uint64_t dlsym_value = 0;
    boolean_t found = usyms_find_export(buf, trie_size, "_dlopen", &dlopen_value) && usyms_find_export(buf, trie_size, "_dlsym", &dlsym_value);

    IOFree(buf, trie_size);

    if (!found) {
        VRMLOG("dlresolve: dlopen or dlsym not exported by libdyld.");

        return FALSE;
    }

    *dlopen_off = libdyld - cache_base + dlopen_value;
    *dlsym_off = libdyld - cache_base + dlsym_value;

    return TRUE;
}

static const struct resolved *find_mapped(task_t task) {
    uint32_t count = used_count(g_from_cache);

    for (uint32_t i = 0; i < count; i++) {
        uint8_t key[DYLDCACHE_KEY_SIZE];

        if (dyldcache_key(task, g_from_cache[i].base, key) && memcmp(g_from_cache[i].key, key, sizeof(key)) == 0) {

            return &g_from_cache[i];
        }
    }

    return NULL;
}

static boolean_t resolve_from_cache(task_t task, struct dlresolve_functions *out) {
    const struct resolved *known = find_mapped(task);

    if (known != NULL) {
        set_functions(out, known->base, known);

        return TRUE;
    }

    struct resolved new = { .base = mapscan_shared_cache(task) };

    if (new.base == 0 || !dyldcache_key(task, new.base, new.key)) {

        return FALSE;
    }

    known = find_key(g_from_cache, new.key);

    if (known != NULL) {
        set_functions(out, new.base, known);

        return TRUE;
    }

    if (!cache_exports(task, new.base, &new.dlopen_off, &new.dlsym_off)) {

        return FALSE;
    }

    store(g_from_cache, &new);
    set_functions(out, new.base, &new);

    return TRUE;
}

static boolean_t resolve_from_dyld(task_t task, cpu_type_t cputype, struct dlresolve_functions *out) {
    struct resolved new = { .base = mapscan_dylinker(task) };

    if (new.base == 0 || !umacho_find_uuid(task, new.base, new.key)) {

        return FALSE;
    }

    const struct resolved *known = find_key(g_from_dyld, new.key);

    if (known != NULL) {
        set_functions(out, new.base, known);

        return TRUE;
    }

    struct sysdyld dyld;

    if (!sysdyld_read(cputype, &dyld) || memcmp(dyld.uuid, new.key, sizeof(dyld.uuid)) != 0) {

        return FALSE;
    }

    new.dlopen_off = dyld.dlopen_off;
    new.dlsym_off = dyld.dlsym_off;
    store(g_from_dyld, &new);
    set_functions(out, new.base, &new);

    return TRUE;
}

void dlresolve_init(void) {
    g_grp = lck_grp_alloc_init("vermillion.dlresolve", LCK_GRP_ATTR_NULL);
    g_lock = lck_mtx_alloc_init(g_grp, LCK_ATTR_NULL);
}

boolean_t dlresolve_lookup(task_t task, cpu_type_t cputype, struct dlresolve_functions *out) {
    if (osver_dyld2_only()) {

        return resolve_from_dyld(task, cputype, out) || resolve_from_cache(task, out);
    }

    return resolve_from_cache(task, out) || (osver_dyld_has_dlopen() && resolve_from_dyld(task, cputype, out));
}
