//
//  policylist.c
//  Vermillion
//
//  Created by Requis on 24/12/26.
//

#include <mach/vm_param.h>
#include <mach/vm_types.h>

#include "platform/shared/policylist/policylist.h"
#include "platform/shared/coderef/coderef.h"

#define REFS_MAX 64
#define POLICIES_MAX 512u

struct policy_list {
    uint32_t numloaded;
    uint32_t max;
    uint32_t maxindex;
    uint32_t staticmax;
    uint32_t chunks;
    uint32_t freehint;
    const struct mac_policy_conf *const *entries;
};

struct pmap;

static const struct policy_list *g_list;
static mac_policy_handle_t g_own_handle;

extern struct pmap *kernel_pmap;
extern ppnum_t pmap_find_phys(struct pmap *pmap, addr64_t va);

static boolean_t readable(uint64_t va, size_t size) {
    if ((va & (sizeof(uint64_t) - 1)) != 0 || va + size < va) {

        return FALSE;
    }

    for (uint64_t page = va & ~(uint64_t)PAGE_MASK; page < va + size; page += PAGE_SIZE) {
        if (pmap_find_phys(kernel_pmap, page) == 0) {

            return FALSE;
        }
    }

    return TRUE;
}

static boolean_t is_policy_list(uint64_t va, const struct mac_policy_conf *own, mac_policy_handle_t own_handle) {
    if (!readable(va, sizeof(struct policy_list))) {

        return FALSE;
    }

    const struct policy_list *list = (const struct policy_list *)va;

    if (list->max > POLICIES_MAX || list->maxindex >= list->max || own_handle > list->maxindex || list->numloaded > list->max) {

        return FALSE;
    }

    return readable((uint64_t)list->entries, (list->maxindex + 1) * sizeof(*list->entries)) && list->entries[own_handle] == own;
}

static const struct policy_list *find_list(const struct mac_policy_conf *own, mac_policy_handle_t own_handle) {
    uint64_t refs[REFS_MAX];
    size_t count = coderef_collect((const void *)mac_policy_register, refs, REFS_MAX);

    for (size_t i = 0; i < count; i++) {
        for (size_t field = 0; field <= offsetof(struct policy_list, entries); field += sizeof(uint32_t)) {
            if (is_policy_list(refs[i] - field, own, own_handle)) {

                return (const struct policy_list *)(refs[i] - field);
            }
        }
    }

    return NULL;
}

void policylist_init(const struct mac_policy_conf *own, mac_policy_handle_t own_handle) {
    g_list = find_list(own, own_handle);
    g_own_handle = own_handle;
}

const struct mac_policy_conf *policylist_find_earlier(policy_test_t test) {
    if (g_list == NULL) {

        return NULL;
    }

    for (mac_policy_handle_t i = 0; i < g_own_handle; i++) {
        const struct mac_policy_conf *policy = g_list->entries[i];

        if (policy != NULL && test(policy)) {

            return policy;
        }
    }

    return NULL;
}
