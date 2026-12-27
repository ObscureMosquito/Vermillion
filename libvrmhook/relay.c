//
//  relay.c
//  Vermillion
//
//  Created by Requis on 26/12/26.
//

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <pthread.h>

#include "relay.h"
#include "patch.h"

struct relay_page {
    uintptr_t address;
    size_t used;
    struct relay_page *next;
};

struct region {
    uint64_t start;
    uint64_t end;
    bool is_submap;
    bool is_filler;
};

static struct relay_page *relay_pages = NULL;
static pthread_mutex_t relay_lock = PTHREAD_MUTEX_INITIALIZER;

struct reach reach_around(uint64_t address, uint64_t range) {
    uint64_t lowest = address > range ? address - range : 0;
    uint64_t highest = address < UINT64_MAX - range ? address + range : UINT64_MAX;

    return (struct reach){ .near = address, .lowest = lowest, .highest = highest };
}

void reach_also(struct reach *reach, uint64_t address, uint64_t range) {
    struct reach other = reach_around(address, range);

    reach->lowest = other.lowest > reach->lowest ? other.lowest : reach->lowest;
    reach->highest = other.highest < reach->highest ? other.highest : reach->highest;
}

static bool find_region(uint64_t from, natural_t depth, struct region *region) {
    mach_vm_address_t address = from;
    mach_vm_size_t size = 0;
    struct vm_region_submap_short_info_64 info;
    mach_msg_type_number_t count = VM_REGION_SUBMAP_SHORT_INFO_COUNT_64;

    if (mach_vm_region_recurse(mach_task_self(), &address, &size, &depth, (vm_region_recurse_info_t)&info, &count) != KERN_SUCCESS) {

        return false;
    }

    bool is_filler = depth > 0 && info.max_protection == VM_PROT_NONE;

    *region = (struct region){ .start = address, .end = address + size, .is_submap = info.is_submap, .is_filler = is_filler };

    return true;
}

static bool is_free(uint64_t page, struct region *region) {
    return !find_region(page, UINT32_MAX, region) || region->is_filler || region->start > page;
}

static bool is_shared_hole(uint64_t page) {
    struct region region;

    return find_region(page, 0, &region) && region.is_submap && region.start <= page && is_free(page, &region);
}

static kern_return_t take_page(uint64_t page) {
    mach_port_t task = mach_task_self();
    mach_vm_address_t address = page;
    kern_return_t kr = mach_vm_allocate(task, &address, vm_page_size, VM_FLAGS_FIXED);

    if (kr == KERN_NO_SPACE && is_shared_hole(page)) {
        kr = mach_vm_allocate(task, &address, vm_page_size, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE);
    }

    return kr == KERN_SUCCESS ? mach_vm_protect(task, page, vm_page_size, FALSE, VM_PROT_READ | VM_PROT_EXECUTE) : kr;
}

bool claim_page(uint64_t page) {
    return take_page(page) == KERN_SUCCESS;
}

static uint64_t free_below(uint64_t page, uint64_t lowest) {
    struct region region;

    while (!is_free(page, &region)) {
        if (region.start <= lowest) {

            return 0;
        }

        page = region.start - vm_page_size;
    }

    return page;
}

static uint64_t free_above(uint64_t page, uint64_t highest) {
    struct region region;

    while (!is_free(page, &region)) {
        if (region.end >= highest) {

            return 0;
        }

        page = region.end;
    }

    return page;
}

static uint64_t claim_near(const struct reach *reach) {
    uint64_t page_mask = vm_page_size - 1;
    uint64_t lowest = (reach->lowest + page_mask) & ~page_mask;
    uint64_t highest = reach->highest & ~page_mask;
    uint64_t center = reach->near & ~page_mask;

    if (lowest >= highest) {

        return 0;
    }

    uint64_t low = center >= lowest ? free_below(center < highest ? center : highest - vm_page_size, lowest) : 0;
    uint64_t high = center < highest ? free_above(center > lowest ? center : lowest, highest) : 0;

    while (low != 0 || high != 0) {
        bool use_low = low != 0 && (high == 0 || center - low < high - center);
        uint64_t page = use_low ? low : high;

        kern_return_t kr = take_page(page);

        if (kr == KERN_SUCCESS) {

            return page;
        }

        bool was_taken = kr == KERN_NO_SPACE;

        if (use_low) {
            low = was_taken && page > lowest ? free_below(page - vm_page_size, lowest) : 0;
        } else {
            high = was_taken && page + vm_page_size < highest ? free_above(page + vm_page_size, highest) : 0;
        }
    }

    return 0;
}

static uint64_t claim_anywhere(void) {
    vm_address_t page = 0;

    if (vm_allocate(mach_task_self(), &page, vm_page_size, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {

        return 0;
    }

    return vm_protect(mach_task_self(), page, vm_page_size, FALSE, VM_PROT_READ | VM_PROT_EXECUTE) == KERN_SUCCESS ? page : 0;
}

static bool has_room(const struct relay_page *page, const struct reach *reach) {
    return page->used + RELAY_BYTES <= vm_page_size && (!reach || (page->address >= reach->lowest && page->address + vm_page_size <= reach->highest));
}

static struct relay_page *add_page(const struct reach *reach) {
    struct relay_page *page = calloc(1, sizeof(*page));

    if (!page) {

        return NULL;
    }

    page->address = (uintptr_t)(reach ? claim_near(reach) : claim_anywhere());

    if (page->address == 0) {
        free(page);

        return NULL;
    }

    page->next = relay_pages;
    relay_pages = page;

    return page;
}

void *relay_reserve(const struct reach *reach) {
    void *place = NULL;

    pthread_mutex_lock(&relay_lock);

    struct relay_page *page = relay_pages;

    while (page && !has_room(page, reach)) {
        page = page->next;
    }

    if (!page) {
        page = add_page(reach);
    }

    if (page) {
        place = (void *)(page->address + page->used);
        page->used += RELAY_BYTES;
    }

    pthread_mutex_unlock(&relay_lock);

    return place;
}

bool relay_write(void *place, const void *code, size_t size) {
    pthread_mutex_lock(&relay_lock);

    bool ok = patch_own(place, code, size);

    pthread_mutex_unlock(&relay_lock);

    return ok;
}
