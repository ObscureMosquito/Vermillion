//
//  mapscan.c
//  Vermillion
//
//  Created by Requis on 16/12/26.
//

#include <string.h>
#include <stdint.h>
#include <mach/kern_return.h>
#include <mach/vm_types.h>
#include <mach/vm_region.h>
#include <mach/vm_param.h>
#include <mach-o/loader.h>

#include "platform/shared/mapscan/mapscan.h"
#include "platform/shared/umem/umem.h"
#include "shared/vrmlog.h"

#define SHARED_REGION_SCAN_STEP 0x100000ULL

extern kern_return_t mach_vm_region(vm_map_t map, mach_vm_address_t *address, mach_vm_size_t *size, vm_region_flavor_t flavor, vm_region_info_t info, mach_msg_type_number_t *count, mach_port_t *object_name);

struct region {
    mach_vm_address_t start;
    mach_vm_address_t end;
    mach_vm_address_t origin;
    boolean_t shared;
};

static boolean_t region_from(vm_map_t map, mach_vm_address_t addr, struct region *r) {
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object_name = 0;
    mach_vm_size_t size = 0;

    if (mach_vm_region(map, &addr, &size, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &count, &object_name) != KERN_SUCCESS) {

        return FALSE;
    }

    r->start = addr;
    r->end = addr + size;
    r->origin = addr - info.offset;
    r->shared = info.reserved;

    return TRUE;
}

static mach_vm_address_t find_image(task_t task, uint32_t filetype, struct mach_header *mh) {
    vm_map_t map = get_task_map(task);
    struct region r = {0};

    while (region_from(map, r.end, &r)) {
        if (umem_read(task, r.start, mh, sizeof(*mh)) && (mh->magic == MH_MAGIC_64 || mh->magic == MH_MAGIC) && mh->filetype == filetype) {

            return r.start;
        }
    }

    return 0;
}

mach_vm_address_t mapscan_main_image(task_t task, struct mach_header *mh) {
    mach_vm_address_t base = find_image(task, MH_EXECUTE, mh);

    if (base == 0) {
        VRMLOG("no MH_EXECUTE image found in map.");
    }

    return base;
}

mach_vm_address_t mapscan_dylinker(task_t task) {
    struct mach_header mh;
    mach_vm_address_t base = find_image(task, MH_DYLINKER, &mh);

    if (base == 0) {
        VRMLOG("no MH_DYLINKER image found in map.");
    }

    return base;
}

static boolean_t is_mapped(task_t task, mach_vm_address_t va) {
    uint8_t probe;

    return umem_read(task, va, &probe, sizeof(probe));
}

static mach_vm_address_t mapped_after(task_t task, mach_vm_address_t lo, mach_vm_address_t hi, mach_vm_size_t step, uint32_t growth, mach_vm_address_t *unmapped) {
    for (*unmapped = lo; step < hi - *unmapped; step *= growth) {
        if (is_mapped(task, *unmapped + step)) {

            return *unmapped + step;
        }

        *unmapped += step;
    }

    return 0;
}

static mach_vm_address_t first_mapped(task_t task, mach_vm_address_t lo, mach_vm_address_t hi) {
    if (is_mapped(task, lo)) {

        return lo;
    }

    mach_vm_address_t unmapped = lo;
    mach_vm_address_t mapped = mapped_after(task, lo, hi, PAGE_SIZE, 2, &unmapped);

    if (mapped == 0) {
        mapped = mapped_after(task, lo, hi, SHARED_REGION_SCAN_STEP, 1, &unmapped);
    }

    while (mapped != 0 && mapped - unmapped > PAGE_SIZE) {
        mach_vm_address_t mid = unmapped + (((mapped - unmapped) / PAGE_SIZE) / 2) * PAGE_SIZE;

        if (is_mapped(task, mid)) {
            mapped = mid;
        } else {
            unmapped = mid;
        }
    }

    return mapped;
}

static boolean_t is_cache(task_t task, mach_vm_address_t va) {
    char magic[6];

    return umem_read(task, va, magic, sizeof(magic)) && memcmp(magic, "dyld_v", sizeof(magic)) == 0;
}

static mach_vm_address_t adjacent_end(vm_map_t map, mach_vm_address_t end) {
    struct region r;

    while (region_from(map, end, &r) && r.start == end) {
        end = r.end;
    }

    return end;
}

mach_vm_address_t mapscan_shared_cache(task_t task) {
    vm_map_t map = get_task_map(task);
    struct region r = {0};

    while (region_from(map, r.end, &r)) {
        if (!r.shared) {
            continue;
        }

        r.end = adjacent_end(map, r.end);

        mach_vm_address_t base = first_mapped(task, r.start, r.end);

        if (base != 0 && is_cache(task, base)) {

            return base;
        }
    }

    VRMTRACE("no dyld shared cache found in map.");

    return 0;
}

static boolean_t shared_region_at(vm_map_t map, mach_vm_address_t va, struct region *r) {
    return region_from(map, va, r) && r->shared && r->start <= va;
}

boolean_t mapscan_is_shared(task_t task, mach_vm_address_t cache_base, mach_vm_address_t va, mach_vm_size_t size) {
    vm_map_t map = get_task_map(task);
    mach_vm_address_t checked = va;
    struct region cache;

    if (!shared_region_at(map, cache_base, &cache)) {

        return FALSE;
    }

    while (checked < va + size) {
        struct region r;

        if (!shared_region_at(map, checked, &r) || r.origin != cache.origin) {

            return FALSE;
        }

        checked = r.end;
    }

    return TRUE;
}

boolean_t mapscan_read_shared(task_t task, mach_vm_address_t cache_base, mach_vm_address_t va, void *buf, size_t len) {
    return umem_read(task, va, buf, len) && mapscan_is_shared(task, cache_base, va, len);
}

mach_vm_address_t mapscan_gap_after(task_t task, mach_vm_address_t va, mach_vm_size_t size) {
    vm_map_t map = get_task_map(task);
    struct region r = { .end = va };

    do {
        va = r.end;
    } while (region_from(map, va, &r) && r.start < va + size);

    return va;
}
