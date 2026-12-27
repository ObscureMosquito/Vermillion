//
//  dyldcache.c
//  Vermillion
//
//  Created by Requis on 15/12/26.
//

#include <stddef.h>
#include <stdint.h>
#include <libkern/libkern.h>
#include <IOKit/IOLib.h>

#include "platform/shared/dyldcache/dyldcache.h"
#include "platform/shared/mapscan/mapscan.h"
#include "platform/shared/umem/umem.h"
#include "shared/vrmlog.h"

#define IMAGES_MAX 100000
#define IMAGE_PATH_MAX 256

static void dyldcache_images(const struct dyld_cache_header *hdr, uint32_t *offset, uint32_t *count) {
    if (hdr->mappingOffset >= offsetof(struct dyld_cache_header, imagesCount) + sizeof(hdr->imagesCount)) {
        *offset = hdr->imagesOffset;
        *count = hdr->imagesCount;
    } else {
        *offset = hdr->imagesOffsetOld;
        *count = hdr->imagesCountOld;
    }
}

boolean_t dyldcache_key(task_t task, mach_vm_address_t cache_base, uint8_t key[DYLDCACHE_KEY_SIZE]) {
    struct dyld_cache_header hdr;

    if (!mapscan_read_shared(task, cache_base, cache_base, &hdr, sizeof(hdr))) {

        return FALSE;
    }

    size_t key_len = hdr.mappingOffset < DYLDCACHE_KEY_SIZE ? hdr.mappingOffset : DYLDCACHE_KEY_SIZE;

    memset(key, 0, DYLDCACHE_KEY_SIZE);
    memcpy(key, &hdr, key_len);

    return TRUE;
}

static uint32_t find_path(task_t task, mach_vm_address_t cache_base, const struct dyld_cache_image_info *images, uint32_t count, const char *path) {
    char candidate[IMAGE_PATH_MAX];
    size_t len = strlen(path) + 1;

    if (len > sizeof(candidate)) {

        return count;
    }

    for (uint32_t i = 0; i < count; i++) {
        mach_vm_address_t path_va = cache_base + images[i].pathFileOffset;

        if (umem_read(task, path_va, candidate, len) && memcmp(candidate, path, len) == 0 && mapscan_is_shared(task, cache_base, path_va, len)) {

            return i;
        }
    }

    return count;
}

mach_vm_address_t dyldcache_find_image(task_t task, mach_vm_address_t cache_base, const char *path) {
    struct dyld_cache_header hdr;
    struct dyld_cache_mapping_info first;

    if (!mapscan_read_shared(task, cache_base, cache_base, &hdr, sizeof(hdr)) || !mapscan_read_shared(task, cache_base, cache_base + hdr.mappingOffset, &first, sizeof(first))) {
        VRMLOG("dyldcache: header read failed at 0x%llx.", (uint64_t)cache_base);

        return 0;
    }

    uint32_t offset = 0;
    uint32_t count = 0;

    dyldcache_images(&hdr, &offset, &count);

    if (count == 0 || count > IMAGES_MAX) {
        VRMLOG("dyldcache: implausible cache header (imgs=%u).", count);

        return 0;
    }

    size_t size = count * sizeof(struct dyld_cache_image_info);
    struct dyld_cache_image_info *images = IOMalloc(size);
    mach_vm_address_t found = 0;

    if (images == NULL) {

        return 0;
    }

    if (mapscan_read_shared(task, cache_base, cache_base + offset, images, size)) {
        uint32_t i = find_path(task, cache_base, images, count, path);

        if (i < count) {
            found = images[i].address + (cache_base - first.address);
        }
    }

    IOFree(images, size);

    if (found == 0) {
        VRMLOG("dyldcache: %s not found in cache.", path);
    }

    return found;
}
