//
//  hook.c
//  Vermillion
//
//  Created by Requis on 26/12/26.
//

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <mach/mach.h>
#include <pthread.h>

#include "hook.h"
#include "image.h"
#include "patch.h"
#include "substrate.h"

#define EXPORT __attribute__((visibility("default")))

static pthread_mutex_t hook_lock = PTHREAD_MUTEX_INITIALIZER;

bool can_overwrite(const struct function *function, uintptr_t target, size_t size) {
    return target + size <= function->end && !jumps_inside(function, target, size);
}

bool install_patch(const struct function *function, void *target, const void *data, size_t size, bool whole, void *original, void **result) {
    if (result) {
        *result = original;
    }

    if (patch_memory(target, data, size, whole, function->image == NULL)) {

        return true;
    }

    if (result) {
        *result = NULL;
    }

    return false;
}

static void hook_at(void *target, void *replace, const struct function *function, void **result) {
    vm_prot_t prot = VM_PROT_NONE;

    pthread_mutex_lock(&hook_lock);

    if (protection_span(target, 1, &prot) == 1 && (prot & VM_PROT_EXECUTE)) {
        hook_function(target, replace, function, result);
    }

    pthread_mutex_unlock(&hook_lock);
}

EXPORT void MSHookFunction(void *symbol, void *replace, void **result) {
    void *unused = NULL;
    void **original = result ? result : &unused;

    *original = NULL;

    if (!symbol || !replace) {

        return;
    }

    void *target = plain_address(symbol);
    struct function function = find_function((uintptr_t)target);
    void *implementation = function.is_stub ? find_implementation(function.image, (uintptr_t)target) : NULL;

    if (implementation) {
        struct function actual = find_function((uintptr_t)implementation);

        hook_at(implementation, plain_address(replace), &actual, original);
    }

    if (*original == NULL) {
        hook_at(target, plain_address(replace), &function, original);
    }
}

static bool is_readable(const uint8_t *target, size_t size) {
    size_t done = 0;

    while (done < size) {
        vm_prot_t prot = VM_PROT_NONE;
        size_t span = protection_span(target + done, size - done, &prot);

        if (span == 0 || !(prot & VM_PROT_READ)) {

            return false;
        }

        done += span;
    }

    return true;
}

static void overwrite(uint8_t *target, const uint8_t *data, size_t size, bool generated) {
    size_t done = 0;

    while (done < size) {
        vm_prot_t prot = VM_PROT_NONE;
        size_t span = protection_span(target + done, size - done, &prot);

        if (span == 0 || !patch_memory(target + done, data + done, span, false, generated)) {
            break;
        }

        done += span;
    }
}

EXPORT void MSHookMemory(void *target, const void *data, size_t size) {
    if (!target || !data) {

        return;
    }

    uint8_t *place = plain_address(target);
    bool generated = image_of((uintptr_t)place) == NULL;

    pthread_mutex_lock(&hook_lock);

    if (is_readable(place, size)) {
        overwrite(place, data, size, generated);
    }

    pthread_mutex_unlock(&hook_lock);
}
