//
//  patch.c
//  Vermillion
//
//  Created by Requis on 26/12/26.
//

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <libkern/OSCacheControl.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <pthread.h>
#include <sys/sysctl.h>

#include "patch.h"
#include "image.h"

struct code_patch {
    void *target;
    const void *data;
    size_t size;
    vm_address_t start;
    vm_size_t length;
    vm_address_t copy;
    vm_prot_t prot;
    bool whole;
};

static void (*probe)(void) = NULL;

static bool thread_pc(thread_act_t thread, uintptr_t *pc) {
#if defined(__arm64__)
    arm_thread_state64_t state;
    mach_msg_type_number_t count = ARM_THREAD_STATE64_COUNT;
    thread_state_flavor_t flavor = ARM_THREAD_STATE64;
#elif defined(__x86_64__)
    x86_thread_state64_t state;
    mach_msg_type_number_t count = x86_THREAD_STATE64_COUNT;
    thread_state_flavor_t flavor = x86_THREAD_STATE64;
#else
    x86_thread_state32_t state;
    mach_msg_type_number_t count = x86_THREAD_STATE32_COUNT;
    thread_state_flavor_t flavor = x86_THREAD_STATE32;
#endif

    if (thread_get_state(thread, flavor, (thread_state_t)&state, &count) != KERN_SUCCESS) {

        return false;
    }

#if defined(__arm64__)
    *pc = (uintptr_t)arm_thread_state64_get_pc(state);
#elif defined(__x86_64__)
    *pc = (uintptr_t)state.__rip;
#else
    *pc = (uintptr_t)state.__eip;
#endif

    return true;
}

bool is_translated(void) {
#if defined(__x86_64__)
    static int translated = -1;

    if (translated < 0) {
        int value = 0;
        size_t size = sizeof(value);

        translated = sysctlbyname("sysctl.proc_translated", &value, &size, NULL, 0) == 0 && value == 1;
    }

    return translated == 1;
#else

    return false;
#endif
}

static bool leave_range(thread_act_t thread, uintptr_t start, size_t size) {
    for (int attempt = 0; attempt < 1000; attempt++) {
        uintptr_t pc = 0;

        if (!thread_pc(thread, &pc) || pc <= start || pc >= start + size) {

            return true;
        }

        thread_resume(thread);
        thread_switch(MACH_PORT_NULL, SWITCH_OPTION_DEPRESS, 0);

        if (thread_suspend(thread) != KERN_SUCCESS) {

            return true;
        }
    }

    return false;
}

static bool is_set_up(thread_act_t thread) {
    thread_identifier_info_data_t info;
    mach_msg_type_number_t count = THREAD_IDENTIFIER_INFO_COUNT;

    return thread_info(thread, THREAD_IDENTIFIER_INFO, (thread_info_t)&info, &count) == KERN_SUCCESS && info.thread_handle != 0;
}

static bool is_unmanaged(thread_act_t thread) {
    return is_translated() && !is_set_up(thread);
}

static bool pause_threads(thread_act_array_t threads, mach_msg_type_number_t count, thread_act_t self, const struct code_patch *patch) {
    bool clear = true;

    for (mach_msg_type_number_t i = 0; i < count; i++) {
        if (threads[i] != self && is_unmanaged(threads[i])) {
            mach_port_deallocate(mach_task_self(), threads[i]);
            threads[i] = MACH_PORT_NULL;
        }

        if (threads[i] == self || thread_suspend(threads[i]) != KERN_SUCCESS) {
            continue;
        }

        clear = (patch->whole || leave_range(threads[i], (uintptr_t)patch->target, patch->size)) && clear;
    }

    return clear;
}

static void resume_threads(const thread_act_array_t threads, mach_msg_type_number_t count, thread_act_t self) {
    for (mach_msg_type_number_t i = 0; i < count; i++) {
        if (threads[i] != self) {
            thread_resume(threads[i]);
        }
    }
}

static bool map_alias(struct code_patch *patch) {
    mach_port_t task = mach_task_self();
    vm_prot_t cur = VM_PROT_NONE;
    vm_prot_t max = VM_PROT_NONE;

    if (vm_remap(task, &patch->copy, patch->length, 0, VM_FLAGS_ANYWHERE, task, patch->start, FALSE, &cur, &max, VM_INHERIT_NONE) != KERN_SUCCESS) {

        return false;
    }

    return vm_protect(task, patch->copy, patch->length, FALSE, VM_PROT_READ | VM_PROT_WRITE) == KERN_SUCCESS;
}

static bool prepare_alias(struct code_patch *patch) {
    mach_port_t task = mach_task_self();

    if (vm_protect(task, patch->start, patch->length, FALSE, patch->prot | VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) != KERN_SUCCESS) {

        return false;
    }

    bool mapped = map_alias(patch);

    return vm_protect(task, patch->start, patch->length, FALSE, patch->prot) == KERN_SUCCESS && mapped;
}

static kern_return_t commit_copy(const struct code_patch *patch) {
    mach_port_t task = mach_task_self();
    vm_address_t start = patch->start;
    vm_prot_t cur = VM_PROT_NONE;
    vm_prot_t max = VM_PROT_NONE;

    memcpy((void *)patch->copy, (const void *)patch->start, patch->length);
    memcpy((void *)(patch->copy + ((vm_address_t)patch->target - patch->start)), patch->data, patch->size);
    sys_icache_invalidate((void *)patch->copy, patch->length);

    kern_return_t kr = vm_protect(task, patch->copy, patch->length, FALSE, patch->prot);

    if (kr == KERN_SUCCESS) {
        kr = vm_remap(task, &start, patch->length, 0, VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, task, patch->copy, FALSE, &cur, &max, VM_INHERIT_COPY);
    }

    sys_icache_invalidate(patch->target, patch->size);

    return kr;
}

static bool fits_one_store(const struct code_patch *patch) {
    return patch->size <= sizeof(uint64_t) && ((vm_address_t)patch->target & 15) + patch->size <= 16;
}

static void write_one_store(const struct code_patch *patch) {
    vm_address_t target = (vm_address_t)patch->target;
    vm_address_t last = (target & ~(vm_address_t)15) + sizeof(uint64_t);
    vm_address_t place = target < last ? target : last;
    volatile uint64_t *copy = (volatile uint64_t *)(patch->copy + (place - patch->start));
    uint64_t code = *copy;

    memcpy((uint8_t *)&code + (target - place), patch->data, patch->size);
    *copy = code;
}

static void write_alias(const struct code_patch *patch) {
    vm_address_t place = patch->copy + ((vm_address_t)patch->target - patch->start);

    if (patch->size == sizeof(uint64_t) && place % sizeof(uint64_t) == 0) {
        uint64_t value = 0;

        memcpy(&value, patch->data, sizeof(value));
        *(volatile uint64_t *)place = value;
    } else {
        memcpy((void *)place, patch->data, patch->size);
    }
}

static void drop_translations(vm_address_t start, vm_size_t length, vm_prot_t prot) {
    mach_port_t task = mach_task_self();

    vm_protect(task, start, length, FALSE, prot | VM_PROT_READ | VM_PROT_WRITE);
    vm_protect(task, start, length, FALSE, prot);
}

static void commit_alias(const struct code_patch *patch) {
    write_alias(patch);

    if (!patch->whole) {
        drop_translations(patch->start, patch->length, patch->prot);
    }
}

static void finish_translations(void) {
    drop_translations((vm_address_t)probe, vm_page_size, VM_PROT_READ | VM_PROT_EXECUTE);
    probe();
}

static void retire_translation(const struct code_patch *patch) {
    __sync_synchronize();
    finish_translations();
    drop_translations(patch->start, patch->length, patch->prot);
}

static void release_threads(thread_act_array_t threads, mach_msg_type_number_t count) {
    mach_port_t task = mach_task_self();

    for (mach_msg_type_number_t i = 0; i < count; i++) {
        mach_port_deallocate(task, threads[i]);
    }

    vm_deallocate(task, (vm_address_t)threads, count * sizeof(*threads));
}

static bool is_listed(thread_act_t thread, const thread_act_array_t threads, mach_msg_type_number_t count) {
    mach_msg_type_number_t i = 0;

    while (i < count && threads[i] != thread) {
        i++;
    }

    return i < count;
}

static bool has_new_threads(const thread_act_array_t known, mach_msg_type_number_t known_count) {
    thread_act_array_t threads = NULL;
    mach_msg_type_number_t count = 0;
    bool found = false;

    if (task_threads(mach_task_self(), &threads, &count) != KERN_SUCCESS) {

        return true;
    }

    for (mach_msg_type_number_t i = 0; i < count && !found; i++) {
        found = !is_listed(threads[i], known, known_count) && !is_unmanaged(threads[i]);
    }

    release_threads(threads, count);

    return found;
}

static kern_return_t commit_paused(struct code_patch *patch) {
    mach_port_t task = mach_task_self();
    thread_act_t self = mach_thread_self();
    kern_return_t kr = KERN_ABORTED;

    for (int attempt = 0; attempt < 100 && kr == KERN_ABORTED; attempt++) {
        thread_act_array_t threads = NULL;
        mach_msg_type_number_t count = 0;

        kr = task_threads(task, &threads, &count);

        if (kr != KERN_SUCCESS) {
            break;
        }

        if (pause_threads(threads, count, self, patch) && !has_new_threads(threads, count)) {
            kr = KERN_SUCCESS;

            if (is_translated()) {
                commit_alias(patch);
            } else {
                kr = commit_copy(patch);
            }
        } else {
            kr = KERN_ABORTED;
        }

        resume_threads(threads, count, self);
        release_threads(threads, count);
    }

    mach_port_deallocate(task, self);

    return kr;
}

static void use_live_translation(const struct mach_header *mh, intptr_t slide) {
    const struct load_command *lc = (const struct load_command *)((const image_header_t *)mh + 1);

    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const image_segment_t *seg = (const image_segment_t *)lc;

        if (lc->cmd == IMAGE_LC_SEGMENT && (seg->initprot & VM_PROT_EXECUTE)) {
            vm_address_t start = (vm_address_t)seg->vmaddr + slide;

            vm_protect(mach_task_self(), start, seg->vmsize, FALSE, seg->initprot | VM_PROT_WRITE | VM_PROT_COPY);
            vm_protect(mach_task_self(), start, seg->vmsize, FALSE, seg->initprot);
        }

        lc = (const struct load_command *)((const uint8_t *)lc + lc->cmdsize);
    }
}

static void prepare_probe(void) {
    static const uint8_t instruction = 0xC3;
    vm_address_t page = 0;

    if (vm_allocate(mach_task_self(), &page, vm_page_size, VM_FLAGS_ANYWHERE) == KERN_SUCCESS) {
        memcpy((void *)page, &instruction, sizeof(instruction));
        probe = (void (*)(void))page;
    }
}

__attribute__((constructor)) static void prepare_translated(void) {
    if (is_translated()) {
        prepare_probe();
        _dyld_register_func_for_add_image(use_live_translation);
    }
}

static bool patch_translated(struct code_patch *patch) {
    if (probe == NULL || !prepare_alias(patch)) {

        return false;
    }

    if (patch->size > 1) {
        finish_translations();
    }

    if (patch->size == 1) {
        write_alias(patch);
    } else if (patch->whole && fits_one_store(patch)) {
        write_one_store(patch);
    } else if (commit_paused(patch) != KERN_SUCCESS) {

        return false;
    }

    retire_translation(patch);

    return true;
}

static bool patch_native(struct code_patch *patch) {
    if (vm_allocate(mach_task_self(), &patch->copy, patch->length, VM_FLAGS_ANYWHERE) != KERN_SUCCESS) {

        return false;
    }

    return (patch->whole ? commit_copy(patch) : commit_paused(patch)) == KERN_SUCCESS;
}

static bool patch_unused(struct code_patch *patch) {
    if (!map_alias(patch)) {

        return false;
    }

    write_alias(patch);

    return true;
}

static bool patch_code(void *target, const void *data, size_t size, vm_prot_t prot, bool whole, bool own) {
    vm_address_t start = (vm_address_t)target & ~(vm_address_t)(vm_page_size - 1);
    vm_size_t length = ((vm_address_t)target - start + size + vm_page_size - 1) & ~(vm_size_t)(vm_page_size - 1);
    struct code_patch patch = { .target = target, .data = data, .size = size, .start = start, .length = length, .copy = 0, .prot = prot, .whole = whole };
    bool ok = !is_translated() ? patch_native(&patch) : own ? patch_unused(&patch) : patch_translated(&patch);

    if (patch.copy) {
        vm_deallocate(mach_task_self(), patch.copy, length);
    }

    return ok;
}

size_t protection_span(const void *target, size_t size, vm_prot_t *prot) {
    vm_address_t start = (vm_address_t)target;
    vm_address_t end = start;

    while (end - start < size) {
        vm_address_t address = end;
        vm_size_t length = 0;
        natural_t depth = UINT32_MAX;
        struct vm_region_submap_short_info_64 info;
        mach_msg_type_number_t count = VM_REGION_SUBMAP_SHORT_INFO_COUNT_64;
        kern_return_t kr = vm_region_recurse_64(mach_task_self(), &address, &length, &depth, (vm_region_recurse_info_t)&info, &count);

        if (kr != KERN_SUCCESS || address > end || (end != start && info.protection != *prot)) {
            break;
        }

        *prot = info.protection;
        end = address + length;
    }

    return end - start < size ? end - start : size;
}

static void set_code_writable(bool writable) {
#if defined(__arm64__)
    pthread_jit_write_protect_np(!writable);
#endif
}

static void write_directly(void *target, const void *data, size_t size, vm_prot_t prot) {
    bool is_code = (prot & VM_PROT_EXECUTE) != 0;

    if (is_code) {
        set_code_writable(true);
    }

    memcpy(target, data, size);

    if (is_code) {
        set_code_writable(false);
        sys_icache_invalidate(target, size);
    }
}

bool patch_memory(void *target, const void *data, size_t size, bool whole, bool generated) {
    vm_prot_t prot = VM_PROT_NONE;

    if (protection_span(target, size, &prot) != size) {

        return false;
    }

    bool has_translation = is_translated() && (prot & VM_PROT_EXECUTE);

    if ((prot & VM_PROT_WRITE) && !has_translation) {
        write_directly(target, data, size, prot);

        return true;
    }

    if (generated && has_translation) {
        prot |= VM_PROT_WRITE;
    }

    return patch_code(target, data, size, prot, whole, false);
}

bool patch_own(void *target, const void *data, size_t size) {
    return patch_code(target, data, size, VM_PROT_READ | VM_PROT_EXECUTE, true, true);
}
