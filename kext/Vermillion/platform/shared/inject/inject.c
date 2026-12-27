//
//  inject.c
//  Vermillion
//
//  Created by Requis on 13/12/26.
//

#include <libkern/libkern.h>
#include <string.h>
#include <mach-o/loader.h>
#include <mach/vm_param.h>

#include "platform/shared/inject/inject.h"
#include "platform/shared/home/home.h"
#include "platform/shared/mapscan/mapscan.h"
#include "platform/shared/osver/osver.h"
#include "platform/shared/entrypoint/entrypoint.h"
#include "platform/shared/dlresolve/dlresolve.h"
#include "platform/shared/targetmem/targetmem.h"
#include "platform/shared/translation/translation.h"
#include "platform/trampoline.h"
#include "platform/shared/kwrite/kwrite.h"
#include "platform/shared/loader/loader.h"
#include "platform/shared/umem/umem.h"
#include "shared/vrmlog.h"

#define INJECT_STUB_MAX 512
#define INJECT_STUB_AREA ((INJECT_STUB_MAX + PAGE_SIZE - 1) & ~((vm_size_t)PAGE_SIZE - 1))
#define TRANSLATED_RESERVED_SPACE 0x300000000ULL

struct stub_data {
    struct dlresolve_functions functions;
    char loader_path[HOME_PATH_MAX];
    char loader_entry[sizeof(VRM_LOADER_ENTRY)];
    char policy_name[sizeof(VRM_POLICY_NAME)];
};

struct injection {
    task_t task;
    vm_map_t map;
    const struct trampoline_ops *tramp;
    struct entrypoint ep;
    boolean_t translated;
    mach_vm_address_t region;
};

static boolean_t is_unused(task_t task, mach_vm_address_t va, size_t len) {
    static const uint8_t zeros[TRAMPOLINE_MAX_JUMP_BYTES];
    uint8_t bytes[TRAMPOLINE_MAX_JUMP_BYTES];

    return umem_read(task, va, bytes, len) && memcmp(bytes, zeros, len) == 0;
}

static boolean_t write_data(const struct injection *in, struct trampoline_target *t, const char *loader_path, const void *payload, uint32_t payload_size) {
    struct stub_data data = { .loader_entry = VRM_LOADER_ENTRY, .policy_name = VRM_POLICY_NAME };
    mach_vm_address_t data_va = in->region + INJECT_STUB_AREA;

    strlcpy(data.loader_path, loader_path, sizeof(data.loader_path));
    t->dlopen_slot_va = data_va + offsetof(struct stub_data, functions.dlopen_va);
    t->dlsym_slot_va = data_va + offsetof(struct stub_data, functions.dlsym_va);
    t->loader_path_va = data_va + offsetof(struct stub_data, loader_path);
    t->symname_va = data_va + offsetof(struct stub_data, loader_entry);
    t->policy_name_va = data_va + offsetof(struct stub_data, policy_name);
    t->payload_va = data_va + sizeof(data);

    if (!umem_write(in->task, data_va, &data, sizeof(data)) || !umem_write(in->task, t->payload_va, payload, payload_size)) {
        VRMLOG("write of loader data failed at 0x%llx.", (uint64_t)data_va);

        return FALSE;
    }

    return TRUE;
}

static boolean_t write_stub(const struct injection *in, const struct trampoline_target *t) {
    uint8_t stub[INJECT_STUB_MAX];
    size_t stub_bytes = in->tramp->build(stub, sizeof(stub), t);

    if (stub_bytes == 0) {

        return FALSE;
    }

    if (!umem_write(in->task, in->region, stub, stub_bytes)) {
        VRMLOG("write of stub failed at 0x%llx.", (uint64_t)in->region);

        return FALSE;
    }

    return targetmem_make_exec(in->map, in->region, INJECT_STUB_AREA);
}

static size_t spare_jump(const struct injection *in, uint8_t *jump) {
    size_t len = in->tramp->jump(jump, in->ep.spare_va, in->region);

    return len != 0 && in->ep.spare_va + len <= in->ep.spare_end && is_unused(in->task, in->ep.spare_va, len) ? len : 0;
}

static size_t displaced_at_entry(const struct injection *in, uint8_t *orig, uint8_t *jump) {
    if (in->translated || in->tramp->jump(jump, in->ep.va, in->region) != in->tramp->entry_jump) {

        return 0;
    }

    if (!umem_read(in->task, in->ep.va, orig, in->tramp->max_displaced)) {
        VRMLOG("read of entry prologue failed at 0x%llx.", (uint64_t)in->ep.va);

        return 0;
    }

    return in->tramp->displaced(orig, in->ep.va);
}

static boolean_t redirect_entry(const struct injection *in, const uint8_t *jump, size_t len) {
    if (osver_entry_from_closure() && !entrypoint_change_uuid(in->task, &in->ep)) {

        return FALSE;
    }

    return kwrite_exec(in->task, in->ep.spare_va, jump, len) && entrypoint_redirect(in->task, &in->ep, in->ep.spare_va);
}

static boolean_t install(const struct injection *in, const char *loader_path, const void *payload, uint32_t payload_size) {
    uint8_t orig[TRAMPOLINE_MAX_DISPLACED_BYTES] = {0};
    uint8_t jump[TRAMPOLINE_MAX_JUMP_BYTES];
    boolean_t displace_first = osver_entry_from_closure() && !in->translated;
    size_t displaced = displace_first ? displaced_at_entry(in, orig, jump) : 0;
    size_t len = displaced != 0 ? 0 : spare_jump(in, jump);

    if (len == 0 && !displace_first) {
        displaced = displaced_at_entry(in, orig, jump);
    }

    if (len == 0 && displaced == 0) {
        VRMLOG("no room for a jump, neither at the entry 0x%llx nor at 0x%llx.", (uint64_t)in->ep.va, (uint64_t)in->ep.spare_va);

        return FALSE;
    }

    struct trampoline_target t = { .stub_va = in->region, .ep_va = in->ep.va, .orig = orig, .displaced = displaced };

    if (!write_data(in, &t, loader_path, payload, payload_size) || !write_stub(in, &t)) {

        return FALSE;
    }

    return len != 0 ? redirect_entry(in, jump, len) : kwrite_exec(in->task, in->ep.va, jump, in->tramp->entry_jump);
}

boolean_t inject_proc(task_t task, int pid, const char *loader_path, const void *payload, uint32_t payload_size, struct inject_slots *slots) {
    struct mach_header mh;
    mach_vm_address_t base = mapscan_main_image(task, &mh);

    if (base == 0) {
        VRMLOG("pid=%d no load base, abort.", pid);

        return FALSE;
    }

    struct injection in = { .task = task, .map = get_task_map(task), .tramp = trampoline_for_cputype(mh.cputype) };

    if (in.tramp == NULL) {
        VRMLOG("pid=%d unsupported cputype 0x%x, abort.", pid, mh.cputype);

        return FALSE;
    }

    if (!entrypoint_find(task, base, &mh, in.tramp, &in.ep)) {
        VRMLOG("pid=%d no entry point, abort.", pid);

        return FALSE;
    }

    vm_size_t region_size = INJECT_STUB_AREA + sizeof(struct stub_data) + payload_size;

    in.translated = translation_for_cputype(mh.cputype);
    in.region = mapscan_gap_after(task, in.translated ? base + TRANSLATED_RESERVED_SPACE : in.ep.va, region_size);

    if (!targetmem_alloc(in.map, in.region, region_size)) {

        return FALSE;
    }

    if (!install(&in, loader_path, payload, payload_size)) {
        targetmem_free(in.map, in.region, region_size);
        VRMLOG("pid=%d cputype=0x%x ep=0x%llx stub=0x%llx -> FAILED", pid, mh.cputype, (uint64_t)in.ep.va, (uint64_t)in.region);

        return FALSE;
    }

    slots->va = in.region + INJECT_STUB_AREA + offsetof(struct stub_data, functions);
    slots->cputype = mh.cputype;
    slots->filled = FALSE;

    VRMTRACE("pid=%d cputype=0x%x base=0x%llx ep=0x%llx stub=0x%llx -> INJECTED", pid, mh.cputype, (uint64_t)base, (uint64_t)in.ep.va, (uint64_t)in.region);

    return TRUE;
}

boolean_t inject_fill_slots(task_t task, int pid, struct inject_slots *slots) {
    if (slots->filled) {

        return TRUE;
    }

    struct dlresolve_functions functions;

    if (!dlresolve_lookup(task, slots->cputype, &functions)) {
        VRMLOG("pid=%d no dlopen or dlsym, tweaks do not load.", pid);

        return FALSE;
    }

    if (!umem_write(task, slots->va, &functions, sizeof(functions))) {
        VRMLOG("pid=%d write of dlopen and dlsym failed at 0x%llx.", pid, (uint64_t)slots->va);

        return FALSE;
    }

    slots->filled = TRUE;
    VRMTRACE("pid=%d dlopen=0x%llx dlsym=0x%llx", pid, functions.dlopen_va, functions.dlsym_va);

    return TRUE;
}
