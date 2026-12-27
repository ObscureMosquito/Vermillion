//
//  umacho.c
//  Vermillion
//
//  Created by Requis on 15/12/26.
//

#include <libkern/libkern.h>
#include <mach-o/loader.h>

#include "platform/shared/umacho/umacho.h"
#include "platform/shared/mapscan/mapscan.h"
#include "platform/shared/umem/umem.h"
#include "shared/vrmlog.h"

struct image {
    task_t task;
    mach_vm_address_t base;
    mach_vm_address_t cache_base;
};

struct segments {
    uint64_t text_vmaddr;
    uint64_t le_vmaddr;
    uint64_t le_fileoff;
    boolean_t have_text;
    boolean_t have_le;
};

struct exports_trie_ctx {
    struct segments segs;
    uint32_t off;
    uint32_t size;
    boolean_t have_trie;
};

struct uuid_ctx {
    uint8_t *uuid;
    boolean_t found;
};

static size_t read_image(const void *source, uint64_t offset, void *buf, size_t len) {
    const struct image *image = (const struct image *)source;

    return umem_read(image->task, image->base + offset, buf, len) ? len : 0;
}

static size_t read_shared_image(const void *source, uint64_t offset, void *buf, size_t len) {
    const struct image *image = (const struct image *)source;

    return mapscan_read_shared(image->task, image->cache_base, image->base + offset, buf, len) ? len : 0;
}

static boolean_t walk(const struct image *image, machcmds_read_fn read, machcmds_step_fn step, void *ctx) {
    struct machcmds cmds;

    if (!machcmds_read(read, image, &cmds)) {
        VRMLOG("umacho: load commands unreadable at 0x%llx.", (uint64_t)image->base);

        return FALSE;
    }

    boolean_t ok = machcmds_walk(&cmds, step, ctx);

    machcmds_free(&cmds);

    if (!ok) {
        VRMLOG("umacho: load commands malformed at 0x%llx.", (uint64_t)image->base);
    }

    return ok;
}

boolean_t umacho_walk(task_t task, mach_vm_address_t image_base, machcmds_step_fn step, void *ctx) {
    struct image image = { .task = task, .base = image_base };

    return walk(&image, read_image, step, ctx);
}

boolean_t umacho_segment(const struct load_command *cmd, struct umacho_segment *seg) {
    if (cmd->cmd == LC_SEGMENT_64 && cmd->cmdsize >= sizeof(struct segment_command_64)) {
        struct segment_command_64 sc;

        memcpy(&sc, cmd, sizeof(sc));
        memcpy(seg->name, sc.segname, sizeof(seg->name));
        seg->vmaddr = sc.vmaddr;
        seg->fileoff = sc.fileoff;
        seg->is64 = TRUE;

        return TRUE;
    }

    if (cmd->cmd == LC_SEGMENT && cmd->cmdsize >= sizeof(struct segment_command)) {
        struct segment_command sc;

        memcpy(&sc, cmd, sizeof(sc));
        memcpy(seg->name, sc.segname, sizeof(seg->name));
        seg->vmaddr = sc.vmaddr;
        seg->fileoff = sc.fileoff;
        seg->is64 = FALSE;

        return TRUE;
    }

    return FALSE;
}

static void note_segment(const struct load_command *cmd, struct segments *segs) {
    struct umacho_segment seg;

    if (!umacho_segment(cmd, &seg)) {

        return;
    }

    if (strncmp(seg.name, "__TEXT", sizeof(seg.name)) == 0) {
        segs->text_vmaddr = seg.vmaddr;
        segs->have_text = TRUE;
    } else if (strncmp(seg.name, "__LINKEDIT", sizeof(seg.name)) == 0) {
        segs->le_vmaddr = seg.vmaddr;
        segs->le_fileoff = seg.fileoff;
        segs->have_le = TRUE;
    }
}

static mach_vm_address_t linkedit_base(mach_vm_address_t image_base, const struct segments *segs) {
    return image_base + (segs->le_vmaddr - segs->text_vmaddr) - segs->le_fileoff;
}

static boolean_t exports_trie_step(const struct load_command *cmd, void *vctx) {
    struct exports_trie_ctx *ctx = (struct exports_trie_ctx *)vctx;

    note_segment(cmd, &ctx->segs);

    if (cmd->cmd == LC_DYLD_EXPORTS_TRIE && cmd->cmdsize >= sizeof(struct linkedit_data_command)) {
        struct linkedit_data_command led;

        memcpy(&led, cmd, sizeof(led));
        ctx->off = led.dataoff;
        ctx->size = led.datasize;
        ctx->have_trie = TRUE;
    } else if ((cmd->cmd == LC_DYLD_INFO || cmd->cmd == LC_DYLD_INFO_ONLY) && cmd->cmdsize >= sizeof(struct dyld_info_command) && !ctx->have_trie) {
        struct dyld_info_command di;

        memcpy(&di, cmd, sizeof(di));
        ctx->off = di.export_off;
        ctx->size = di.export_size;
        ctx->have_trie = TRUE;
    }

    return TRUE;
}

boolean_t umacho_find_shared_exports(task_t task, mach_vm_address_t cache_base, mach_vm_address_t image_base, mach_vm_address_t *trie_va, uint32_t *trie_size) {
    struct image image = { .task = task, .base = image_base, .cache_base = cache_base };
    struct exports_trie_ctx ctx = {0};

    if (!walk(&image, read_shared_image, exports_trie_step, &ctx)) {

        return FALSE;
    }

    if (!ctx.segs.have_text || !ctx.segs.have_le || !ctx.have_trie || ctx.size == 0 || ctx.size > (1u << 20)) {
        VRMLOG("umacho: exports trie not located (text=%d le=%d trie=%d size=%u).", ctx.segs.have_text, ctx.segs.have_le, ctx.have_trie, ctx.size);

        return FALSE;
    }

    *trie_va = linkedit_base(image_base, &ctx.segs) + ctx.off;
    *trie_size = ctx.size;

    return TRUE;
}

static boolean_t uuid_step(const struct load_command *cmd, void *vctx) {
    struct uuid_ctx *ctx = (struct uuid_ctx *)vctx;
    struct uuid_command uc;

    if (cmd->cmd != LC_UUID || cmd->cmdsize < sizeof(uc)) {

        return TRUE;
    }

    memcpy(&uc, cmd, sizeof(uc));
    memcpy(ctx->uuid, uc.uuid, sizeof(uc.uuid));
    ctx->found = TRUE;

    return FALSE;
}

boolean_t umacho_find_uuid(task_t task, mach_vm_address_t image_base, uint8_t uuid[16]) {
    struct uuid_ctx ctx = { .uuid = uuid };

    if (!umacho_walk(task, image_base, uuid_step, &ctx) || !ctx.found) {
        VRMLOG("umacho: no LC_UUID at 0x%llx.", (uint64_t)image_base);

        return FALSE;
    }

    return TRUE;
}
