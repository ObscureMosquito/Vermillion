//
//  entrypoint.c
//  Vermillion
//
//  Created by Requis on 14/12/26.
//

#include <libkern/libkern.h>
#include <mach-o/loader.h>

#include "platform/shared/entrypoint/entrypoint.h"
#include "platform/shared/kwrite/kwrite.h"
#include "platform/shared/umacho/umacho.h"
#include "platform/shared/umem/umem.h"
#include "shared/vrmlog.h"

struct entrypoint_ctx {
    const struct trampoline_ops *tramp;
    size_t cmd_off;
    size_t field_off;
    size_t uuid_off;
    uint64_t entryoff;
    uint64_t text_vmaddr;
    uint64_t first_section;
    uint64_t pc;
    boolean_t have_dylinker;
    boolean_t have_main;
    boolean_t have_text;
    boolean_t have_pc;
};

static boolean_t thread_pc(const struct load_command *cmd, const struct trampoline_ops *tramp, uint64_t *pc, size_t *pc_off) {
    const uint8_t *p = (const uint8_t *)cmd + sizeof(struct thread_command);
    const uint8_t *end = (const uint8_t *)cmd + cmd->cmdsize;

    while ((size_t)(end - p) >= 2 * sizeof(uint32_t)) {
        uint32_t header[2];

        memcpy(header, p, sizeof(header));
        p += sizeof(header);

        size_t state_size = (size_t)header[1] * sizeof(uint32_t);

        if (state_size > (size_t)(end - p)) {

            return FALSE;
        }

        if (header[0] == tramp->thread_flavor && tramp->thread_pc_offset + tramp->thread_pc_size <= state_size) {
            *pc = 0;
            memcpy(pc, p + tramp->thread_pc_offset, tramp->thread_pc_size);
            *pc_off = (size_t)(p - (const uint8_t *)cmd) + tramp->thread_pc_offset;

            return TRUE;
        }

        p += state_size;
    }

    return FALSE;
}

static uint64_t first_section(const struct load_command *cmd, boolean_t is64) {
    size_t off = is64 ? sizeof(struct segment_command_64) : sizeof(struct segment_command);
    size_t size = is64 ? sizeof(struct section_64) : sizeof(struct section);
    uint64_t first = UINT64_MAX;

    for (; off + size <= cmd->cmdsize; off += size) {
        uint64_t addr = 0;

        memcpy(&addr, (const uint8_t *)cmd + off + (is64 ? offsetof(struct section_64, addr) : offsetof(struct section, addr)), is64 ? sizeof(uint64_t) : sizeof(uint32_t));

        if (addr < first) {
            first = addr;
        }
    }

    return first;
}

static boolean_t entrypoint_step(const struct load_command *cmd, void *vctx) {
    struct entrypoint_ctx *ctx = (struct entrypoint_ctx *)vctx;
    struct umacho_segment seg;

    if (cmd->cmd == LC_MAIN && cmd->cmdsize >= sizeof(struct entry_point_command)) {
        struct entry_point_command ep;

        memcpy(&ep, cmd, sizeof(ep));
        ctx->entryoff = ep.entryoff;
        ctx->field_off = ctx->cmd_off + offsetof(struct entry_point_command, entryoff);
        ctx->have_main = TRUE;
    } else if (cmd->cmd == LC_LOAD_DYLINKER) {
        ctx->have_dylinker = TRUE;
    } else if (cmd->cmd == LC_UUID && cmd->cmdsize >= sizeof(struct uuid_command)) {
        ctx->uuid_off = ctx->cmd_off + offsetof(struct uuid_command, uuid);
    } else if (!ctx->have_main && cmd->cmd == LC_UNIXTHREAD && cmd->cmdsize >= sizeof(struct thread_command)) {
        size_t pc_off = 0;

        ctx->have_pc = thread_pc(cmd, ctx->tramp, &ctx->pc, &pc_off);
        ctx->field_off = ctx->cmd_off + pc_off;
    } else if (umacho_segment(cmd, &seg) && strncmp(seg.name, "__TEXT", sizeof(seg.name)) == 0) {
        ctx->text_vmaddr = seg.vmaddr;
        ctx->first_section = first_section(cmd, seg.is64);
        ctx->have_text = TRUE;
    }

    ctx->cmd_off += cmd->cmdsize;

    return TRUE;
}

boolean_t entrypoint_find(task_t task, mach_vm_address_t base, const struct mach_header *mh, const struct trampoline_ops *tramp, struct entrypoint *ep) {
    size_t header_size = mh->magic == MH_MAGIC_64 ? sizeof(struct mach_header_64) : sizeof(struct mach_header);
    struct entrypoint_ctx ctx = { .tramp = tramp, .cmd_off = header_size };

    if (!umacho_walk(task, base, entrypoint_step, &ctx)) {
        VRMLOG("entrypoint: header invalid or load command table malformed at 0x%llx.", (uint64_t)base);

        return FALSE;
    }

    if (!ctx.have_dylinker) {
        VRMLOG("entrypoint: the program does not use dyld.");

        return FALSE;
    }

    if (ctx.have_main) {
        ep->va = base + ctx.entryoff;
        ep->field_bias = base;
        ep->field_size = sizeof(ctx.entryoff);
    } else if (ctx.have_pc && ctx.have_text) {
        ep->va = base + (ctx.pc - ctx.text_vmaddr);
        ep->field_bias = base - ctx.text_vmaddr;
        ep->field_size = tramp->thread_pc_size;
    } else {
        VRMLOG("entrypoint: no LC_MAIN or LC_UNIXTHREAD found.");

        return FALSE;
    }

    ep->field_va = base + ctx.field_off;
    ep->spare_va = base + header_size + mh->sizeofcmds;
    ep->spare_end = ctx.have_text && ctx.first_section != UINT64_MAX ? base + (ctx.first_section - ctx.text_vmaddr) : ep->spare_va;
    ep->uuid_va = ctx.uuid_off != 0 ? base + ctx.uuid_off : 0;

    return TRUE;
}

boolean_t entrypoint_redirect(task_t task, const struct entrypoint *ep, mach_vm_address_t new_va) {
    uint64_t value = new_va - ep->field_bias;

    return kwrite_exec(task, ep->field_va, &value, ep->field_size);
}

boolean_t entrypoint_change_uuid(task_t task, const struct entrypoint *ep) {
    uint8_t first = 0;

    if (ep->uuid_va == 0) {

        return TRUE;
    }

    if (!umem_read(task, ep->uuid_va, &first, sizeof(first))) {

        return FALSE;
    }

    first ^= 0xFF;

    return kwrite_exec(task, ep->uuid_va, &first, sizeof(first));
}
