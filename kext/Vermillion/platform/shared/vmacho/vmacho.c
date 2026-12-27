//
//  vmacho.c
//  Vermillion
//
//  Created by Requis on 19/12/26.
//

#include <mach/boolean.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <sys/vnode.h>
#include <sys/uio.h>
#include <libkern/OSByteOrder.h>
#include <IOKit/IOLib.h>
#include <mach-o/loader.h>
#include <mach-o/fat.h>

#include "platform/shared/vmacho/vmacho.h"

#define VMACHO_FAT_MAX 32

#define VMACHO_HEAD_SIZE (sizeof(struct fat_header) + VMACHO_FAT_MAX * sizeof(struct fat_arch))

struct slice {
    struct vnode *vp;
    off_t offset;
};

static uint32_t vmacho_read_upto(struct vnode *vp, void *buf, uint32_t len, off_t offset) {
    vfs_context_t ctx = vfs_context_current();
    int resid = 0;

    if (vn_rdwr(UIO_READ, vp, (caddr_t)buf, (int)len, offset, UIO_SYSSPACE, IO_NODELOCKED, vfs_context_ucred(ctx), &resid, vfs_context_proc(ctx)) != 0 || resid < 0 || (uint32_t)resid > len) {

        return 0;
    }

    return len - (uint32_t)resid;
}

boolean_t vmacho_read(struct vnode *vp, void *buf, uint32_t len, off_t offset) {
    return vmacho_read_upto(vp, buf, len, offset) == len;
}

off_t vmacho_slice_offset(struct vnode *vp, cpu_type_t cputype) {
    uint8_t head[VMACHO_HEAD_SIZE];
    uint32_t got = vp == NULL ? 0 : vmacho_read_upto(vp, head, sizeof(head), 0);
    struct fat_header fh;

    if (got < sizeof(struct mach_header_64)) {

        return -1;
    }

    memcpy(&fh, head, sizeof(fh));

    if (OSSwapBigToHostInt32(fh.magic) != FAT_MAGIC) {
        struct mach_header mh;

        memcpy(&mh, head, sizeof(mh));

        return (mh.magic == MH_MAGIC_64 || mh.magic == MH_MAGIC) && mh.cputype == cputype ? 0 : -1;
    }

    uint32_t count = OSSwapBigToHostInt32(fh.nfat_arch);

    if (count == 0 || count > VMACHO_FAT_MAX || got < sizeof(fh) + count * sizeof(struct fat_arch)) {

        return -1;
    }

    for (uint32_t i = 0; i < count; i++) {
        struct fat_arch fa;

        memcpy(&fa, head + sizeof(fh) + i * sizeof(fa), sizeof(fa));

        if ((cpu_type_t)OSSwapBigToHostInt32((uint32_t)fa.cputype) == cputype) {

            return (off_t)OSSwapBigToHostInt32(fa.offset);
        }
    }

    return -1;
}

static size_t read_slice(const void *source, uint64_t offset, void *buf, size_t len) {
    const struct slice *slice = (const struct slice *)source;

    return vmacho_read_upto(slice->vp, buf, (uint32_t)len, slice->offset + (off_t)offset);
}

static boolean_t read_commands(struct vnode *vp, off_t offset, struct machcmds *cmds) {
    struct slice slice = { .vp = vp, .offset = offset };

    return vp != NULL && offset >= 0 && machcmds_read(read_slice, &slice, cmds);
}

boolean_t vmacho_walk(struct vnode *vp, off_t offset, machcmds_step_fn step, void *ctx) {
    struct machcmds cmds;

    if (!read_commands(vp, offset, &cmds)) {

        return FALSE;
    }

    boolean_t ok = machcmds_walk(&cmds, step, ctx);

    machcmds_free(&cmds);

    return ok;
}

static boolean_t is_dylib_cmd(uint32_t cmd) {
    return cmd == LC_LOAD_DYLIB || cmd == LC_LOAD_WEAK_DYLIB || cmd == LC_REEXPORT_DYLIB || cmd == LC_LOAD_UPWARD_DYLIB || cmd == LC_LAZY_LOAD_DYLIB;
}

static boolean_t dylibs_step(const struct load_command *cmd, void *ctx) {
    struct vmacho_dylibs *dylibs = (struct vmacho_dylibs *)ctx;

    if (!is_dylib_cmd(cmd->cmd) || cmd->cmdsize <= sizeof(struct dylib_command)) {

        return TRUE;
    }

    uint32_t name_off = ((const struct dylib_command *)cmd)->dylib.name.offset;

    if (name_off < sizeof(struct dylib_command) || name_off >= cmd->cmdsize) {

        return TRUE;
    }

    const char *name = (const char *)cmd + name_off;
    uint32_t max = cmd->cmdsize - name_off;
    uint32_t len = (uint32_t)strnlen(name, max);

    if (len > 0 && len < max) {
        memcpy(dylibs->list + dylibs->used, &len, sizeof(len));
        memcpy(dylibs->list + dylibs->used + sizeof(len), name, len);
        dylibs->used += (uint32_t)sizeof(len) + len;
    }

    return TRUE;
}

void vmacho_dylibs_read(struct vnode *vp, off_t offset, struct vmacho_dylibs *dylibs) {
    struct machcmds cmds;

    if (!read_commands(vp, offset, &cmds)) {

        return;
    }

    dylibs->size = cmds.size;
    dylibs->list = cmds.size != 0 ? IOMalloc(cmds.size) : NULL;

    if (dylibs->list != NULL) {
        (void)machcmds_walk(&cmds, dylibs_step, dylibs);
    }

    machcmds_free(&cmds);
}

void vmacho_dylibs_free(struct vmacho_dylibs *dylibs) {
    if (dylibs->list != NULL) {
        IOFree(dylibs->list, dylibs->size);
    }
}
