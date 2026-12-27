//
//  machcmds.c
//  Vermillion
//
//  Created by Requis on 25/12/26.
//

#include <string.h>
#include <IOKit/IOLib.h>
#include <mach-o/loader.h>

#include "platform/shared/machcmds/machcmds.h"

#define FIRST_READ 4096
#define SIZE_MAX_ALLOWED (1024 * 1024)

static boolean_t read_rest(machcmds_read_fn read, const void *source, struct machcmds *cmds, size_t got) {
    size_t total = cmds->header_size + cmds->size;

    if (total <= got) {

        return TRUE;
    }

    uint8_t *buf = IOMalloc(total);

    if (buf == NULL) {

        return FALSE;
    }

    memcpy(buf, cmds->buf, got);
    IOFree(cmds->buf, cmds->buf_size);
    cmds->buf = buf;
    cmds->buf_size = total;

    return read(source, got, buf + got, total - got) == total - got;
}

boolean_t machcmds_read(machcmds_read_fn read, const void *source, struct machcmds *cmds) {
    struct mach_header mh;

    cmds->buf_size = FIRST_READ;
    cmds->buf = IOMalloc(cmds->buf_size);

    if (cmds->buf == NULL) {

        return FALSE;
    }

    size_t got = read(source, 0, cmds->buf, cmds->buf_size);

    if (got < sizeof(struct mach_header_64)) {
        machcmds_free(cmds);

        return FALSE;
    }

    memcpy(&mh, cmds->buf, sizeof(mh));
    cmds->header_size = mh.magic == MH_MAGIC_64 ? sizeof(struct mach_header_64) : sizeof(struct mach_header);
    cmds->size = mh.sizeofcmds;
    cmds->count = mh.ncmds;

    if ((mh.magic != MH_MAGIC_64 && mh.magic != MH_MAGIC) || mh.sizeofcmds > SIZE_MAX_ALLOWED || !read_rest(read, source, cmds, got)) {
        machcmds_free(cmds);

        return FALSE;
    }

    return TRUE;
}

boolean_t machcmds_walk(const struct machcmds *cmds, machcmds_step_fn step, void *ctx) {
    const uint8_t *first = cmds->buf + cmds->header_size;
    uint32_t off = 0;

    for (uint32_t i = 0; i < cmds->count; i++) {
        const struct load_command *cmd = (const struct load_command *)(first + off);

        if (cmds->size - off < sizeof(*cmd) || cmd->cmdsize < sizeof(*cmd) || cmd->cmdsize > cmds->size - off || cmd->cmdsize % sizeof(uint32_t) != 0) {

            return FALSE;
        }

        if (!step(cmd, ctx)) {
            break;
        }

        off += cmd->cmdsize;
    }

    return TRUE;
}

void machcmds_free(struct machcmds *cmds) {
    IOFree(cmds->buf, cmds->buf_size);
    cmds->buf = NULL;
}
