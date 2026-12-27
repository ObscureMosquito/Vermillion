//
//  machcmds.h
//  Vermillion
//
//  Created by Requis on 25/12/26.
//

#ifndef VERMILLION_MACHCMDS_H
#define VERMILLION_MACHCMDS_H

#include <mach/boolean.h>
#include <stddef.h>
#include <stdint.h>

struct load_command;

struct machcmds {
    uint8_t *buf;
    size_t buf_size;
    size_t header_size;
    uint32_t size;
    uint32_t count;
};

typedef size_t (*machcmds_read_fn)(const void *source, uint64_t offset, void *buf, size_t len);
typedef boolean_t (*machcmds_step_fn)(const struct load_command *cmd, void *ctx);

boolean_t machcmds_read(machcmds_read_fn read, const void *source, struct machcmds *cmds);
boolean_t machcmds_walk(const struct machcmds *cmds, machcmds_step_fn step, void *ctx);
void machcmds_free(struct machcmds *cmds);

#endif
