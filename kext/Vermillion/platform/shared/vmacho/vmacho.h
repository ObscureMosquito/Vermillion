//
//  vmacho.h
//  Vermillion
//
//  Created by Requis on 19/12/26.
//

#ifndef VERMILLION_VMACHO_H
#define VERMILLION_VMACHO_H

#include <stdint.h>
#include <sys/types.h>
#include <mach/machine.h>

#include "platform/shared/machcmds/machcmds.h"

struct vnode;

struct vmacho_dylibs {
    uint8_t *list;
    uint32_t used;
    uint32_t size;
};

boolean_t vmacho_read(struct vnode *vp, void *buf, uint32_t len, off_t offset);
boolean_t vmacho_walk(struct vnode *vp, off_t offset, machcmds_step_fn step, void *ctx);
off_t vmacho_slice_offset(struct vnode *vp, cpu_type_t cputype);
void vmacho_dylibs_read(struct vnode *vp, off_t offset, struct vmacho_dylibs *dylibs);
void vmacho_dylibs_free(struct vmacho_dylibs *dylibs);

#endif
