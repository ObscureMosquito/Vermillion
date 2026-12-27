//
//  manifest.h
//  Vermillion
//
//  Created by Requis on 17/12/26.
//

#ifndef VERMILLION_MANIFEST_H
#define VERMILLION_MANIFEST_H

#include <mach/boolean.h>
#include <stdint.h>
#include <sys/types.h>

struct vnode;

void manifest_init(void);
boolean_t manifest_has_dylib_rules(void);
const char *manifest_loader_path(void);
void *manifest_match(struct vnode *vp, off_t offset, uint32_t *out_size, uint32_t *out_flags);
void manifest_payload_free(void *payload, uint32_t size);
void manifest_reload_register(void);

#endif
