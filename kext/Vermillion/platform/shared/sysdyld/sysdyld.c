//
//  sysdyld.c
//  Vermillion
//
//  Created by Requis on 25/12/26.
//

#include <string.h>
#include <sys/fcntl.h>
#include <sys/vnode.h>
#include <IOKit/IOLib.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>

#include "platform/shared/sysdyld/sysdyld.h"
#include "platform/shared/kernelcall/kernelcall.h"
#include "platform/shared/umacho/umacho.h"
#include "platform/shared/vmacho/vmacho.h"
#include "shared/vrmlog.h"

#define SYSDYLD_PATH "/usr/lib/dyld"
#define SYSDYLD_SYMBOLS_MAX (1u << 16)
#define SYSDYLD_STRINGS_MAX (1u << 22)

enum {
    DLOPEN_COMPAT = 0,
    DLSYM_COMPAT,
    DLOPEN,
    DLSYM,
    SYMBOL_COUNT
};

struct image {
    uint8_t uuid[SYSDYLD_UUID_SIZE];
    struct symtab_command symtab;
    uint64_t text_vmaddr;
    boolean_t is64;
    boolean_t have_uuid;
    boolean_t have_symtab;
    boolean_t have_text;
};

struct request {
    cpu_type_t cputype;
    struct sysdyld *out;
    boolean_t found;
};

static const char *const g_names[SYMBOL_COUNT] = { "_dlopen_compat", "_dlsym_compat", "_dlopen", "_dlsym" };

static boolean_t image_step(const struct load_command *cmd, void *ctx) {
    struct image *image = (struct image *)ctx;
    struct umacho_segment seg;

    if (cmd->cmd == LC_UUID && cmd->cmdsize >= sizeof(struct uuid_command)) {
        memcpy(image->uuid, ((const struct uuid_command *)cmd)->uuid, sizeof(image->uuid));
        image->have_uuid = TRUE;
    } else if (cmd->cmd == LC_SYMTAB && cmd->cmdsize >= sizeof(image->symtab)) {
        memcpy(&image->symtab, cmd, sizeof(image->symtab));
        image->have_symtab = TRUE;
    } else if (umacho_segment(cmd, &seg) && strncmp(seg.name, "__TEXT", sizeof(seg.name)) == 0) {
        image->text_vmaddr = seg.vmaddr;
        image->is64 = seg.is64;
        image->have_text = TRUE;
    }

    return TRUE;
}

static void symbol_at(const uint8_t *syms, boolean_t is64, uint32_t index, struct nlist_64 *sym) {
    if (is64) {
        memcpy(sym, syms + (size_t)index * sizeof(*sym), sizeof(*sym));

        return;
    }

    struct nlist narrow;

    memcpy(&narrow, syms + (size_t)index * sizeof(narrow), sizeof(narrow));
    sym->n_un.n_strx = narrow.n_un.n_strx;
    sym->n_type = narrow.n_type;
    sym->n_value = narrow.n_value;
}

static void match_symbols(const struct image *image, const uint8_t *syms, const char *strings, uint64_t *values) {
    uint32_t remaining = SYMBOL_COUNT;

    for (uint32_t i = 0; i < image->symtab.nsyms && remaining > 0; i++) {
        struct nlist_64 sym;

        symbol_at(syms, image->is64, i, &sym);

        if ((sym.n_type & N_STAB) != 0 || (sym.n_type & N_TYPE) != N_SECT || sym.n_un.n_strx >= image->symtab.strsize) {
            continue;
        }

        const char *name = strings + sym.n_un.n_strx;
        size_t room = image->symtab.strsize - sym.n_un.n_strx;

        for (uint32_t n = 0; n < SYMBOL_COUNT; n++) {
            size_t len = strlen(g_names[n]) + 1;

            if (values[n] == 0 && len <= room && memcmp(name, g_names[n], len) == 0) {
                values[n] = sym.n_value;
                remaining--;
                break;
            }
        }
    }
}

static boolean_t read_symbols(struct vnode *vp, off_t offset, const struct image *image, uint64_t *values) {
    uint32_t syms_size = image->symtab.nsyms * (uint32_t)(image->is64 ? sizeof(struct nlist_64) : sizeof(struct nlist));
    uint8_t *syms = IOMalloc(syms_size);
    char *strings = IOMalloc(image->symtab.strsize);
    boolean_t ok = syms != NULL && strings != NULL && vmacho_read(vp, syms, syms_size, offset + image->symtab.symoff) && vmacho_read(vp, strings, image->symtab.strsize, offset + image->symtab.stroff);

    if (ok) {
        match_symbols(image, syms, strings, values);
    }

    if (syms != NULL) {
        IOFree(syms, syms_size);
    }

    if (strings != NULL) {
        IOFree(strings, image->symtab.strsize);
    }

    return ok;
}

static boolean_t read_image(struct vnode *vp, off_t offset, struct sysdyld *out) {
    struct image image = {0};
    uint64_t values[SYMBOL_COUNT] = {0};

    if (!vmacho_walk(vp, offset, image_step, &image) || !image.have_uuid || !image.have_symtab || !image.have_text) {

        return FALSE;
    }

    if (image.symtab.nsyms == 0 || image.symtab.nsyms > SYSDYLD_SYMBOLS_MAX || image.symtab.strsize == 0 || image.symtab.strsize > SYSDYLD_STRINGS_MAX) {

        return FALSE;
    }

    if (!read_symbols(vp, offset, &image, values)) {

        return FALSE;
    }

    boolean_t compat = values[DLOPEN_COMPAT] != 0 && values[DLSYM_COMPAT] != 0;
    uint64_t dlopen_value = values[compat ? DLOPEN_COMPAT : DLOPEN];
    uint64_t dlsym_value = values[compat ? DLSYM_COMPAT : DLSYM];

    if (dlopen_value == 0 || dlsym_value == 0) {

        return FALSE;
    }

    memcpy(out->uuid, image.uuid, sizeof(out->uuid));
    out->dlopen_off = dlopen_value - image.text_vmaddr;
    out->dlsym_off = dlsym_value - image.text_vmaddr;

    return TRUE;
}

static void read_as_kernel(void *arg) {
    struct request *request = (struct request *)arg;
    vfs_context_t ctx = vfs_context_current();
    vnode_t vp = NULLVP;

    if (vnode_open(SYSDYLD_PATH, FREAD, 0, 0, &vp, ctx) != 0) {

        return;
    }

    off_t offset = vmacho_slice_offset(vp, request->cputype);

    request->found = offset >= 0 && read_image(vp, offset, request->out);
    vnode_close(vp, FREAD, ctx);
}

boolean_t sysdyld_read(cpu_type_t cputype, struct sysdyld *out) {
    struct request request = { .cputype = cputype, .out = out, .found = FALSE };

    kernelcall_run(read_as_kernel, &request);

    if (!request.found) {
        VRMLOG("no dlopen and dlsym in %s for cputype 0x%x.", SYSDYLD_PATH, cputype);
    }

    return request.found;
}
