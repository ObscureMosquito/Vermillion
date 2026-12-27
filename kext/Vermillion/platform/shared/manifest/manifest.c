//
//  manifest.c
//  Vermillion
//
//  Created by Requis on 17/12/26.
//

#include <mach/boolean.h>
#include <stdint.h>
#include <string.h>
#include <sys/vnode.h>
#include <sys/uio.h>
#include <sys/fcntl.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <kern/locks.h>
#include <IOKit/IOLib.h>

#include "platform/shared/manifest/manifest.h"
#include "platform/shared/home/home.h"
#include "platform/shared/kernelcall/kernelcall.h"
#include "platform/shared/loader/loader.h"
#include "platform/shared/vmacho/vmacho.h"
#include "shared/vrmformat.h"
#include "shared/vrmlog.h"

struct rule_kinds {
    boolean_t exec;
    boolean_t dylib;
};

static char g_home[HOME_PATH_MAX];
static char g_manifest_path[HOME_PATH_MAX];
static char g_loader_path[HOME_PATH_MAX];
static lck_grp_t *g_grp;
static lck_rw_t *g_lock;
static lck_mtx_t *g_load_lock;
static boolean_t g_loaded;
static uint8_t *g_buf;
static uint32_t g_buf_size;
static struct rule_kinds g_kinds;

static boolean_t str_valid(const uint8_t *strtab, uint32_t strtab_len, uint32_t off) {
    if ((uint64_t)off + 2 > strtab_len) {

        return FALSE;
    }

    uint16_t len;
    memcpy(&len, strtab + off, sizeof(len));

    if ((uint64_t)off + 2 + len + 1 > strtab_len) {

        return FALSE;
    }

    return strtab[off + 2 + len] == 0;
}

static boolean_t manifest_validate(const uint8_t *buf, uint32_t size, struct rule_kinds *kinds) {
    if (size < sizeof(struct vrm_header)) {

        return FALSE;
    }

    const struct vrm_header *h = (const struct vrm_header *)buf;

    if (memcmp(h->magic, VRM_MAGIC, 4) != 0 || h->rule_count > VRM_MAX_RULES) {

        return FALSE;
    }

    uint64_t off = sizeof(struct vrm_header);
    uint64_t rules_sz = (uint64_t)h->rule_count * sizeof(struct vrm_rule);
    uint64_t trefs_sz = (uint64_t)h->tweak_ref_count * sizeof(uint32_t);

    if (off + rules_sz > size) {

        return FALSE;
    }

    const struct vrm_rule *rules = (const struct vrm_rule *)(buf + off);
    off += rules_sz;

    if (off + trefs_sz > size) {

        return FALSE;
    }

    const uint32_t *trefs = (const uint32_t *)(buf + off);
    off += trefs_sz;

    if (off + h->strtab_len > size) {

        return FALSE;
    }

    const uint8_t *strtab = buf + off;
    uint32_t strtab_len = h->strtab_len;

    for (uint32_t i = 0; i < h->rule_count; i++) {
        const struct vrm_rule *r = &rules[i];

        if (r->kind > VRM_MATCH_DYLIB_NAME || (r->flags & ~VRM_RULE_UNSANDBOX) != 0) {

            return FALSE;
        }

        if (r->kind == VRM_MATCH_DYLIB_PATH || r->kind == VRM_MATCH_DYLIB_NAME) {
            kinds->dylib = TRUE;
        } else {
            kinds->exec = TRUE;
        }

        if (r->tweak_first > h->tweak_ref_count || r->tweak_count > h->tweak_ref_count - r->tweak_first) {

            return FALSE;
        }

        if (!str_valid(strtab, strtab_len, r->str_off)) {

            return FALSE;
        }
    }

    for (uint32_t i = 0; i < h->tweak_ref_count; i++) {
        if (!str_valid(strtab, strtab_len, trefs[i])) {

            return FALSE;
        }
    }

    return TRUE;
}

static void manifest_swap(uint8_t *buf, uint32_t size, struct rule_kinds kinds) {
    lck_rw_lock_exclusive(g_lock);
    uint8_t *old = g_buf;
    uint32_t old_size = g_buf_size;
    g_buf = buf;
    g_buf_size = size;
    __atomic_store_n(&g_kinds.exec, kinds.exec, __ATOMIC_RELAXED);
    __atomic_store_n(&g_kinds.dylib, kinds.dylib, __ATOMIC_RELAXED);
    lck_rw_unlock_exclusive(g_lock);

    if (old) {
        IOFree(old, old_size);
    }
}

static void find_home(void) {
    if (!home_path(g_home, sizeof(g_home))) {
        VRMLOG("could not tell which system this is, no tweaks will load.");
        g_loaded = TRUE;

        return;
    }

    (void)snprintf(g_manifest_path, sizeof(g_manifest_path), "%s/manifest", g_home);
    (void)snprintf(g_loader_path, sizeof(g_loader_path), "%s/loader.dylib", g_home);
}

void manifest_init(void) {
    find_home();
    g_grp = lck_grp_alloc_init("vermillion.manifest", LCK_GRP_ATTR_NULL);
    g_lock = lck_rw_alloc_init(g_grp, LCK_ATTR_NULL);
    g_load_lock = lck_mtx_alloc_init(g_grp, LCK_ATTR_NULL);
}

static int manifest_load(void) {
    vfs_context_t ctx = vfs_context_current();
    vnode_t vp = NULLVP;
    int err = vnode_open(g_manifest_path, FREAD, 0, 0, &vp, ctx);

    if (err != 0) {

        return err;
    }

    struct vnode_attr va;
    VATTR_INIT(&va);
    VATTR_WANTED(&va, va_data_size);
    err = vnode_getattr(vp, &va, ctx);

    if (err != 0) {
        vnode_close(vp, FREAD, ctx);

        return err;
    }

    if (!VATTR_IS_SUPPORTED(&va, va_data_size) || va.va_data_size < sizeof(struct vrm_header) || va.va_data_size > VRM_MAX_SIZE) {
        vnode_close(vp, FREAD, ctx);

        return EINVAL;
    }

    uint32_t size = (uint32_t)va.va_data_size;
    uint8_t *buf = IOMalloc(size);

    if (!buf) {
        vnode_close(vp, FREAD, ctx);

        return ENOMEM;
    }

    int resid = 0;
    err = vn_rdwr(UIO_READ, vp, (caddr_t)buf, (int)size, 0, UIO_SYSSPACE, IO_NODELOCKED, vfs_context_ucred(ctx), &resid, vfs_context_proc(ctx));
    vnode_close(vp, FREAD, ctx);

    if (err != 0 || resid != 0) {
        IOFree(buf, size);

        return err ? err : EIO;
    }

    struct rule_kinds kinds = {0};

    if (!manifest_validate(buf, size, &kinds)) {
        IOFree(buf, size);
        VRMLOG("%s is not valid, the rules did not change.", g_manifest_path);

        return EINVAL;
    }

    manifest_swap(buf, size, kinds);
    VRMLOG("manifest loaded: %s, %u bytes, dylib_rules=%d", g_manifest_path, size, kinds.dylib);

    return 0;
}

static boolean_t home_exists(void) {
    vnode_t vp = NULLVP;

    if (vnode_lookup(g_home, 0, &vp, vfs_context_current()) != 0) {

        return FALSE;
    }

    vnode_put(vp);

    return TRUE;
}

static int load_locked(void) {
    int error = manifest_load();

    if (error == 0 || error == EINVAL || (error == ENOENT && home_exists())) {
        __atomic_store_n(&g_loaded, TRUE, __ATOMIC_RELEASE);
    }

    return error;
}

static void load_as_kernel(void *arg) {
    int *error = (int *)arg;

    *error = load_locked();
}

static int load_on_kernel_thread_locked(void) {
    int error = EAGAIN;

    kernelcall_run(load_as_kernel, &error);

    return error;
}

static void manifest_first_load(void) {
    if (__atomic_load_n(&g_loaded, __ATOMIC_ACQUIRE)) {

        return;
    }

    lck_mtx_lock(g_load_lock);

    if (!g_loaded) {
        (void)load_on_kernel_thread_locked();
    }

    lck_mtx_unlock(g_load_lock);
}

static const char *leaf(const char *path) {
    const char *name = path;

    for (const char *p = path; *p; p++) {
        if (*p == '/') {
            name = p + 1;
        }
    }

    return name;
}

static boolean_t is_dylib(const char *path, size_t len, uint32_t kind, const char *want, size_t want_len) {
    if (len < want_len || memcmp(path + len - want_len, want, want_len) != 0) {

        return FALSE;
    }

    return len == want_len || (kind == VRM_MATCH_DYLIB_NAME && path[len - want_len - 1] == '/');
}

static boolean_t dylib_matches(const struct vmacho_dylibs *dylibs, uint32_t kind, const char *want, size_t want_len) {
    uint32_t len = 0;

    for (uint32_t off = 0; off < dylibs->used; off += len) {
        memcpy(&len, dylibs->list + off, sizeof(len));
        off += (uint32_t)sizeof(len);

        if (is_dylib((const char *)dylibs->list + off, len, kind, want, want_len)) {

            return TRUE;
        }
    }

    return FALSE;
}

static boolean_t rule_matches(const struct vrm_rule *r, const char *path, const char *name, const struct vmacho_dylibs *dylibs, const uint8_t *strtab) {
    const char *want = (const char *)(strtab + r->str_off + 2);
    uint16_t want_len;

    if (r->kind == VRM_MATCH_EXEC_PATH) {

        return strcmp(path, want) == 0;
    }

    if (r->kind == VRM_MATCH_EXEC_NAME) {

        return strcmp(name, want) == 0;
    }

    memcpy(&want_len, strtab + r->str_off, sizeof(want_len));

    return dylib_matches(dylibs, r->kind, want, want_len);
}

struct manifest_view {
    const struct vrm_header *h;
    const struct vrm_rule *rules;
    const uint32_t *trefs;
    const uint8_t *strtab;
};

static void view_locked(struct manifest_view *v) {
    v->h = (const struct vrm_header *)g_buf;
    v->rules = (const struct vrm_rule *)(g_buf + sizeof(struct vrm_header));
    v->trefs = (const uint32_t *)(v->rules + v->h->rule_count);
    v->strtab = (const uint8_t *)(v->trefs + v->h->tweak_ref_count);
}

static void *match_locked(const struct manifest_view *v, const char *path, const struct vmacho_dylibs *dylibs, uint32_t *out_size, uint32_t *out_flags) {
    const char *name = leaf(path);
    uint32_t picked[VRM_INJECT_MAX];
    uint32_t count = 0;
    uint32_t bytes = 0;
    boolean_t full = FALSE;

    for (uint32_t i = 0; i < v->h->rule_count; i++) {
        const struct vrm_rule *r = &v->rules[i];

        if (!rule_matches(r, path, name, dylibs, v->strtab)) {
            continue;
        }

        *out_flags |= r->flags;

        for (uint32_t j = 0; j < r->tweak_count; j++) {
            uint32_t off = v->trefs[r->tweak_first + j];
            boolean_t seen = FALSE;

            for (uint32_t k = 0; k < count; k++) {
                if (picked[k] == off) {
                    seen = TRUE;
                    break;
                }
            }

            if (seen) {
                continue;
            }

            if (count == VRM_INJECT_MAX) {
                full = TRUE;
                break;
            }

            uint16_t len;
            memcpy(&len, v->strtab + off, sizeof(len));
            picked[count++] = off;
            bytes += (uint32_t)len + 1;
        }
    }

    if (count == 0) {

        return NULL;
    }

    if (full) {
        VRMLOG("%s matches more than %d tweaks, the rest will not load.", path[0] != '\0' ? path : "a program", VRM_INJECT_MAX);
    }

    uint32_t size = (uint32_t)sizeof(struct payload) + bytes;
    uint8_t *buf = IOMalloc(size);

    if (buf == NULL) {

        return NULL;
    }

    struct payload *pl = (struct payload *)buf;
    memcpy(pl->magic, VRM_INJECT_MAGIC, sizeof(pl->magic));
    pl->count = count;
    pl->total_size = size;

    uint8_t *w = buf + sizeof(struct payload);

    for (uint32_t k = 0; k < count; k++) {
        uint16_t len;
        memcpy(&len, v->strtab + picked[k], sizeof(len));
        memcpy(w, v->strtab + picked[k] + 2, (size_t)len + 1);
        w += (size_t)len + 1;
    }

    *out_size = size;

    return buf;
}

boolean_t manifest_has_dylib_rules(void) {
    manifest_first_load();

    return __atomic_load_n(&g_kinds.dylib, __ATOMIC_RELAXED);
}

const char *manifest_loader_path(void) {
    return g_loader_path;
}

void *manifest_match(struct vnode *vp, off_t offset, uint32_t *out_size, uint32_t *out_flags) {
    manifest_first_load();

    boolean_t by_path = __atomic_load_n(&g_kinds.exec, __ATOMIC_RELAXED);
    boolean_t by_dylib = __atomic_load_n(&g_kinds.dylib, __ATOMIC_RELAXED);

    if (!by_path && !by_dylib) {

        return NULL;
    }

    char path[MAXPATHLEN];
    int len = (int)sizeof(path);

    if (!by_path || vn_getpath(vp, path, &len) != 0) {
        path[0] = '\0';
    }

    struct vmacho_dylibs dylibs = {0};
    void *payload = NULL;

    if (by_dylib) {
        vmacho_dylibs_read(vp, offset, &dylibs);
    }

    lck_rw_lock_shared(g_lock);

    if (g_buf != NULL) {
        struct manifest_view v;

        view_locked(&v);
        payload = match_locked(&v, path, &dylibs, out_size, out_flags);
    }

    lck_rw_unlock_shared(g_lock);

    vmacho_dylibs_free(&dylibs);

    return payload;
}

void manifest_payload_free(void *payload, uint32_t size) {
    IOFree(payload, size);
}

static int manifest_reload_sysctl SYSCTL_HANDLER_ARGS {
#pragma unused(arg1, arg2)
    int val = 0;
    int error = sysctl_handle_int(oidp, &val, 0, req);

    if (error != 0 || req->newptr == USER_ADDR_NULL) {

        return error;
    }

    lck_mtx_lock(g_load_lock);
    error = load_on_kernel_thread_locked();

    if (error == ENOENT) {
        manifest_swap(NULL, 0, (struct rule_kinds){0});
        error = 0;
    }

    lck_mtx_unlock(g_load_lock);

    return error;
}

SYSCTL_NODE(, OID_AUTO, vermillion, CTLFLAG_RW | CTLFLAG_LOCKED, 0, "Vermillion");
SYSCTL_PROC(_vermillion, OID_AUTO, reload, CTLTYPE_INT | CTLFLAG_WR | CTLFLAG_LOCKED, 0, 0, manifest_reload_sysctl, "I", "reload the injection manifest");

void manifest_reload_register(void) {
    sysctl_register_oid(&sysctl__vermillion);
    sysctl_register_oid(&sysctl__vermillion_reload);
}
