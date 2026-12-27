//
//  execmatch.c
//  Vermillion
//
//  Created by Requis on 22/12/26.
//

#include <stdint.h>
#include <string.h>
#include <sys/errno.h>
#include <sys/param.h>
#include <sys/proc.h>
#include <sys/systm.h>
#include <sys/vnode.h>
#include <kern/locks.h>
#include <kern/task.h>
#include <kern/thread.h>
#include <IOKit/IOLib.h>

#include "platform/shared/execmatch/execmatch.h"
#include "platform/shared/inject/inject.h"
#include "platform/shared/loader/loader.h"
#include "platform/shared/manifest/manifest.h"
#include "platform/shared/osver/osver.h"
#include "platform/shared/procs/procs.h"
#include "platform/shared/sbswap/sbswap.h"
#include "platform/shared/umem/umem.h"
#include "shared/vrmformat.h"
#include "shared/vrmlog.h"

#define LOG_TEXT_MAX 512
#define LOG_LINE_MAX 160

struct match {
    struct match *next;
    int pid;
    struct vnode *vp;
    uint32_t vid;
    off_t offset;
    vm_map_t launcher_map;
    thread_t launcher;
    task_t launched_task;
    void *payload;
    uint32_t size;
    int found;
};

static lck_grp_t *g_grp;
static lck_mtx_t *g_lock;
static struct match *g_matches;

static void match_free(struct match *m) {
    if (m->payload != NULL) {
        manifest_payload_free(m->payload, m->size);
    }

    IOFree(m, sizeof(*m));
}

static boolean_t no_matches(void) {
    return __atomic_load_n(&g_matches, __ATOMIC_RELAXED) == NULL;
}

static struct match **find_locked(int pid) {
    struct match **link = &g_matches;

    while (*link != NULL && (*link)->pid != pid) {
        link = &(*link)->next;
    }

    return link;
}

static struct match *unlink_locked(struct match **link) {
    struct match *m = *link;

    if (m != NULL) {
        *link = m->next;
    }

    return m;
}

static struct match *take_launched(void) {
    if (no_matches()) {

        return NULL;
    }

    lck_mtx_lock(g_lock);

    struct match **link = &g_matches;

    while (*link != NULL && (*link)->launcher != current_thread()) {
        link = &(*link)->next;
    }

    struct match *m = unlink_locked(link);

    lck_mtx_unlock(g_lock);

    return m;
}

static int already_found(int pid, struct vnode *vp, off_t offset) {
    if (no_matches()) {

        return 0;
    }

    lck_mtx_lock(g_lock);

    struct match **link = find_locked(pid);
    struct match *stale = NULL;
    int found = 0;

    if (*link != NULL && (*link)->vp == vp && (*link)->vid == vnode_vid(vp) && (*link)->offset == offset) {
        found = (*link)->found;
    } else {
        stale = unlink_locked(link);
    }

    lck_mtx_unlock(g_lock);

    if (stale != NULL) {
        match_free(stale);
    }

    return found;
}

static struct match *take(int pid) {
    if (no_matches()) {

        return NULL;
    }

    lck_mtx_lock(g_lock);

    struct match *m = unlink_locked(find_locked(pid));

    lck_mtx_unlock(g_lock);

    return m;
}

static int next_pid(int after) {
    int next = 0;

    lck_mtx_lock(g_lock);

    for (struct match *m = g_matches; m != NULL; m = m->next) {
        if (m->pid > after && (next == 0 || m->pid < next)) {
            next = m->pid;
        }
    }

    lck_mtx_unlock(g_lock);

    return next;
}

static void drop_match(int pid) {
    struct match *m = take(pid);

    if (m != NULL) {
        match_free(m);
    }
}

void execmatch_init(void) {
    g_grp = lck_grp_alloc_init("vermillion.execmatch", LCK_GRP_ATTR_NULL);
    g_lock = lck_mtx_alloc_init(g_grp, LCK_ATTR_NULL);
}

int execmatch_find(struct proc *p, struct vnode *vp, off_t offset) {
    int pid = proc_pid(p);
    int found = already_found(pid, vp, offset);

    if (found != 0) {

        return found;
    }

    sbswap_restore(p);

    uint32_t size = 0;
    uint32_t flags = 0;
    void *payload = manifest_match(vp, offset, &size, &flags);

    found = (payload != NULL ? EXECMATCH_TWEAKS : 0) | ((flags & VRM_RULE_UNSANDBOX) != 0 ? EXECMATCH_UNSANDBOX : 0);

    if (found == 0) {

        return 0;
    }

    struct match *m = IOMalloc(sizeof(*m));

    if (m == NULL) {
        if (payload != NULL) {
            manifest_payload_free(payload, size);
        }

        return 0;
    }

    procs_drop_dead(next_pid, drop_match);
    m->pid = pid;
    m->vp = vp;
    m->vid = vnode_vid(vp);
    m->offset = offset;
    m->launcher_map = get_task_map(current_task());
    m->launcher = THREAD_NULL;
    m->launched_task = TASK_NULL;
    m->payload = payload;
    m->size = size;
    m->found = found;

    lck_mtx_lock(g_lock);
    m->next = g_matches;
    g_matches = m;
    lck_mtx_unlock(g_lock);

    VRMTRACE("matched exec pid=%d found=%d", pid, found);

    return found;
}

static boolean_t inject_match(struct match *m, task_t task) {
    if (m->payload == NULL || task == TASK_NULL) {
        match_free(m);

        return FALSE;
    }

    struct inject_slots slots;
    int pid = m->pid;
    boolean_t injected = inject_proc(task, pid, manifest_loader_path(), m->payload, m->size, &slots);

    match_free(m);

    if (injected && (!osver_cache_mapped_at_launch() || inject_fill_slots(task, pid, &slots))) {
        (void)sbswap_arm(pid, &slots);
    }

    return injected;
}

boolean_t execmatch_inject(struct proc *p, task_t task) {
    struct match *m = take(proc_pid(p));

    return m != NULL && inject_match(m, task);
}

void execmatch_await_launch(struct proc *p, task_t task) {
    lck_mtx_lock(g_lock);

    struct match *m = *find_locked(proc_pid(p));

    if (m != NULL) {
        m->launcher = current_thread();
        m->launched_task = task;
    }

    lck_mtx_unlock(g_lock);
}

void execmatch_inject_launched(void) {
    struct match *m = take_launched();

    if (m != NULL) {
        (void)inject_match(m, m->launched_task);
    }
}

void execmatch_forget_launch(void) {
    struct match *m = take_launched();

    if (m != NULL) {
        match_free(m);
    }
}

void execmatch_inject_started(struct proc *p) {
    if (no_matches()) {

        return;
    }

    lck_mtx_lock(g_lock);

    struct match *m = *find_locked(proc_pid(p));
    boolean_t started = m != NULL && m->launcher_map != get_task_map(current_task());

    lck_mtx_unlock(g_lock);

    if (started) {
        (void)execmatch_inject(p, current_task());
    }
}

void execmatch_signal(struct proc *p, int signal) {
    struct inject_slots slots;
    int pid = proc_pid(p);

    if (signal == VRM_SIGNAL_LIFT && sbswap_take_slots(pid, &slots) && inject_fill_slots(current_task(), pid, &slots)) {
        sbswap_lift(p);
    } else if (signal == VRM_SIGNAL_RESTORE) {
        sbswap_restore(p);
    }
}

void execmatch_log(struct proc *p, user_addr_t message) {
    char name[MAXCOMLEN + 1], text[LOG_TEXT_MAX] = {0}, line[LOG_LINE_MAX];
    int pid = proc_pid(p);
    size_t len;

    if (!sbswap_is_loading(pid)) {

        return;
    }

    int error = copyinstr(message, text, sizeof(text), &len);

    if (error != 0 && error != ENAMETOOLONG) {

        return;
    }

    text[sizeof(text) - 1] = '\0';
    proc_selfname(name, sizeof(name));

    for (char *c = text; *c != '\0'; c++) {
        if ((uint8_t)*c < ' ') {
            *c = ' ';
        }
    }

    for (const char *rest = text; *rest != '\0'; rest += strlen(line)) {
        strlcpy(line, rest, sizeof(line));
        VRMLOG("pid=%d %s: %s", pid, name, line);
    }
}

void execmatch_drop(struct proc *p) {
    int pid = proc_pid(p);

    sbswap_drop(pid);
    drop_match(pid);
}
