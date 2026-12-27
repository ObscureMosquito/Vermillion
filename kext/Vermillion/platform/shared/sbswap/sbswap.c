//
//  sbswap.c
//  Vermillion
//
//  Created by Requis on 24/12/26.
//

#include <ptrauth.h>
#include <sys/param.h>
#include <sys/kauth.h>
#include <sys/proc.h>
#include <sys/ucred.h>
#include <sys/vm.h>
#include <kern/locks.h>
#include <kern/thread.h>
#include <IOKit/IOLib.h>

#include "platform/shared/sbswap/sbswap.h"
#include "platform/shared/inject/inject.h"
#include "platform/shared/macf/macf.h"
#include "platform/shared/procs/procs.h"
#include "shared/vrmlog.h"

#define EMPTY_SLOT ((void *)-1)
#define PID_LIMIT 100000u
#define BITS_PER_WORD 32u

struct session {
    struct session *next;
    int pid;
    struct inject_slots slots;
    kauth_cred_t original;
};

struct pending_launch {
    struct pending_launch *next;
    thread_t launcher;
};

struct label_slots {
    void *owner;
    void *slots[];
};

extern proc_t kernproc;

static lck_grp_t *g_grp;
static lck_mtx_t *g_lock;
static struct session *g_sessions;
static struct pending_launch *g_pending;
static uint32_t g_exempt[PID_LIMIT / BITS_PER_WORD];
static const struct mac_policy_conf *g_sandbox;
static kauth_cred_t g_unsandboxed;
static kauth_cred_t g_source;
static thread_t g_updating;

static boolean_t no_sessions(void) {
    return __atomic_load_n(&g_sessions, __ATOMIC_RELAXED) == NULL;
}

static boolean_t no_pending(void) {
    return __atomic_load_n(&g_pending, __ATOMIC_RELAXED) == NULL;
}

static struct session **find_locked(int pid) {
    struct session **link = &g_sessions;

    while (*link != NULL && (*link)->pid != pid) {
        link = &(*link)->next;
    }

    return link;
}

static struct session *unlink_locked(struct session **link) {
    struct session *s = *link;

    if (s != NULL) {
        __atomic_store_n(link, s->next, __ATOMIC_RELEASE);
    }

    return s;
}

static void session_free(struct session *s) {
    if (s->original != NULL) {
        kauth_cred_unref(&s->original);
    }

    IOFree(s, sizeof(*s));
}

static void drop_locked(int pid) {
    struct session *s = unlink_locked(find_locked(pid));

    if (s != NULL) {
        session_free(s);
    }
}

static void set_exempt(int pid, boolean_t exempt) {
    if ((uint32_t)pid >= PID_LIMIT || sbswap_is_exempt(pid) == exempt) {

        return;
    }

    uint32_t *word = &g_exempt[(uint32_t)pid / BITS_PER_WORD];
    uint32_t bit = 1u << ((uint32_t)pid % BITS_PER_WORD);

    if (exempt) {
        (void)__atomic_fetch_or(word, bit, __ATOMIC_RELAXED);
    } else {
        (void)__atomic_fetch_and(word, ~bit, __ATOMIC_RELAXED);
    }
}

static boolean_t take_pending(void) {
    if (no_pending()) {

        return FALSE;
    }

    lck_mtx_lock(g_lock);

    struct pending_launch **link = &g_pending;

    while (*link != NULL && (*link)->launcher != current_thread()) {
        link = &(*link)->next;
    }

    struct pending_launch *launch = *link;
    boolean_t found = launch != NULL;

    if (found) {
        *link = launch->next;
        IOFree(launch, sizeof(*launch));
    }

    lck_mtx_unlock(g_lock);

    return found;
}

static void remove_sandbox(kauth_cred_t cred) {
    const struct mac_policy_conf *sandbox = __atomic_load_n(&g_sandbox, __ATOMIC_RELAXED);

    if (sandbox != NULL) {
        sandbox->mpc_ops->cred_label_associate(g_unsandboxed, cred);
    }
}

static boolean_t is_sandboxed(kauth_cred_t cred) {
    const struct mac_policy_conf *sandbox = __atomic_load_n(&g_sandbox, __ATOMIC_RELAXED);

    if (sandbox == NULL) {

        return FALSE;
    }

    const struct label_slots *label = (const struct label_slots *)cred->cr_label;
    void *value = ptrauth_strip(label->slots[*sandbox->mpc_field_off], ptrauth_key_process_independent_data);

    return value != NULL && value != EMPTY_SLOT;
}

static void copy_sandbox_locked(struct proc *p, kauth_cred_t source) {
    kauth_cred_t current = kauth_cred_proc_ref(p);

    g_source = source;
    __atomic_store_n(&g_updating, current_thread(), __ATOMIC_RELAXED);
    (void)kauth_proc_label_update(p, current->cr_label);
    __atomic_store_n(&g_updating, NULL, __ATOMIC_RELAXED);
    kauth_cred_unref(&current);
}

void sbswap_label_update(kauth_cred_t cred) {
    if (__atomic_load_n(&g_updating, __ATOMIC_RELAXED) == current_thread()) {
        g_sandbox->mpc_ops->cred_label_associate(g_source, cred);

        return;
    }

    if (sbswap_is_exempt(proc_selfpid())) {
        remove_sandbox(cred);
    }
}

boolean_t sbswap_is_exempt(int pid) {
    if ((uint32_t)pid >= PID_LIMIT) {

        return FALSE;
    }

    uint32_t word = __atomic_load_n(&g_exempt[(uint32_t)pid / BITS_PER_WORD], __ATOMIC_RELAXED);

    return ((word >> ((uint32_t)pid % BITS_PER_WORD)) & 1u) != 0;
}

void sbswap_launch(int pid, boolean_t exempt, kauth_cred_t new_cred) {
    set_exempt(pid, exempt);

    if (exempt) {
        remove_sandbox(new_cred);
        VRMTRACE("pid=%d runs without a sandbox", pid);
    }
}

void sbswap_launch_later(int pid, boolean_t exempt) {
    set_exempt(pid, exempt);
    (void)take_pending();

    struct pending_launch *launch = exempt ? IOMalloc(sizeof(*launch)) : NULL;

    if (launch == NULL) {

        return;
    }

    launch->launcher = current_thread();

    lck_mtx_lock(g_lock);
    launch->next = g_pending;
    g_pending = launch;
    lck_mtx_unlock(g_lock);
}

void sbswap_launch_now(kauth_cred_t new_cred) {
    if (take_pending()) {
        remove_sandbox(new_cred);
    }
}

void sbswap_init(void) {
    g_grp = lck_grp_alloc_init("vermillion.sbswap", LCK_GRP_ATTR_NULL);
    g_lock = lck_mtx_alloc_init(g_grp, LCK_ATTR_NULL);
    g_unsandboxed = kauth_cred_proc_ref(kernproc);
}

void sbswap_enable(const struct mac_policy_conf *sandbox) {
    if (sandbox == NULL || sandbox->mpc_field_off == NULL || sandbox->mpc_ops->cred_label_associate == NULL) {
        VRMLOG("Sandbox policy not found, sandboxed programs keep their sandbox while tweaks load.");

        return;
    }

    __atomic_store_n(&g_sandbox, sandbox, __ATOMIC_RELAXED);
}

static int next_pid(int after) {
    int next = 0;

    lck_mtx_lock(g_lock);

    for (struct session *s = g_sessions; s != NULL; s = s->next) {
        if (s->pid > after && (next == 0 || s->pid < next)) {
            next = s->pid;
        }
    }

    lck_mtx_unlock(g_lock);

    return next;
}

static boolean_t add_session(int pid, const struct inject_slots *slots) {
    struct session *s = IOMalloc(sizeof(*s));

    if (s == NULL) {

        return FALSE;
    }

    s->pid = pid;
    s->slots = *slots;
    s->original = NULL;

    lck_mtx_lock(g_lock);
    s->next = g_sessions;
    g_sessions = s;
    lck_mtx_unlock(g_lock);

    return TRUE;
}

boolean_t sbswap_arm(int pid, const struct inject_slots *slots) {
    procs_drop_dead(next_pid, sbswap_drop);

    return add_session(pid, slots);
}

boolean_t sbswap_is_loading(int pid) {
    if (no_sessions()) {

        return FALSE;
    }

    lck_mtx_lock(g_lock);

    boolean_t loading = *find_locked(pid) != NULL;

    lck_mtx_unlock(g_lock);

    return loading;
}

boolean_t sbswap_take_slots(int pid, struct inject_slots *slots) {
    if (no_sessions()) {

        return FALSE;
    }

    lck_mtx_lock(g_lock);

    struct session *s = *find_locked(pid);
    boolean_t waiting = s != NULL && s->slots.va != 0;

    if (waiting) {
        *slots = s->slots;
        s->slots.va = 0;
    }

    lck_mtx_unlock(g_lock);

    return waiting;
}

void sbswap_drop(int pid) {
    if (no_sessions()) {

        return;
    }

    lck_mtx_lock(g_lock);
    drop_locked(pid);
    lck_mtx_unlock(g_lock);
}

void sbswap_restore(struct proc *p) {
    if (no_sessions()) {

        return;
    }

    int pid = proc_pid(p);

    lck_mtx_lock(g_lock);

    struct session *s = *find_locked(pid);

    if (s != NULL && s->original != NULL) {
        copy_sandbox_locked(p, s->original);
        VRMTRACE("pid=%d sandbox restored", pid);
    }

    drop_locked(pid);
    lck_mtx_unlock(g_lock);
}

void sbswap_lift(struct proc *p) {
    lck_mtx_lock(g_lock);

    struct session *s = *find_locked(proc_pid(p));

    if (s != NULL && s->original == NULL) {
        s->original = kauth_cred_proc_ref(p);

        if (is_sandboxed(s->original)) {
            copy_sandbox_locked(p, g_unsandboxed);
            VRMTRACE("pid=%d sandbox lifted", s->pid);
        } else {
            kauth_cred_unref(&s->original);
        }
    }

    lck_mtx_unlock(g_lock);
}

static struct inject_slots follow_parent(struct proc *child, kauth_cred_t child_cred) {
    struct inject_slots slots = {0};

    lck_mtx_lock(g_lock);

    const struct session *s = *find_locked(proc_selfpid());
    kauth_cred_t parent_cred = kauth_cred_proc_ref(current_proc());
    kauth_cred_t source = s != NULL && s->original != NULL ? s->original : parent_cred;

    if (is_sandboxed(source) && !is_sandboxed(child_cred)) {
        copy_sandbox_locked(child, source);
    }

    if (s != NULL) {
        slots = s->slots;
    }

    kauth_cred_unref(&parent_cred);
    lck_mtx_unlock(g_lock);

    return slots;
}

void sbswap_fork(struct proc *child, kauth_cred_t child_cred) {
    int pid = proc_pid(child);
    boolean_t quiet = __atomic_load_n(&g_sessions, __ATOMIC_ACQUIRE) == NULL;
    kauth_cred_t parent_cred = kauth_cred_proc_ref(current_proc());
    boolean_t unchanged = parent_cred == child_cred;

    kauth_cred_unref(&parent_cred);
    set_exempt(pid, sbswap_is_exempt(proc_selfpid()));

    if (quiet && unchanged) {

        return;
    }

    struct inject_slots slots = follow_parent(child, child_cred);

    if (slots.va != 0) {
        (void)add_session(pid, &slots);
    }
}
