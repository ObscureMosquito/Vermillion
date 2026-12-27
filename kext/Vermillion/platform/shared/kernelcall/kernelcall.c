//
//  kernelcall.c
//  Vermillion
//
//  Created by Requis on 25/12/26.
//

#include <mach/boolean.h>
#include <sys/param.h>
#include <sys/proc.h>
#include <sys/systm.h>
#include <kern/locks.h>
#include <kern/thread.h>

#include "platform/shared/kernelcall/kernelcall.h"
#include "shared/vrmlog.h"

struct call {
    kernelcall_fn work;
    void *arg;
    boolean_t done;
};

static lck_grp_t *g_grp;
static lck_mtx_t *g_lock;

void kernelcall_init(void) {
    g_grp = lck_grp_alloc_init("vermillion.kernelcall", LCK_GRP_ATTR_NULL);
    g_lock = lck_mtx_alloc_init(g_grp, LCK_ATTR_NULL);
}

static void run(void *arg, wait_result_t result) {
    struct call *call = (struct call *)arg;

    call->work(call->arg);

    lck_mtx_lock(g_lock);
    call->done = TRUE;
    wakeup(call);
    lck_mtx_unlock(g_lock);
}

void kernelcall_run(kernelcall_fn work, void *arg) {
    struct call call = { .work = work, .arg = arg, .done = FALSE };
    thread_t thread = THREAD_NULL;

    if (kernel_thread_start(run, &call, &thread) != KERN_SUCCESS) {
        VRMLOG("could not start a kernel thread.");

        return;
    }

    thread_deallocate(thread);
    lck_mtx_lock(g_lock);

    while (!call.done) {
        (void)msleep(&call, g_lock, PRIBIO, "vermillion", NULL);
    }

    lck_mtx_unlock(g_lock);
}
