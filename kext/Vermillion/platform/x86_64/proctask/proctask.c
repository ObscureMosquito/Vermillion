//
//  proctask.c
//  Vermillion
//
//  Created by Requis on 20/12/26.
//

#if __x86_64__

#include <stdint.h>
#include <mach/boolean.h>
#include <sys/proc.h>
#include <kern/task.h>

#include "platform/x86_64/proctask/proctask.h"
#include "shared/vrmlog.h"

#define PROC_TASK_OFFSET 24

static boolean_t g_offset_ok;

static task_t proc_task_field(struct proc *p) {
    return *(task_t *)((uintptr_t)p + PROC_TASK_OFFSET);
}

void proctask_init(void) {
    proc_t self = proc_self();

    g_offset_ok = proc_task_field(self) == current_task();
    proc_rele(self);

    if (!g_offset_ok) {
        VRMLOG("proc task offset %d does not hold on this kernel, tweaks will not load.", PROC_TASK_OFFSET);
    }
}

task_t proctask_get(struct proc *p) {
    return g_offset_ok ? proc_task_field(p) : NULL;
}

#endif
