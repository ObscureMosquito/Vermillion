//
//  execmatch.h
//  Vermillion
//
//  Created by Requis on 22/12/26.
//

#ifndef VERMILLION_EXECMATCH_H
#define VERMILLION_EXECMATCH_H

#include <mach/boolean.h>
#include <mach/mach_types.h>
#include <sys/types.h>

enum {
    EXECMATCH_TWEAKS = 1,
    EXECMATCH_UNSANDBOX = 2
};

struct proc;
struct vnode;

void execmatch_init(void);
int execmatch_find(struct proc *p, struct vnode *vp, off_t offset);
boolean_t execmatch_inject(struct proc *p, task_t task);
void execmatch_inject_started(struct proc *p);
void execmatch_await_launch(struct proc *p, task_t task);
void execmatch_inject_launched(void);
void execmatch_forget_launch(void);
void execmatch_signal(struct proc *p, int signal);
void execmatch_log(struct proc *p, user_addr_t message);
void execmatch_drop(struct proc *p);

#endif
