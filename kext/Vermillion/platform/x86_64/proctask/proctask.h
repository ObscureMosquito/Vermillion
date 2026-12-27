//
//  proctask.h
//  Vermillion
//
//  Created by Requis on 20/12/26.
//

#ifndef VERMILLION_PROCTASK_H
#define VERMILLION_PROCTASK_H

#include <mach/mach_types.h>

struct proc;

void proctask_init(void);
task_t proctask_get(struct proc *p);

#endif
