//
//  procs.c
//  Vermillion
//
//  Created by Requis on 25/12/26.
//

#include <sys/proc.h>

#include "platform/shared/procs/procs.h"
#include "platform/shared/osver/osver.h"

void procs_drop_dead(int (*next)(int after), void (*drop)(int pid)) {
    if (osver_notifies_exit()) {

        return;
    }

    for (int pid = next(0); pid != 0; pid = next(pid)) {
        proc_t p = proc_find(pid);

        if (p != NULL) {
            proc_rele(p);
        } else {
            drop(pid);
        }
    }
}
